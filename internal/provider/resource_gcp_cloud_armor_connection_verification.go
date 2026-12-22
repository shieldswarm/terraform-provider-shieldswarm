package provider

import (
	"context"
	"fmt"
	"time"

	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/shieldswarm/terraform-provider-shieldswarm/internal/api"
)

var (
	_ resource.ResourceWithImportState = &gcpCloudArmorConnectionVerificationResource{}
	_ resource.ResourceWithModifyPlan  = &gcpCloudArmorConnectionVerificationResource{}
)

type gcpCloudArmorConnectionVerificationResource struct{ client *client }

func newGCPCloudArmorConnectionVerificationResource() resource.Resource {
	return &gcpCloudArmorConnectionVerificationResource{}
}

type gcpCloudArmorConnectionVerificationModel struct {
	ID                  types.String   `tfsdk:"id"`
	Connection          types.String   `tfsdk:"connection_name"`
	ServiceAccountEmail types.String   `tfsdk:"service_account_email"`
	Status              types.String   `tfsdk:"status"`
	Timeouts            timeouts.Value `tfsdk:"timeouts"`
}

func (r *gcpCloudArmorConnectionVerificationResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_gcp_cloud_armor_connection_verification"
}

func (r *gcpCloudArmorConnectionVerificationResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Verifies the Google trust for a `shieldswarm_gcp_cloud_armor_connection` and activates the connection: ShieldSwarm requests a short-lived token and reads the project's policies. " +
			"Reference `connection_name` from this resource in `shieldswarm_enforcement_point` so policies are added only after verification.\n\n" +
			"Google can take several minutes to apply new grants, so the provider retries while Google refuses the token or the policy read. The default create timeout is ten minutes. " +
			"If verification times out, check the attribute condition, the Workload Identity User grant and the custom role.\n\n" +
			"Destroying this resource only removes it from state. Destroy the connection to disconnect the project.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed: true, Description: "Connection UUID.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"connection_name": schema.StringAttribute{
				Required: true, Description: "`name` of the `shieldswarm_gcp_cloud_armor_connection`.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"service_account_email": schema.StringAttribute{
				Required: true, Description: "The access module's `service_account_email` output, so verification runs after the trust and grants exist. It must match the connection's service account.",
				PlanModifiers: []planmodifier.String{requiresReplaceUnlessImported("Changing the service account verifies again.")},
			},
			"status": schema.StringAttribute{
				Computed: true, Description: "Connection status; `active` once verified.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
		},
		Blocks: map[string]schema.Block{"timeouts": timeouts.Block(ctx, timeouts.Opts{Create: true})},
	}
}

func (r *gcpCloudArmorConnectionVerificationResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configureClient(req, resp)
}

// Create verifies the trust, retrying while Google propagates new grants.
func (r *gcpCloudArmorConnectionVerificationResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan gcpCloudArmorConnectionVerificationModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	timeout, d := plan.Timeouts.Create(ctx, 10*time.Minute)
	resp.Diagnostics.Append(d...)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	name := plan.Connection.ValueString()
	id, err := r.client.parseConnectionName(name)
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("connection_name"), "Invalid connection", err.Error())
		return
	}
	conn, err := r.client.getConnection(ctx, api.ConnectorGCPArmor, name)
	if err == nil && conn == nil {
		err = fmt.Errorf("%s does not exist", name)
	}
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot read Google Cloud Armor connection", err)
		return
	}
	if err := checkServiceAccount(plan.ServiceAccountEmail.ValueString(), conn); err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("service_account_email"), "Unexpected service account", err.Error())
		return
	}
	// A verified connection stays verified; it has no setup left to verify against.
	if conn.Status != api.ConnectionActive {
		params := api.CreateConnectionParams{
			ConnectorID: api.ConnectorGCPArmor, AuthenticationMethodID: "workload-identity",
			Name: name, DisplayName: conn.DisplayName, IdempotencyKey: idempotencyKey("verify", id),
		}
		retryable := func(err error) bool { return api.IsUnavailable(err) || api.IsGoogleTrustPending(err) }
		conn, err = retryWhen(ctx, pollInterval, retryable, func() (*api.Connection, error) {
			return r.client.api.CreateConnectorConnection(ctx, params)
		})
		if err != nil {
			addAPIError(&resp.Diagnostics, "Cannot verify the Google trust", err)
			return
		}
	}
	if conn.Status != api.ConnectionActive {
		resp.Diagnostics.AddError("Cannot verify the Google trust", "ShieldSwarm left the connection "+conn.Status.String()+".")
		return
	}
	plan.ID, plan.Status = types.StringValue(id.String()), types.StringValue(conn.Status.String())
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

// ModifyPlan checks a known service account against the connection,
// so a mismatch fails at plan instead of after minutes of retries.
func (r *gcpCloudArmorConnectionVerificationResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.Plan.Raw.IsNull() || r.client == nil {
		return
	}
	var name, email types.String
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("connection_name"), &name)...)
	resp.Diagnostics.Append(req.Plan.GetAttribute(ctx, path.Root("service_account_email"), &email)...)
	if resp.Diagnostics.HasError() || name.IsUnknown() || email.IsUnknown() {
		return
	}
	if _, err := r.client.parseConnectionName(name.ValueString()); err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("connection_name"), "Invalid connection", err.Error())
		return
	}
	// Read errors surface on apply; here they only leave the email unchecked.
	conn, _ := r.client.getConnection(ctx, api.ConnectorGCPArmor, name.ValueString())
	if err := checkServiceAccount(email.ValueString(), conn); err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("service_account_email"), "Unexpected service account", err.Error())
	}
}

// checkServiceAccount compares email with the connection's service account.
// Without setup, from an older platform, any email passes.
func checkServiceAccount(email string, conn *api.Connection) error {
	if conn == nil {
		return nil
	}
	trust, ok := googleTrust(conn.RoleSetup)
	if ok && trust.ServiceAccountEmail != email {
		return fmt.Errorf("service_account_email must be %s, the service account of %s; got %q", trust.ServiceAccountEmail, conn.Name, email)
	}
	return nil
}

// Read keeps the verification while the connection is active. Otherwise it
// leaves state, so the next apply verifies again.
func (r *gcpCloudArmorConnectionVerificationResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state gcpCloudArmorConnectionVerificationModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	conn, err := r.client.getConnection(ctx, api.ConnectorGCPArmor, state.Connection.ValueString())
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot read Google Cloud Armor connection", err)
		return
	}
	if conn == nil || conn.Status != api.ConnectionActive {
		resp.State.RemoveResource(ctx)
		return
	}
	state.Status = types.StringValue(conn.Status.String())
	if trust, ok := googleTrust(conn.RoleSetup); ok {
		state.ServiceAccountEmail = types.StringValue(trust.ServiceAccountEmail)
	}
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

// Update is reached only to fill in service_account_email after import from
// a platform that returns no setup for verified connections.
func (r *gcpCloudArmorConnectionVerificationResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan gcpCloudArmorConnectionVerificationModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *gcpCloudArmorConnectionVerificationResource) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {
}

func (r *gcpCloudArmorConnectionVerificationResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id, err := r.client.importConnectionID(req.ID)
	if err != nil {
		resp.Diagnostics.AddError("Invalid import ID", "Import a verification by its Google Cloud Armor Connection ID or UUID: "+err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id.String())...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("connection_name"), r.client.connectionName(id))...)
}
