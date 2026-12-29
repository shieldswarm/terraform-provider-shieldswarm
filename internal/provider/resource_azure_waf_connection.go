package provider

import (
	"context"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/hashicorp/terraform-plugin-framework-timeouts/resource/timeouts"
	"github.com/hashicorp/terraform-plugin-framework-validators/stringvalidator"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/booldefault"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/resource/schema/stringplanmodifier"
	"github.com/hashicorp/terraform-plugin-framework/schema/validator"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/shieldswarm/terraform-provider-shieldswarm/internal/api"
)

var (
	_ resource.ResourceWithImportState = &azureWAFConnectionResource{}
	_ resource.ResourceWithModifyPlan  = &azureWAFConnectionResource{}
)

// The platform accepts only lowercase UUIDs and Azure's resource group name rules.
var (
	lowerUUIDPattern     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	resourceGroupPattern = regexp.MustCompile(`^[a-zA-Z0-9_().-]{0,89}[a-zA-Z0-9_()-]$`)
)

const azureVerificationHint = "ShieldSwarm could not list WAF policies in the resource group with these credentials. Check that:\n" +
	"- client_secret is the secret's value, not its ID, and has not expired;\n" +
	"- tenant_id and client_id belong to the app registration;\n" +
	"- the app's service principal has a role on the resource group that grants the permissions listed in the resource documentation.\n\n" +
	"A new secret or role assignment can take a few minutes to propagate; the provider retries until the create timeout."

const azureRotationHint = "ShieldSwarm cannot rotate Azure client secrets in place yet. Restore the previous client_secret value " +
	"and keep that secret valid in Azure until rotation is supported; replacing the connection would remove ShieldSwarm's rules from every connected policy."

type azureWAFConnectionResource struct{ client *client }

func newAzureWAFConnectionResource() resource.Resource { return &azureWAFConnectionResource{} }

type azureWAFConnectionModel struct {
	ID                 types.String   `tfsdk:"id"`
	Name               types.String   `tfsdk:"name"`
	DisplayName        types.String   `tfsdk:"display_name"`
	SubscriptionID     types.String   `tfsdk:"subscription_id"`
	ResourceGroup      types.String   `tfsdk:"resource_group"`
	TenantID           types.String   `tfsdk:"tenant_id"`
	ClientID           types.String   `tfsdk:"client_id"`
	ClientSecret       types.String   `tfsdk:"client_secret"`
	AlertCentreEnabled types.Bool     `tfsdk:"alert_centre_enabled"`
	Status             types.String   `tfsdk:"status"`
	Version            types.Int64    `tfsdk:"version"`
	Timeouts           timeouts.Value `tfsdk:"timeouts"`
}

func (r *azureWAFConnectionResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_azure_waf_connection"
}

// replaceUnlessImported replaces the connection when a scope or identity value
// changes. ShieldSwarm does not return these values, so after an import the
// configured value is adopted in place.
var replaceUnlessImported = stringplanmodifier.RequiresReplaceIf(
	func(_ context.Context, req planmodifier.StringRequest, resp *stringplanmodifier.RequiresReplaceIfFuncResponse) {
		resp.RequiresReplace = !req.StateValue.IsNull()
	},
	"Changing the value replaces the connection.", "Changing the value replaces the connection.",
)

func (r *azureWAFConnectionResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	uuidField := func(description string) schema.StringAttribute {
		return schema.StringAttribute{
			Required: true, MarkdownDescription: description + " Lowercase UUID. Changing it replaces the connection.",
			Validators:    []validator.String{stringvalidator.RegexMatches(lowerUUIDPattern, "must be a lowercase UUID")},
			PlanModifiers: []planmodifier.String{replaceUnlessImported},
		}
	}
	resp.Schema = schema.Schema{
		MarkdownDescription: "Connects one Azure resource group to ShieldSwarm with an app registration (service principal) and client secret. " +
			"ShieldSwarm manages its custom rules in Application Gateway WAF policies (WAF_v2) in that resource group; add each policy with `shieldswarm_enforcement_point`. " +
			"Azure Front Door WAF policies are not supported. Use one connection per resource group.\n\n" +
			"Give the service principal a custom role on the resource group with these permissions:\n\n" +
			"- `Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/read` and `/write`, to discover policies and manage ShieldSwarm's custom rules\n" +
			"- `Microsoft.Network/locations/operations/read`, to wait for policy updates to finish\n" +
			"- `Microsoft.Insights/logs/*/read` and `Microsoft.Insights/diagnosticSettings/read`, to measure Shield matches from the gateway's logs\n\n" +
			"Create waits until ShieldSwarm can list the resource group's policies, retrying while a new secret or role assignment propagates. " +
			"Destroying this resource disconnects it, which removes ShieldSwarm's rules from every connected policy.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed: true, Description: "Connection UUID, generated by the provider.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"name": schema.StringAttribute{
				Computed: true, MarkdownDescription: "Resource name, `tenants/{tenant}/connectorConnections/{uuid}`. Pass it to `shieldswarm_enforcement_point.connection_name`.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"display_name": schema.StringAttribute{
				Required: true, Description: "Name shown in ShieldSwarm. Changing it replaces the connection.",
				Validators:    []validator.String{stringvalidator.LengthBetween(1, 512)},
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"subscription_id": uuidField("Azure subscription that holds the resource group."),
			"resource_group": schema.StringAttribute{
				Required: true, Description: "Resource group whose Application Gateway WAF policies ShieldSwarm may manage. Use the name with the casing Azure shows. Changing it replaces the connection.",
				Validators:    []validator.String{stringvalidator.RegexMatches(resourceGroupPattern, "must be an Azure resource group name: up to 90 letters, digits, underscores, hyphens, periods or parentheses, not ending in a period")},
				PlanModifiers: []planmodifier.String{replaceUnlessImported},
			},
			"tenant_id": uuidField("Microsoft Entra directory (tenant) ID of the app registration."),
			"client_id": uuidField("Application (client) ID of the app registration."),
			"client_secret": schema.StringAttribute{
				Required: true, WriteOnly: true, Sensitive: true,
				MarkdownDescription: "Client secret value of the app registration. " +
					"Write-only (Terraform 1.11 or later): it is never stored in state or read back. " +
					"Pass it from a secrets manager through an ephemeral resource such as `azurerm_key_vault_secret`, or an ephemeral variable. " +
					"ShieldSwarm cannot rotate Azure secrets in place yet: changing the value plans an update that fails without changing the connection. Keep the secret valid until rotation is supported.",
			},
			"alert_centre_enabled": schema.BoolAttribute{
				Optional: true, Computed: true, Default: booldefault.StaticBool(false),
				Description: "Consent for ShieldSwarm to read and store request event data for the Alert Centre.",
			},
			"status": schema.StringAttribute{
				Computed: true, MarkdownDescription: "Connection status: `pending`, `active`, `failed`, `disconnecting` or `disconnected`.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"version": schema.Int64Attribute{Computed: true, Description: "Connection version. Updates send it as the expected version, so a concurrent change fails instead of being overwritten."},
		},
		Blocks: map[string]schema.Block{"timeouts": timeouts.Block(ctx, timeouts.Opts{Create: true, Update: true, Delete: true})},
	}
}

func (r *azureWAFConnectionResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configureClient(req, resp)
}

func (r *azureWAFConnectionResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan azureWAFConnectionModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	var secret types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("client_secret"), &secret)...)
	if resp.Diagnostics.HasError() {
		return
	}
	timeout, d := plan.Timeouts.Create(ctx, 5*time.Minute)
	resp.Diagnostics.Append(d...)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	id := uuid.New()
	name := r.client.connectionName(id)
	plan.ID, plan.Name = types.StringValue(id.String()), types.StringValue(name)
	plan.Status, plan.Version = types.StringNull(), types.Int64Null()
	// Save the UUID first: if a call fails, state still names the connection
	// and Terraform destroys it before trying again.
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)

	enabled := plan.AlertCentreEnabled.ValueBool()
	retryable := func(err error) bool { return api.IsUnavailable(err) || api.IsAzureVerificationFailure(err) }
	conn, err := retryWhen(ctx, pollInterval, retryable, func() (*api.Connection, error) {
		return r.client.api.CreateConnectorConnection(ctx, api.CreateConnectionParams{
			ConnectorID: api.ConnectorAzureWAF, AuthenticationMethodID: "credentials",
			Name: name, DisplayName: plan.DisplayName.ValueString(),
			FieldValues: []api.FieldValue{
				{FieldID: "subscription-id", Value: []byte(plan.SubscriptionID.ValueString())},
				{FieldID: "resource-group", Value: []byte(plan.ResourceGroup.ValueString())},
				{FieldID: "directory-id", Value: []byte(plan.TenantID.ValueString())},
				{FieldID: "client-id", Value: []byte(plan.ClientID.ValueString())},
				{FieldID: "client-secret", Value: []byte(secret.ValueString())},
			},
			IdempotencyKey:     idempotencyKey("create", id),
			AlertCentreEnabled: &enabled,
		})
	})
	if err != nil {
		detail := apiErrorDetail(err)
		if api.IsAzureVerificationFailure(err) {
			detail += "\n\n" + azureVerificationHint
		}
		resp.Diagnostics.AddError("Cannot connect Azure", detail)
		return
	}
	resp.Diagnostics.Append(setTokenDigest(ctx, resp.Private, id, secret.ValueString())...)
	plan.apply(conn)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *azureWAFConnectionResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state azureWAFConnectionModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	conn, err := r.client.getConnection(ctx, api.ConnectorAzureWAF, state.Name.ValueString())
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot read Azure WAF connection", err)
		return
	}
	if conn == nil {
		resp.State.RemoveResource(ctx)
		return
	}
	state.apply(conn)
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

func (r *azureWAFConnectionResource) ModifyPlan(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	replaceIfDisconnected(ctx, req, resp)
	planSecretChange(ctx, req, resp, "client_secret")
}

func (r *azureWAFConnectionResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan, state azureWAFConnectionModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	var secret types.String
	resp.Diagnostics.Append(req.Config.GetAttribute(ctx, path.Root("client_secret"), &secret)...)
	stored, d := req.Private.GetKey(ctx, tokenDigestKey)
	resp.Diagnostics.Append(d...)
	if resp.Diagnostics.HasError() {
		return
	}
	timeout, d := plan.Timeouts.Update(ctx, 10*time.Minute)
	resp.Diagnostics.Append(d...)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	id, err := parseUUID(state.ID.ValueString())
	if err != nil {
		resp.Diagnostics.AddError("Invalid connection ID in state", err.Error())
		return
	}
	name, version := state.Name.ValueString(), state.Version.ValueInt64()
	var conn *api.Connection
	if !tokenDigestMatches(stored, id.String(), secret.ValueString()) {
		// After an import nothing records which secret ShieldSwarm holds, so
		// the configured one is adopted rather than sent.
		if stored != nil {
			conn, err = retry(ctx, func() (*api.Connection, error) {
				return r.client.api.RotateConnectorCredential(ctx, api.RotateCredentialParams{
					ConnectorID: api.ConnectorAzureWAF, Name: name, ExpectedVersion: version,
					IdempotencyKey: idempotencyKey("rotate", id, version),
					Values:         []api.FieldValue{{FieldID: "client-secret", Value: []byte(secret.ValueString())}},
				})
			})
			if err != nil {
				detail := apiErrorDetail(err)
				if api.IsRotationUnsupported(err) {
					detail += "\n\n" + azureRotationHint
				}
				resp.Diagnostics.AddError("Cannot rotate the Azure client secret", detail)
				return
			}
			version = conn.Version
		}
		resp.Diagnostics.Append(setTokenDigest(ctx, resp.Private, id, secret.ValueString())...)
	}
	if !plan.AlertCentreEnabled.Equal(state.AlertCentreEnabled) {
		conn, err = r.client.setAlertCentre(ctx, api.ConnectorAzureWAF, name, version, plan.AlertCentreEnabled.ValueBool())
		if err != nil {
			addAPIError(&resp.Diagnostics, "Cannot change Alert Centre consent", err)
			return
		}
	}
	if conn == nil {
		if conn, err = r.client.getConnection(ctx, api.ConnectorAzureWAF, name); err != nil || conn == nil {
			resp.Diagnostics.AddError("Cannot read Azure WAF connection", "the connection disappeared during update")
			return
		}
	}
	plan.apply(conn)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *azureWAFConnectionResource) Delete(ctx context.Context, req resource.DeleteRequest, resp *resource.DeleteResponse) {
	var state azureWAFConnectionModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	timeout, d := state.Timeouts.Delete(ctx, 30*time.Minute)
	resp.Diagnostics.Append(d...)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	id, err := parseUUID(state.ID.ValueString())
	if err == nil {
		err = r.client.deleteConnection(ctx, api.ConnectorAzureWAF, id)
	}
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot delete Azure WAF connection", err)
	}
}

// ImportState takes the connection UUID or name. ShieldSwarm does not return
// the subscription, resource group, app IDs or secret, so the next apply
// adopts the configured values without sending them.
func (r *azureWAFConnectionResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id, err := r.client.importConnectionID(req.ID)
	if err != nil {
		resp.Diagnostics.AddError("Invalid import ID", "Import an Azure WAF connection by its Connection ID or UUID: "+err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id.String())...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("name"), r.client.connectionName(id))...)
}

func (m *azureWAFConnectionModel) apply(conn *api.Connection) {
	m.DisplayName = types.StringValue(conn.DisplayName)
	m.AlertCentreEnabled = alertCentre(conn)
	m.Status = types.StringValue(conn.Status.String())
	m.Version = types.Int64Value(conn.Version)
	m.ClientSecret = types.StringNull()
}
