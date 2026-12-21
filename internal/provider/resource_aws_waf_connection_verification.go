package provider

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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

var _ resource.ResourceWithImportState = &awsWAFConnectionVerificationResource{}

type awsWAFConnectionVerificationResource struct{ client *client }

func newAWSWAFConnectionVerificationResource() resource.Resource {
	return &awsWAFConnectionVerificationResource{}
}

type awsWAFConnectionVerificationModel struct {
	ID         types.String   `tfsdk:"id"`
	Connection types.String   `tfsdk:"connection_name"`
	RoleARN    types.String   `tfsdk:"role_arn"`
	Status     types.String   `tfsdk:"status"`
	Timeouts   timeouts.Value `tfsdk:"timeouts"`
}

func (r *awsWAFConnectionVerificationResource) Metadata(_ context.Context, req resource.MetadataRequest, resp *resource.MetadataResponse) {
	resp.TypeName = req.ProviderTypeName + "_aws_waf_connection_verification"
}

func (r *awsWAFConnectionVerificationResource) Schema(ctx context.Context, _ resource.SchemaRequest, resp *resource.SchemaResponse) {
	resp.Schema = schema.Schema{
		MarkdownDescription: "Verifies the IAM role for a `shieldswarm_aws_waf_connection` and activates the connection. " +
			"Reference `connection_name` from this resource in `shieldswarm_enforcement_point` so Web ACLs are added only after verification.\n\n" +
			"Destroying it only removes it from state; destroy the connection to disconnect AWS.",
		Attributes: map[string]schema.Attribute{
			"id": schema.StringAttribute{
				Computed: true, Description: "Connection UUID.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
			"connection_name": schema.StringAttribute{
				Required: true, Description: "`name` of the `shieldswarm_aws_waf_connection`.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.RequiresReplace()},
			},
			"role_arn": schema.StringAttribute{
				Required: true, Description: "ARN of the role created with the role module (its `role_arn` output). Changing it verifies again.",
				PlanModifiers: []planmodifier.String{replaceStringUnlessImported()},
			},
			"status": schema.StringAttribute{
				Computed: true, Description: "Connection status; `active` once verified.",
				PlanModifiers: []planmodifier.String{stringplanmodifier.UseStateForUnknown()},
			},
		},
		Blocks: map[string]schema.Block{"timeouts": timeouts.Block(ctx, timeouts.Opts{Create: true})},
	}
}

func (r *awsWAFConnectionVerificationResource) Configure(_ context.Context, req resource.ConfigureRequest, resp *resource.ConfigureResponse) {
	r.client = configureClient(req, resp)
}

// Create verifies the role. A new IAM role takes a few seconds to become
// assumable, so verification is retried until the create timeout.
func (r *awsWAFConnectionVerificationResource) Create(ctx context.Context, req resource.CreateRequest, resp *resource.CreateResponse) {
	var plan awsWAFConnectionVerificationModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	if resp.Diagnostics.HasError() {
		return
	}
	timeout, d := plan.Timeouts.Create(ctx, 5*time.Minute)
	resp.Diagnostics.Append(d...)
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	name := plan.Connection.ValueString()
	id, err := r.client.parseConnectionName(name)
	if err != nil {
		resp.Diagnostics.AddAttributeError(path.Root("connection_name"), "Invalid connection", err.Error())
		return
	}
	conn, err := r.client.getConnection(ctx, api.ConnectorAWSWAF, name)
	if err == nil && conn == nil {
		err = fmt.Errorf("%s does not exist", name)
	}
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot read AWS WAF connection", err)
		return
	}
	displayName, role := conn.DisplayName, plan.RoleARN.ValueString()
	digest := sha256.Sum256([]byte(role))
	var lastErr error
	err = waitFor(ctx, "AWS role verification", func() (bool, error) {
		conn, lastErr = r.client.api.CreateConnectorConnection(ctx, api.CreateConnectionParams{
			ConnectorID: api.ConnectorAWSWAF, AuthenticationMethodID: "assume-role",
			Name: name, DisplayName: displayName,
			FieldValues:    []api.FieldValue{{FieldID: "role-arn", Value: []byte(role)}},
			IdempotencyKey: idempotencyKey("verify", id, hex.EncodeToString(digest[:8])),
		})
		if lastErr == nil || api.IsNotFound(lastErr) || api.IsInvalidArgument(lastErr) {
			return true, lastErr
		}
		return false, nil
	})
	if err == nil {
		err = lastErr
	} else if lastErr != nil {
		err = fmt.Errorf("%w: %v", err, lastErr)
	}
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot verify the AWS role", err)
		return
	}
	if conn.Status != api.ConnectionActive {
		resp.Diagnostics.AddError("Cannot verify the AWS role", "ShieldSwarm left the connection "+conn.Status.String()+".")
		return
	}
	plan.ID, plan.Status = types.StringValue(id.String()), types.StringValue(conn.Status.String())
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

// Read keeps the verification while the connection is active. Otherwise it
// leaves state, so the next apply verifies again.
func (r *awsWAFConnectionVerificationResource) Read(ctx context.Context, req resource.ReadRequest, resp *resource.ReadResponse) {
	var state awsWAFConnectionVerificationModel
	resp.Diagnostics.Append(req.State.Get(ctx, &state)...)
	if resp.Diagnostics.HasError() {
		return
	}
	conn, err := r.client.getConnection(ctx, api.ConnectorAWSWAF, state.Connection.ValueString())
	if err != nil {
		addAPIError(&resp.Diagnostics, "Cannot read AWS WAF connection", err)
		return
	}
	if conn == nil || conn.Status != api.ConnectionActive {
		resp.State.RemoveResource(ctx)
		return
	}
	state.Status = types.StringValue(conn.Status.String())
	resp.Diagnostics.Append(resp.State.Set(ctx, state)...)
}

// Update is reached only to fill in role_arn after import.
func (r *awsWAFConnectionVerificationResource) Update(ctx context.Context, req resource.UpdateRequest, resp *resource.UpdateResponse) {
	var plan awsWAFConnectionVerificationModel
	resp.Diagnostics.Append(req.Plan.Get(ctx, &plan)...)
	resp.Diagnostics.Append(resp.State.Set(ctx, plan)...)
}

func (r *awsWAFConnectionVerificationResource) Delete(context.Context, resource.DeleteRequest, *resource.DeleteResponse) {
}

func (r *awsWAFConnectionVerificationResource) ImportState(ctx context.Context, req resource.ImportStateRequest, resp *resource.ImportStateResponse) {
	id, err := parseUUID(req.ID)
	if err != nil {
		resp.Diagnostics.AddError("Invalid import ID", "Import a verification by its AWS WAF connection UUID: "+err.Error())
		return
	}
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("id"), id.String())...)
	resp.Diagnostics.Append(resp.State.SetAttribute(ctx, path.Root("connection_name"), r.client.connectionName(id))...)
}
