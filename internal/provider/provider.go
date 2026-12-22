// Package provider implements the ShieldSwarm Terraform provider.
package provider

import (
	"context"
	"os"
	"regexp"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/provider"
	"github.com/hashicorp/terraform-plugin-framework/provider/schema"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/shieldswarm/terraform-provider-shieldswarm/internal/api"
)

const defaultEndpoint = "https://app.shieldswarm.com"

var workspacePattern = regexp.MustCompile(`^workspaces/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// Connect opens an API session. Tests replace it with a fake.
type Connect func(context.Context, api.Config) (*api.Session, error)

type shieldswarmProvider struct {
	version string
	connect Connect
}

// New returns the provider factory used by main.
func New(version string) func() provider.Provider {
	return NewWithConnect(version, api.Connect)
}

// NewWithConnect returns a provider factory that opens sessions with connect.
func NewWithConnect(version string, connect Connect) func() provider.Provider {
	return func() provider.Provider { return &shieldswarmProvider{version: version, connect: connect} }
}

type providerModel struct {
	APIKey    types.String `tfsdk:"api_key"`
	Workspace types.String `tfsdk:"workspace"`
	Endpoint  types.String `tfsdk:"endpoint"`
}

func (p *shieldswarmProvider) Metadata(_ context.Context, _ provider.MetadataRequest, resp *provider.MetadataResponse) {
	resp.TypeName = "shieldswarm"
	resp.Version = p.version
}

func (p *shieldswarmProvider) Schema(_ context.Context, _ provider.SchemaRequest, resp *provider.SchemaResponse) {
	resp.Schema = schema.Schema{
		Description: "Connects WAF accounts to ShieldSwarm and chooses which zones, Web ACLs and Cloud Armor policies it protects.",
		Attributes: map[string]schema.Attribute{
			"api_key": schema.StringAttribute{
				Optional:    true,
				Sensitive:   true,
				Description: "Service account API key. The service account needs only the Enforcement points: Write capability. Defaults to `SHIELDSWARM_API_KEY`.",
			},
			"workspace": schema.StringAttribute{
				Optional:    true,
				Description: "Workspace to manage, as `workspaces/{uuid}`. Defaults to `SHIELDSWARM_WORKSPACE`.",
			},
			"endpoint": schema.StringAttribute{
				Optional:    true,
				Description: "ShieldSwarm control plane origin that exchanges the key; HTTPS unless the host is loopback. Defaults to `SHIELDSWARM_ENDPOINT`, then `" + defaultEndpoint + "`. The Data Zone origin comes from the exchange.",
			},
		},
	}
}

func (p *shieldswarmProvider) Configure(ctx context.Context, req provider.ConfigureRequest, resp *provider.ConfigureResponse) {
	var cfg providerModel
	resp.Diagnostics.Append(req.Config.Get(ctx, &cfg)...)
	if resp.Diagnostics.HasError() {
		return
	}
	for attr, v := range map[string]types.String{"api_key": cfg.APIKey, "workspace": cfg.Workspace, "endpoint": cfg.Endpoint} {
		if v.IsUnknown() {
			resp.Diagnostics.AddAttributeError(path.Root(attr), "Unknown provider configuration", "The "+attr+" value must be known when Terraform configures the provider.")
		}
	}
	if resp.Diagnostics.HasError() {
		return
	}
	c := api.Config{
		APIKey:    valueOr(cfg.APIKey, os.Getenv("SHIELDSWARM_API_KEY")),
		Workspace: valueOr(cfg.Workspace, os.Getenv("SHIELDSWARM_WORKSPACE")),
		Endpoint:  valueOr(cfg.Endpoint, os.Getenv("SHIELDSWARM_ENDPOINT")),
	}
	if c.Endpoint == "" {
		c.Endpoint = defaultEndpoint
	}
	if c.APIKey == "" {
		resp.Diagnostics.AddAttributeError(path.Root("api_key"), "Missing API key", "Set api_key or SHIELDSWARM_API_KEY to a service account key.")
	}
	if !workspacePattern.MatchString(c.Workspace) {
		resp.Diagnostics.AddAttributeError(path.Root("workspace"), "Invalid workspace", "Set workspace or SHIELDSWARM_WORKSPACE to workspaces/{uuid}.")
	}
	if resp.Diagnostics.HasError() {
		return
	}
	session, err := p.connect(ctx, c)
	if err != nil {
		resp.Diagnostics.AddError("Cannot connect to ShieldSwarm", err.Error())
		return
	}
	data := &client{tenant: session.Tenant, api: session.Integration}
	resp.ResourceData = data
	resp.DataSourceData = data
}

func (p *shieldswarmProvider) Resources(context.Context) []func() resource.Resource {
	return []func() resource.Resource{
		newCloudflareConnectionResource,
		newAWSWAFConnectionResource,
		newAWSWAFConnectionVerificationResource,
		newGCPCloudArmorConnectionResource,
		newGCPCloudArmorConnectionVerificationResource,
		newEnforcementPointResource,
	}
}

func (p *shieldswarmProvider) DataSources(context.Context) []func() datasource.DataSource {
	return nil
}

func valueOr(v types.String, fallback string) string {
	if v.IsNull() || v.ValueString() == "" {
		return fallback
	}
	return v.ValueString()
}
