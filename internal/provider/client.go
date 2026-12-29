package provider

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/resource"

	"github.com/shieldswarm/terraform-provider-shieldswarm/internal/api"
)

// client is the provider data every resource receives.
type client struct {
	tenant string
	api    api.Integration
}

// configureClient extracts the provider data in a resource's Configure.
func configureClient(req resource.ConfigureRequest, resp *resource.ConfigureResponse) *client {
	if req.ProviderData == nil {
		return nil
	}
	c, ok := req.ProviderData.(*client)
	if !ok {
		resp.Diagnostics.AddError("Unexpected provider data", fmt.Sprintf("got %T", req.ProviderData))
		return nil
	}
	return c
}

func (c *client) connectionName(id uuid.UUID) string {
	return "tenants/" + c.tenant + "/connectorConnections/" + id.String()
}

// parseConnectionName returns the UUID of a connection name in this tenant.
func (c *client) parseConnectionName(name string) (uuid.UUID, error) {
	prefix := "tenants/" + c.tenant + "/connectorConnections/"
	if !strings.HasPrefix(name, prefix) {
		return uuid.Nil, fmt.Errorf("%q is not a connection in this workspace; expected %s{uuid}", name, prefix)
	}
	return parseUUID(strings.TrimPrefix(name, prefix))
}

// importConnectionID accepts a connection UUID or its full resource name, as
// the ShieldSwarm UI copies it.
func (c *client) importConnectionID(id string) (uuid.UUID, error) {
	if !strings.HasPrefix(id, "tenants/") {
		return parseUUID(id)
	}
	parts := strings.Split(id, "/")
	if len(parts) != 4 || parts[2] != "connectorConnections" {
		return uuid.Nil, fmt.Errorf("%q is not a connection name; expected tenants/{tenant}/connectorConnections/{uuid} or the UUID", id)
	}
	if err := c.checkTenant(parts[1]); err != nil {
		return uuid.Nil, err
	}
	return parseUUID(parts[3])
}

// importInstallationID accepts {connection_uuid}/{installation_uuid} or the
// enforcement point's full resource name, as the ShieldSwarm UI copies it.
func (c *client) importInstallationID(id string) (uuid.UUID, uuid.UUID, error) {
	parts := strings.Split(id, "/")
	switch {
	case len(parts) == 2:
	case len(parts) == 6 && parts[0] == "tenants" && parts[2] == "connectorConnections" && parts[4] == "connectorInstallations":
		if err := c.checkTenant(parts[1]); err != nil {
			return uuid.Nil, uuid.Nil, err
		}
		parts = []string{parts[3], parts[5]}
	default:
		return uuid.Nil, uuid.Nil, fmt.Errorf("%q is not an enforcement point; expected tenants/{tenant}/connectorConnections/{uuid}/connectorInstallations/{uuid} or {connection_uuid}/{installation_uuid}", id)
	}
	connID, err := parseUUID(parts[0])
	if err != nil {
		return uuid.Nil, uuid.Nil, err
	}
	instID, err := parseUUID(parts[1])
	return connID, instID, err
}

func (c *client) checkTenant(tenant string) error {
	if tenant != c.tenant {
		return fmt.Errorf("the ID belongs to tenant %q, but the provider's workspace is tenant %q; check the provider's workspace", tenant, c.tenant)
	}
	return nil
}

func installationName(connection string, id uuid.UUID) string {
	return connection + "/connectorInstallations/" + id.String()
}

func parseUUID(v string) (uuid.UUID, error) {
	id, err := uuid.Parse(v)
	if err != nil || id.Version() != 4 || id.String() != v {
		return uuid.Nil, fmt.Errorf("%q is not a lowercase version 4 UUID", v)
	}
	return id, nil
}

// idempotencyKey derives a stable key from a provider-generated UUID, so a
// retried request replays instead of creating a duplicate.
func idempotencyKey(operation string, id uuid.UUID, extra ...any) string {
	key := "terraform:" + operation + ":" + id.String()
	for _, e := range extra {
		key += fmt.Sprintf(":%v", e)
	}
	return key
}

// Test hooks.
var (
	pollInterval  = 5 * time.Second
	retryInterval = 2 * time.Second
)

// retry repeats call while the API reports a transient failure. Every call
// must carry the same idempotency key.
func retry[T any](ctx context.Context, call func() (T, error)) (T, error) {
	return retryWhen(ctx, retryInterval, api.IsUnavailable, call)
}

func retryWhen[T any](ctx context.Context, interval time.Duration, retryable func(error) bool, call func() (T, error)) (T, error) {
	for {
		v, err := call()
		if err == nil || !retryable(err) {
			return v, err
		}
		select {
		case <-ctx.Done():
			// Keep both in the chain, so callers can still classify the last error.
			return v, fmt.Errorf("%w (last error: %w)", ctx.Err(), err)
		case <-time.After(interval):
		}
	}
}

// waitFor polls check until it reports done or ctx expires.
func waitFor(ctx context.Context, what string, check func() (done bool, err error)) error {
	for {
		done, err := check()
		if err != nil || done {
			return err
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("timed out waiting for %s", what)
		case <-time.After(pollInterval):
		}
	}
}

const permissionHint = `The service account key is not allowed to do this. Grant the service account the "Enforcement points: Write" capability in ShieldSwarm, then apply again.`

func addAPIError(d *diag.Diagnostics, summary string, err error) {
	d.AddError(summary, apiErrorDetail(err))
}

func apiErrorDetail(err error) string {
	detail := err.Error()
	if api.IsCapabilityDenied(err) {
		detail += "\n\n" + permissionHint
	}
	return detail
}
