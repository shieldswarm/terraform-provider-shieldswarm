package provider

import (
	"context"
	"fmt"

	"github.com/google/uuid"
	"github.com/hashicorp/terraform-plugin-framework/path"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/shieldswarm/terraform-provider-shieldswarm/internal/api"
)

// getConnection returns nil when the connection no longer exists.
func (c *client) getConnection(ctx context.Context, connector, name string) (*api.Connection, error) {
	conn, err := c.api.GetConnectorConnection(ctx, api.GetConnectionParams{ConnectorID: connector, Name: name})
	if api.IsNotFound(err) {
		return nil, nil
	}
	return conn, err
}

// replaceIfDisconnected plans a replacement for a connection that was
// disconnected, in the UI or by an interrupted destroy. Keeping it in state
// lets the replacement delete the leftover record before creating a new one.
func replaceIfDisconnected(ctx context.Context, req resource.ModifyPlanRequest, resp *resource.ModifyPlanResponse) {
	if req.State.Raw.IsNull() || req.Plan.Raw.IsNull() {
		return
	}
	var status types.String
	resp.Diagnostics.Append(req.State.GetAttribute(ctx, path.Root("status"), &status)...)
	if s := status.ValueString(); s != api.ConnectionDisconnected.String() && s != api.ConnectionDisconnecting.String() {
		return
	}
	resp.Diagnostics.Append(resp.Plan.SetAttribute(ctx, path.Root("status"), types.StringUnknown())...)
	resp.RequiresReplace = append(resp.RequiresReplace, path.Root("status"))
}

// deleteConnection disconnects the connection, which removes ShieldSwarm's
// rules from every connected zone or Web ACL, waits for the disconnect to
// finish, then deletes it.
func (c *client) deleteConnection(ctx context.Context, connector string, id uuid.UUID) error {
	name := c.connectionName(id)
	get := func() (*api.Connection, error) {
		conn, err := c.api.GetConnectorConnection(ctx, api.GetConnectionParams{ConnectorID: connector, Name: name})
		if api.IsNotFound(err) {
			return nil, nil
		}
		return conn, err
	}
	conn, err := get()
	if err != nil || conn == nil {
		return err
	}
	if conn.Status != api.ConnectionDisconnected && conn.Status != api.ConnectionDisconnecting {
		version := conn.Version
		_, err := retry(ctx, func() (*api.Connection, error) {
			return c.api.DisconnectConnectorConnection(ctx, api.DisconnectConnectionParams{
				ConnectorID: connector, Name: name, ExpectedVersion: version,
				IdempotencyKey: idempotencyKey("disconnect", id, version),
			})
		})
		if api.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("disconnect %s: %w", name, err)
		}
	}
	err = waitFor(ctx, name+" to disconnect", func() (bool, error) {
		conn, err = get()
		if err != nil || conn == nil {
			return true, err
		}
		return conn.Status == api.ConnectionDisconnected, nil
	})
	if err != nil || conn == nil {
		return err
	}
	_, err = retry(ctx, func() (struct{}, error) {
		return struct{}{}, c.api.DeleteConnectorConnection(ctx, api.DeleteConnectionParams{ConnectorID: connector, Name: name, ExpectedVersion: conn.Version})
	})
	if err != nil && !api.IsNotFound(err) {
		return fmt.Errorf("delete %s: %w", name, err)
	}
	return nil
}

func (c *client) setAlertCentre(ctx context.Context, connector, name string, version int64, enabled bool) (*api.Connection, error) {
	return c.api.SetConnectorAlertCentre(ctx, api.SetAlertCentreParams{ConnectorID: connector, Name: name, ExpectedVersion: version, Enabled: &enabled})
}

func alertCentre(conn *api.Connection) types.Bool {
	return types.BoolValue(conn.AlertCentreEnabled != nil && *conn.AlertCentreEnabled)
}
