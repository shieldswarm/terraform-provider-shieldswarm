package provider

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/shieldswarm/terraform-provider-shieldswarm/internal/api"
)

const fakeTenant = "acme"

// fakeAPI models the connector API closely enough to exercise ordering,
// versions, idempotency and asynchronous teardown.
type fakeAPI struct {
	mu            sync.Mutex
	connections   map[string]*fakeConnection
	installations map[string]*fakeInstallation
	replies       map[string]any  // idempotency key -> first reply
	calls         []string        // "Method key"
	failNext      map[string]int  // method -> transient failures to inject
	verifyErrors  []error         // consecutive AWS or Azure verification responses before success
	denied        map[string]bool // methods the service account key may not call
}

type fakeConnection struct {
	connector   string
	conn        api.Connection
	inputs      map[string]any
	token       string
	roleARN     string
	generations int
	reads       int
}

type fakeInstallation struct {
	connector string
	inst      api.Installation
	nickname  string
	reads     int
}

func newFakeAPI() *fakeAPI {
	return &fakeAPI{connections: map[string]*fakeConnection{}, installations: map[string]*fakeInstallation{}, replies: map[string]any{}, failNext: map[string]int{}, denied: map[string]bool{}}
}

func (f *fakeAPI) connect(context.Context, api.Config) (*api.Session, error) {
	return &api.Session{Tenant: fakeTenant, Integration: f}, nil
}

func (f *fakeAPI) record(method, key string) error {
	f.calls = append(f.calls, strings.TrimSpace(method+" "+key))
	if f.denied[method] {
		return api.PermissionDeniedError()
	}
	if f.failNext[method] > 0 {
		f.failNext[method]--
		return api.UnavailableError()
	}
	return nil
}

func (f *fakeAPI) replay(key string) (any, bool) {
	v, ok := f.replies[key]
	return v, ok
}

func (f *fakeAPI) callsTo(method string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		if strings.HasPrefix(c, method+" ") || c == method {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeAPI) connection(name string) *fakeConnection {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.connections[name]
}

func cp[T any](v T) *T { return &v }

func (f *fakeAPI) PrepareConnectorConnection(_ context.Context, p api.PrepareConnectionParams) (*api.Connection, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("PrepareConnectorConnection", p.IdempotencyKey); err != nil {
		return nil, err
	}
	if v, ok := f.replay(p.IdempotencyKey); ok {
		return cp(*v.(*api.Connection)), nil
	}
	if p.ConnectorID != api.ConnectorAWSWAF || p.AuthenticationMethodID != "assume-role" || f.connections[p.Name] != nil {
		return nil, &api.Error{Code: "invalid_argument", Message: "bad prepare"}
	}
	fields := map[string]string{}
	for _, v := range p.Values {
		fields[v.FieldID] = v.Value
	}
	if fields["provisioning-method"] != "manual" {
		return nil, &api.Error{Code: "invalid_argument", Message: "provisioning-method must be manual"}
	}
	profile := fields["permission-profile"]
	if profile != "standard" && profile != "tagged" && profile != "exact-arns" {
		return nil, &api.Error{Code: "invalid_argument", Message: "bad permission-profile " + profile}
	}
	split := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '\n' })
	}
	c := &fakeConnection{connector: p.ConnectorID, conn: api.Connection{
		Name: p.Name, DisplayName: p.DisplayName, AuthenticationMethodID: p.AuthenticationMethodID,
		Status: api.ConnectionPending, Version: 1, AlertCentreEnabled: p.AlertCentreEnabled,
	}, inputs: map[string]any{
		"account_id": fields["account-id"], "regions": split(fields["regions"]), "include_cloudfront": fields["include-cloudfront"] == "true",
		"permission_profile": profile, "allowed_web_acl_arns": split(fields["allowed-web-acl-arns"]),
	}}
	f.connections[p.Name] = c
	out := f.view(c)
	f.replies[p.IdempotencyKey] = out
	return cp(*out), nil
}

// view returns what GetConnectorConnection shows: the role setup while the
// connection is pending or active, with the verified role once active.
func (f *fakeAPI) view(c *fakeConnection) *api.Connection {
	out := c.conn
	if c.connector == api.ConnectorAWSWAF && (c.conn.Status == api.ConnectionPending || c.conn.Status == api.ConnectionActive) {
		id := c.conn.Name[strings.LastIndex(c.conn.Name, "/")+1:]
		setup := &api.RoleSetup{TrustedPrincipalArn: "arn:aws:iam::999999999999:role/shieldswarm", ExternalID: "ext-" + id}
		if c.inputs["permission_profile"] == "tagged" {
			setup.TagKey, setup.TagValue = "shieldswarm:connection", id
		}
		inputs, _ := json.Marshal(c.inputs)
		setup.RoleArn = c.roleARN
		setup.Instructions = []api.SetupSection{{Title: "Manual / Terraform instructions", Values: []api.SetupValue{{Label: "Terraform inputs", Value: string(inputs)}}}}
		out.RoleSetup = setup
	}
	return &out
}

func (f *fakeAPI) CreateConnectorConnection(_ context.Context, p api.CreateConnectionParams) (*api.Connection, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("CreateConnectorConnection", p.IdempotencyKey); err != nil {
		return nil, err
	}
	if v, ok := f.replay(p.IdempotencyKey); ok {
		return cp(*v.(*api.Connection)), nil
	}
	var out *api.Connection
	switch p.ConnectorID {
	case api.ConnectorCloudflare:
		if p.AuthenticationMethodID != "api-token" || len(p.FieldValues) != 1 || p.FieldValues[0].FieldID != "api-token" || f.connections[p.Name] != nil {
			return nil, &api.Error{Code: "invalid_argument", Message: "bad create"}
		}
		c := &fakeConnection{connector: p.ConnectorID, token: string(p.FieldValues[0].Value), generations: 1, conn: api.Connection{
			Name: p.Name, DisplayName: p.DisplayName, AuthenticationMethodID: "api-token", Status: api.ConnectionActive, Version: 1, AlertCentreEnabled: p.AlertCentreEnabled,
		}}
		f.connections[p.Name] = c
		out = f.view(c)
	case api.ConnectorAWSWAF:
		c := f.connections[p.Name]
		if c == nil {
			return nil, api.NotFoundError()
		}
		if len(p.FieldValues) != 1 || p.FieldValues[0].FieldID != "role-arn" || p.DisplayName != c.conn.DisplayName {
			return nil, &api.Error{Code: "invalid_argument", Message: "bad verification"}
		}
		if len(f.verifyErrors) > 0 {
			err := f.verifyErrors[0]
			f.verifyErrors = f.verifyErrors[1:]
			return nil, err
		}
		if c.conn.Status == api.ConnectionPending {
			c.conn.Status, c.conn.Version, c.roleARN = api.ConnectionActive, c.conn.Version+1, string(p.FieldValues[0].Value)
		}
		out = f.view(c)
	case api.ConnectorAzureWAF:
		fields := map[string]string{}
		for _, v := range p.FieldValues {
			fields[v.FieldID] = string(v.Value)
		}
		if p.AuthenticationMethodID != "credentials" || len(p.FieldValues) != 5 || len(fields) != 5 || f.connections[p.Name] != nil {
			return nil, &api.Error{Code: "invalid_argument", Message: "bad create"}
		}
		if len(f.verifyErrors) > 0 {
			err := f.verifyErrors[0]
			f.verifyErrors = f.verifyErrors[1:]
			return nil, err
		}
		c := &fakeConnection{connector: p.ConnectorID, token: fields["client-secret"], generations: 1, conn: api.Connection{
			Name: p.Name, DisplayName: p.DisplayName, AuthenticationMethodID: "credentials", Status: api.ConnectionActive, Version: 1, AlertCentreEnabled: p.AlertCentreEnabled,
		}, inputs: map[string]any{}}
		for _, k := range []string{"subscription-id", "resource-group", "directory-id", "client-id"} {
			c.inputs[k] = fields[k]
		}
		f.connections[p.Name] = c
		out = f.view(c)
	default:
		return nil, &api.Error{Code: "invalid_argument", Message: "unknown connector"}
	}
	f.replies[p.IdempotencyKey] = out
	return cp(*out), nil
}

func (f *fakeAPI) GetConnectorConnection(_ context.Context, p api.GetConnectionParams) (*api.Connection, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.connections[p.Name]
	if c == nil || c.connector != p.ConnectorID {
		return nil, api.NotFoundError()
	}
	c.reads++
	if c.conn.Status == api.ConnectionDisconnecting && c.reads > 1 {
		c.conn.Status, c.conn.Version = api.ConnectionDisconnected, c.conn.Version+1
	}
	return f.view(c), nil
}

func (f *fakeAPI) SetConnectorAlertCentre(_ context.Context, p api.SetAlertCentreParams) (*api.Connection, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("SetConnectorAlertCentre", fmt.Sprint(p.ExpectedVersion)); err != nil {
		return nil, err
	}
	c := f.connections[p.Name]
	if c == nil {
		return nil, api.NotFoundError()
	}
	if c.conn.Version != p.ExpectedVersion {
		return nil, api.ConflictError("version mismatch")
	}
	c.conn.AlertCentreEnabled, c.conn.Version = p.Enabled, c.conn.Version+1
	return f.view(c), nil
}

func (f *fakeAPI) DisconnectConnectorConnection(_ context.Context, p api.DisconnectConnectionParams) (*api.Connection, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("DisconnectConnectorConnection", p.IdempotencyKey); err != nil {
		return nil, err
	}
	c := f.connections[p.Name]
	if c == nil {
		return nil, api.NotFoundError()
	}
	if c.conn.Version != p.ExpectedVersion {
		return nil, api.ConflictError("version mismatch")
	}
	c.conn.Status, c.conn.Version, c.reads = api.ConnectionDisconnecting, c.conn.Version+1, 0
	for _, i := range f.installations {
		if strings.HasPrefix(i.inst.Name, p.Name+"/") {
			i.inst.Status = api.InstallationRemoved
		}
	}
	return f.view(c), nil
}

func (f *fakeAPI) DeleteConnectorConnection(_ context.Context, p api.DeleteConnectionParams) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("DeleteConnectorConnection", fmt.Sprint(p.ExpectedVersion)); err != nil {
		return err
	}
	c := f.connections[p.Name]
	if c == nil {
		return api.NotFoundError()
	}
	if c.conn.Status != api.ConnectionDisconnected || c.conn.Version != p.ExpectedVersion {
		return api.ConflictError("not disconnected")
	}
	delete(f.connections, p.Name)
	return nil
}

func (f *fakeAPI) CreateConnectorInstallations(_ context.Context, p api.CreateInstallationsParams) ([]api.InstallationResult, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("CreateConnectorInstallations", p.IdempotencyKey); err != nil {
		return nil, err
	}
	if v, ok := f.replay(p.IdempotencyKey); ok {
		return v.([]api.InstallationResult), nil
	}
	c := f.connections[p.Parent]
	if c == nil || c.connector != p.ConnectorID {
		return nil, api.NotFoundError()
	}
	if c.conn.Status != api.ConnectionActive {
		return nil, api.ConflictError("connection is " + c.conn.Status.String())
	}
	var out []api.InstallationResult
	for _, in := range p.Installations {
		// Like the platform, accept an Azure policy only by the exact ID Azure
		// lists, in the connection's subscription and resource group.
		azureScope := fmt.Sprintf("/subscriptions/%s/resourceGroups/%s/providers/Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/", c.inputs["subscription-id"], c.inputs["resource-group"])
		if strings.HasPrefix(in.ResourceID, "denied") || (p.ConnectorID == api.ConnectorAzureWAF && !strings.HasPrefix(in.ResourceID, azureScope)) {
			out = append(out, api.InstallationResult{ResourceID: in.ResourceID, Failure: 4})
			continue
		}
		i := &fakeInstallation{connector: p.ConnectorID, inst: api.Installation{Name: in.Name, ResourceID: in.ResourceID, DisplayName: "provider name " + in.ResourceID, Status: api.InstallationPending, Health: "ok", Version: 1}}
		f.installations[in.Name] = i
		out = append(out, api.InstallationResult{ResourceID: in.ResourceID, Installation: cp(i.inst)})
	}
	f.replies[p.IdempotencyKey] = out
	return out, nil
}

func (f *fakeAPI) GetConnectorInstallation(_ context.Context, p api.GetInstallationParams) (*api.Installation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	i := f.installations[p.Name]
	if i == nil || i.connector != p.ConnectorID {
		return nil, api.NotFoundError()
	}
	i.reads++
	switch {
	case i.inst.Status == api.InstallationPending && i.reads > 1:
		i.inst.Status, i.inst.Version = api.InstallationActive, i.inst.Version+1
	case i.inst.Status == api.InstallationRemoving && i.reads > 1:
		i.inst.Status, i.inst.Version = api.InstallationRemoved, i.inst.Version+1
	}
	out := i.inst
	out.Nickname = cp(i.nickname)
	return &out, nil
}

func (f *fakeAPI) RemoveConnectorInstallation(_ context.Context, p api.RemoveInstallationParams) (*api.Installation, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("RemoveConnectorInstallation", fmt.Sprint(p.ExpectedVersion)); err != nil {
		return nil, err
	}
	i := f.installations[p.Name]
	if i == nil {
		return nil, api.NotFoundError()
	}
	if i.inst.Version != p.ExpectedVersion {
		return nil, api.ConflictError("version mismatch")
	}
	i.inst.Status, i.inst.Version, i.reads = api.InstallationRemoving, i.inst.Version+1, 0
	return cp(i.inst), nil
}

func (f *fakeAPI) SetEnforcementPointNickname(_ context.Context, p api.SetNicknameParams) (*api.EnforcementPoint, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("SetEnforcementPointNickname", p.Nickname); err != nil {
		return nil, err
	}
	i := f.installations[p.Name]
	if i == nil {
		return nil, api.NotFoundError()
	}
	if i.nickname != p.ExpectedNickname {
		return nil, api.ConflictError("nickname changed")
	}
	i.nickname = p.Nickname
	return &api.EnforcementPoint{Name: p.Name, Nickname: &i.nickname}, nil
}

func (f *fakeAPI) RotateConnectorCredential(_ context.Context, p api.RotateCredentialParams) (*api.Connection, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if err := f.record("RotateConnectorCredential", p.IdempotencyKey); err != nil {
		return nil, err
	}
	if v, ok := f.replay(p.IdempotencyKey); ok {
		return cp(*v.(*api.Connection)), nil
	}
	c := f.connections[p.Name]
	if c == nil {
		return nil, api.NotFoundError()
	}
	if c.connector == api.ConnectorAzureWAF {
		return nil, &api.Error{Code: "unknown", Message: "connector does not support credential rotation"}
	}
	if c.conn.Version != p.ExpectedVersion {
		return nil, api.ConflictError("version mismatch")
	}
	c.token, c.generations, c.conn.Version = string(p.Values[0].Value), c.generations+1, c.conn.Version+1
	out := f.view(c)
	f.replies[p.IdempotencyKey] = out
	return cp(*out), nil
}
