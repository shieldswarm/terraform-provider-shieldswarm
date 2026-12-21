// Package api is the provider's only dependency on the ShieldSwarm Go SDK.
//
// It depends on github.com/shieldswarm/shieldswarm-go; nothing else in the
// provider imports the SDK.
package api

import (
	"context"
	"errors"

	shieldswarm "github.com/shieldswarm/shieldswarm-go"
	"github.com/shieldswarm/shieldswarm-go/integration"
)

// Connector IDs the provider manages.
const (
	ConnectorCloudflare = "cloudflare-waf"
	ConnectorAWSWAF     = "aws-waf"
)

type (
	Connection                 = integration.ConnectorConnection
	ConnectionStatus           = integration.ConnectorConnectionStatus
	RoleSetup                  = integration.ConnectorRoleSetup
	Installation               = integration.ConnectorInstallation
	InstallationStatus         = integration.ConnectorInstallationStatus
	InstallationInput          = integration.ConnectorInstallationInput
	InstallationResult         = integration.ConnectorInstallationResult
	InstallationFailure        = integration.ConnectorInstallationFailure
	FieldValue                 = integration.ConnectorFieldValue
	SetupFieldValue            = integration.ConnectorSetupFieldValue
	SetupSection               = integration.ConnectorSetupSection
	SetupValue                 = integration.ConnectorSetupValue
	EnforcementPoint           = integration.EnforcementPoint
	PrepareConnectionParams    = integration.PrepareConnectorConnectionParams
	CreateConnectionParams     = integration.CreateConnectorConnectionParams
	GetConnectionParams        = integration.GetConnectorConnectionParams
	SetAlertCentreParams       = integration.SetConnectorAlertCentreParams
	DisconnectConnectionParams = integration.DisconnectConnectorConnectionParams
	DeleteConnectionParams     = integration.DeleteConnectorConnectionParams
	CreateInstallationsParams  = integration.CreateConnectorInstallationsParams
	GetInstallationParams      = integration.GetConnectorInstallationParams
	RemoveInstallationParams   = integration.RemoveConnectorInstallationParams
	SetNicknameParams          = integration.SetEnforcementPointNicknameParams
	RotateCredentialParams     = integration.RotateConnectorCredentialParams
	Error                      = shieldswarm.Error
)

const (
	ConnectionPending       = integration.ConnectorConnectionStatusPending
	ConnectionActive        = integration.ConnectorConnectionStatusActive
	ConnectionDisconnected  = integration.ConnectorConnectionStatusDisconnected
	ConnectionFailed        = integration.ConnectorConnectionStatusFailed
	ConnectionDisconnecting = integration.ConnectorConnectionStatusDisconnecting

	InstallationPending   = integration.ConnectorInstallationStatusPending
	InstallationActive    = integration.ConnectorInstallationStatusActive
	InstallationFailed    = integration.ConnectorInstallationStatusFailed
	InstallationRemoved   = integration.ConnectorInstallationStatusRemoved
	InstallationRemoving  = integration.ConnectorInstallationStatusRemoving
	InstallationSuspended = integration.ConnectorInstallationStatusSuspended

	FailureUnspecified = integration.ConnectorInstallationFailureUnspecified
)

// Integration is the subset of the integration service the provider calls;
// *integration.Service satisfies it.
type Integration interface {
	PrepareConnectorConnection(context.Context, PrepareConnectionParams) (*Connection, error)
	CreateConnectorConnection(context.Context, CreateConnectionParams) (*Connection, error)
	GetConnectorConnection(context.Context, GetConnectionParams) (*Connection, error)
	SetConnectorAlertCentre(context.Context, SetAlertCentreParams) (*Connection, error)
	DisconnectConnectorConnection(context.Context, DisconnectConnectionParams) (*Connection, error)
	DeleteConnectorConnection(context.Context, DeleteConnectionParams) error
	CreateConnectorInstallations(context.Context, CreateInstallationsParams) ([]InstallationResult, error)
	GetConnectorInstallation(context.Context, GetInstallationParams) (*Installation, error)
	RemoveConnectorInstallation(context.Context, RemoveInstallationParams) (*Installation, error)
	SetEnforcementPointNickname(context.Context, SetNicknameParams) (*EnforcementPoint, error)
	RotateConnectorCredential(context.Context, RotateCredentialParams) (*Connection, error)
}

// Session is an authenticated connection to one workspace's Data Zone.
type Session struct {
	// Tenant is the tenant segment of every resource name, read from the
	// exchanged regional token.
	Tenant      string
	Integration Integration
}

// Config selects the workspace and credentials.
type Config struct {
	Endpoint  string
	Workspace string
	APIKey    string
}

// ErrKeyRejected never includes the key.
var ErrKeyRejected = errors.New("ShieldSwarm rejected the API key for this workspace: check api_key, workspace and that the service account key is active")

// Connect exchanges the API key and returns a session for the workspace. The
// SDK sends regional calls to the Data Zone origin the exchange returns.
func Connect(ctx context.Context, cfg Config) (*Session, error) {
	client, err := shieldswarm.NewClient(
		shieldswarm.WithAPIKeyExchange(cfg.Endpoint, cfg.Workspace, cfg.APIKey),
		shieldswarm.WithoutTelemetry(),
	)
	if err != nil {
		return nil, err
	}
	tenant, err := client.TenantID(ctx)
	if errors.Is(err, shieldswarm.ErrAPIKeyRejected) {
		return nil, ErrKeyRejected
	}
	if err != nil {
		return nil, err
	}
	return &Session{Tenant: tenant, Integration: client.Integration}, nil
}

// IsNotFound reports whether err is the API's not-found error.
func IsNotFound(err error) bool { return hasCode(err, shieldswarm.ErrorCodeNotFound) }

// IsConflict reports a version or state conflict.
func IsConflict(err error) bool { return hasCode(err, shieldswarm.ErrorCodeConflict) }

// IsInvalidArgument reports a request the API will never accept.
func IsInvalidArgument(err error) bool { return hasCode(err, shieldswarm.ErrorCodeInvalidArgument) }

// IsPermissionDenied reports that the caller lacks a capability.
func IsPermissionDenied(err error) bool { return hasCode(err, shieldswarm.ErrorCodePermissionDenied) }

// IsUnavailable reports a transient failure that is safe to retry with the
// same idempotency key.
func IsUnavailable(err error) bool { return hasCode(err, shieldswarm.ErrorCodeUnavailable) }

func hasCode(err error, code shieldswarm.ErrorCode) bool {
	var e *shieldswarm.Error
	return errors.As(err, &e) && e.Code == code
}

// NotFoundError builds the error the API returns for missing resources. Fakes use it.
func NotFoundError() error { return &Error{Code: shieldswarm.ErrorCodeNotFound, Message: "not found"} }

// PermissionDeniedError builds the error for a missing capability. Fakes use it.
func PermissionDeniedError() error {
	return &Error{Code: shieldswarm.ErrorCodePermissionDenied, Message: "permission denied"}
}

// ConflictError builds a conflict error. Fakes use it.
func ConflictError(msg string) error {
	return &Error{Code: shieldswarm.ErrorCodeConflict, Message: msg}
}

// UnavailableError builds a transient error. Fakes use it.
func UnavailableError() error {
	return &Error{Code: shieldswarm.ErrorCodeUnavailable, Message: "unavailable"}
}
