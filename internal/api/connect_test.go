package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protowire"
)

func jwt(tenant string, n int32) string {
	payload, _ := json.Marshal(map[string]any{"tenant_id": tenant, "n": n})
	return "e30." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
}

func TestConnectUsesTenantAndDataZoneFromExchange(t *testing.T) {
	var issued atomic.Int32
	var dataZoneAuth atomic.Value
	var rotated atomic.Value
	dataZone := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dataZoneAuth.Store(r.Header.Get("Authorization"))
		switch r.URL.Path {
		case "/shieldswarm.integration.v1.IntegrationService/RotateConnectorCredential":
			body, _ := io.ReadAll(r.Body)
			req := decodeRotate(t, body)
			rotated.Store(req)
			w.Header().Set("Content-Type", "application/proto")
			_, _ = w.Write(encodeConnection(req.name, req.expectedVersion+1))
		case "/shieldswarm.integration.v1.IntegrationService/SetConnectorAlertCentre":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"code":"permission_denied","message":"permission denied"}`))
		case "/shieldswarm.integration.v1.IntegrationService/CreateConnectorConnection":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Request-ID", "verify-role")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"code":"permission_denied","message":"AWS role trust verification failed; check the principal, external ID and account"}`))
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"code":"not_found","message":"connection not found"}`))
		}
	}))
	defer dataZone.Close()
	control := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if r.URL.Path != "/shieldswarm.controlplane.v1.GlobalService/ExchangeApiKey" || r.Header.Get("Authorization") != "Bearer sk-secret" || body["workspace"] != "workspaces/w" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"code":"unauthenticated"}`))
			return
		}
		n := issued.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"bootstrap": map[string]any{
			"apiOrigin": dataZone.URL, "accessToken": jwt("org-acme", n), "expiresAt": time.Now().Add(5 * time.Minute).Format(time.RFC3339),
		}})
	}))
	defer control.Close()

	session, err := Connect(t.Context(), Config{Endpoint: control.URL, Workspace: "workspaces/w", APIKey: "sk-secret"})
	if err != nil || session.Tenant != "org-acme" {
		t.Fatalf("Connect = %+v, %v", session, err)
	}
	// Regional calls go to the Data Zone origin with the cached regional token.
	_, err = session.Integration.GetConnectorConnection(t.Context(), GetConnectionParams{ConnectorID: ConnectorCloudflare, Name: "tenants/org-acme/connectorConnections/x"})
	if !IsNotFound(err) {
		t.Fatalf("GetConnectorConnection error = %v, want not found", err)
	}
	if got := dataZoneAuth.Load(); got != "Bearer "+jwt("org-acme", 1) || issued.Load() != 1 {
		t.Fatalf("Data Zone Authorization = %v after %d exchanges", got, issued.Load())
	}

	// Rotation reaches the Data Zone's RotateConnectorCredential RPC with
	// every field the provider sets.
	name := "tenants/org-acme/connectorConnections/6f1c2a3b-4d5e-4f60-8a7b-9c0d1e2f3a4b"
	conn, err := session.Integration.RotateConnectorCredential(t.Context(), RotateCredentialParams{
		ConnectorID: ConnectorCloudflare, Name: name, ExpectedVersion: 3, IdempotencyKey: "terraform:rotate:x:3",
		Values: []FieldValue{{FieldID: "api-token", Value: []byte("new-token")}},
	})
	if err != nil || conn.Name != name || conn.Version != 4 || conn.Status != ConnectionActive {
		t.Fatalf("RotateConnectorCredential = %+v, %v", conn, err)
	}
	want := rotateRequest{connectorID: ConnectorCloudflare, name: name, expectedVersion: 3, idempotencyKey: "terraform:rotate:x:3", fieldID: "api-token", value: "new-token"}
	if got := rotated.Load(); got != want {
		t.Fatalf("server received %+v, want %+v", got, want)
	}

	enabled := true
	_, err = session.Integration.SetConnectorAlertCentre(t.Context(), SetAlertCentreParams{ConnectorID: ConnectorCloudflare, Name: name, ExpectedVersion: 4, Enabled: &enabled})
	if !IsPermissionDenied(err) || !IsCapabilityDenied(err) || IsAWSRoleTrustFailure(err) {
		t.Fatalf("SetConnectorAlertCentre error = %v, want a capability denial", err)
	}

	_, err = session.Integration.CreateConnectorConnection(t.Context(), CreateConnectionParams{
		ConnectorID: ConnectorAWSWAF, AuthenticationMethodID: "assume-role",
		Name: name, DisplayName: "test", IdempotencyKey: "terraform:verify:test",
		FieldValues: []FieldValue{{FieldID: "role-arn", Value: []byte("arn:aws:iam::123456789012:role/test")}},
	})
	if !IsAWSRoleTrustFailure(err) || IsCapabilityDenied(err) || !strings.Contains(err.Error(), "verify-role") {
		t.Fatalf("CreateConnectorConnection error = %v, want a role trust failure with its request ID", err)
	}

	_, err = Connect(t.Context(), Config{Endpoint: control.URL, Workspace: "workspaces/w", APIKey: "sk-wrong"})
	if !errors.Is(err, ErrKeyRejected) || strings.Contains(err.Error(), "sk-wrong") {
		t.Fatalf("rejected key error = %v", err)
	}
}

type rotateRequest struct {
	connectorID, name, idempotencyKey, fieldID, value string
	expectedVersion                                   int64
}

// decodeRotate reads RotateConnectorCredentialRequest by field number; the
// SDK's generated messages are internal to it.
func decodeRotate(t *testing.T, b []byte) rotateRequest {
	var r rotateRequest
	for len(b) > 0 {
		num, typ, n := protowire.ConsumeTag(b)
		b = b[n:]
		switch {
		case typ == protowire.VarintType:
			v, n := protowire.ConsumeVarint(b)
			b = b[n:]
			if num == 3 {
				r.expectedVersion = int64(v)
			}
		case typ == protowire.BytesType:
			v, n := protowire.ConsumeBytes(b)
			b = b[n:]
			switch num {
			case 1:
				r.connectorID = string(v)
			case 2:
				r.name = string(v)
			case 4:
				r.idempotencyKey = string(v)
			case 5:
				for len(v) > 0 {
					fnum, _, fn := protowire.ConsumeTag(v)
					fv, vn := protowire.ConsumeBytes(v[fn:])
					v = v[fn+vn:]
					if fnum == 1 {
						r.fieldID = string(fv)
					} else {
						r.value = string(fv)
					}
				}
			}
		default:
			t.Fatalf("unexpected wire type %v for field %d", typ, num)
		}
	}
	return r
}

// encodeConnection builds RotateConnectorCredentialResponse{connection}.
func encodeConnection(name string, version int64) []byte {
	var c []byte
	c = protowire.AppendTag(c, 1, protowire.BytesType)
	c = protowire.AppendString(c, name)
	c = protowire.AppendTag(c, 2, protowire.BytesType)
	c = protowire.AppendString(c, "Cloudflare")
	c = protowire.AppendTag(c, 3, protowire.BytesType)
	c = protowire.AppendString(c, "api-token")
	c = protowire.AppendTag(c, 4, protowire.VarintType)
	c = protowire.AppendVarint(c, 2) // active
	c = protowire.AppendTag(c, 5, protowire.VarintType)
	c = protowire.AppendVarint(c, uint64(version))
	var out []byte
	out = protowire.AppendTag(out, 1, protowire.BytesType)
	return protowire.AppendBytes(out, c)
}
