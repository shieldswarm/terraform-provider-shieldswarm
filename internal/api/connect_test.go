package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func jwt(tenant string, n int32) string {
	payload, _ := json.Marshal(map[string]any{"tenant_id": tenant, "n": n})
	return "e30." + base64.RawURLEncoding.EncodeToString(payload) + ".sig"
}

func TestConnectUsesTenantAndDataZoneFromExchange(t *testing.T) {
	var issued atomic.Int32
	var dataZoneAuth atomic.Value
	dataZone := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dataZoneAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"code":"not_found","message":"connection not found"}`))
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
	if _, err := session.Integration.RotateConnectorCredential(t.Context(), RotateCredentialParams{}); !errors.Is(err, ErrRotationUnsupported) {
		t.Fatalf("RotateConnectorCredential = %v", err)
	}

	_, err = Connect(t.Context(), Config{Endpoint: control.URL, Workspace: "workspaces/w", APIKey: "sk-wrong"})
	if !errors.Is(err, ErrKeyRejected) || strings.Contains(err.Error(), "sk-wrong") {
		t.Fatalf("rejected key error = %v", err)
	}
}
