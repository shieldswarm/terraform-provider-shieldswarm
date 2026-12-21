package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	shieldswarm "github.com/shieldswarm/platform/regional/sdk/go/sdk"
)

// apiKeyExchange stands in for ENG-704's
// shieldswarm.WithAPIKeyExchange(endpoint, workspace, key): it trades the key
// for a regional token through the control plane's ExchangeApiKey RPC, caches
// it until 60 seconds before expiry, and refreshes under a lock.
//
// The provider also needs the token's tenant to build resource names, which
// the ENG-704 option does not expose; swap this type for the SDK option once
// it does.
type apiKeyExchange struct {
	endpoint, workspace, key string
	http                     *http.Client
	now                      func() time.Time

	mu    sync.Mutex
	cache bootstrap
}

type bootstrap struct {
	origin, token, tenant string
	expires               time.Time
}

const refreshMargin = 60 * time.Second

func newAPIKeyExchange(endpoint, workspace, key string, client *http.Client) *apiKeyExchange {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &apiKeyExchange{endpoint: strings.TrimRight(endpoint, "/"), workspace: workspace, key: key, http: client, now: time.Now}
}

// Credential implements shieldswarm.CredentialProvider.
func (e *apiKeyExchange) Credential(ctx context.Context, _ shieldswarm.CredentialRequest) (string, error) {
	b, err := e.current(ctx)
	if err != nil {
		return "", err
	}
	return b.token, nil
}

func (e *apiKeyExchange) current(ctx context.Context) (bootstrap, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cache.token != "" && e.now().Add(refreshMargin).Before(e.cache.expires) {
		return e.cache, nil
	}
	b, err := e.exchange(ctx)
	if err != nil {
		return bootstrap{}, err
	}
	e.cache = b
	return b, nil
}

// ErrKeyRejected never includes the key.
var ErrKeyRejected = errors.New("ShieldSwarm rejected the API key for this workspace: check api_key, workspace and that the service account key is active")

func (e *apiKeyExchange) exchange(ctx context.Context) (bootstrap, error) {
	body, _ := json.Marshal(map[string]string{"workspace": e.workspace})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.endpoint+"/shieldswarm.controlplane.v1.GlobalService/ExchangeApiKey", bytes.NewReader(body))
	if err != nil {
		return bootstrap{}, fmt.Errorf("exchange API key: invalid endpoint %q", e.endpoint)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Connect-Protocol-Version", "1")
	req.Header.Set("Authorization", "Bearer "+e.key)
	res, err := e.http.Do(req)
	if err != nil {
		// Transport errors carry the URL, never the header.
		return bootstrap{}, fmt.Errorf("exchange API key: %w", err)
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		return bootstrap{}, ErrKeyRejected
	}
	if res.StatusCode != http.StatusOK {
		return bootstrap{}, fmt.Errorf("exchange API key: control plane returned HTTP %d", res.StatusCode)
	}
	var out struct {
		Bootstrap struct {
			APIOrigin   string    `json:"apiOrigin"`
			AccessToken string    `json:"accessToken"`
			ExpiresAt   time.Time `json:"expiresAt"`
		} `json:"bootstrap"`
	}
	if err := json.NewDecoder(res.Body).Decode(&out); err != nil {
		return bootstrap{}, errors.New("exchange API key: malformed response")
	}
	b := out.Bootstrap
	if b.APIOrigin == "" || b.AccessToken == "" {
		return bootstrap{}, errors.New("exchange API key: response has no Data Zone origin or token")
	}
	tenant, err := tokenTenant(b.AccessToken)
	if err != nil {
		return bootstrap{}, err
	}
	return bootstrap{origin: b.APIOrigin, token: b.AccessToken, tenant: tenant, expires: b.ExpiresAt}, nil
}

// tokenTenant reads the tenant_id claim. The Data Zone verifies the token; the
// provider only needs the value to name resources.
func tokenTenant(token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", errors.New("exchange API key: regional token is not a JWT")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", errors.New("exchange API key: regional token payload is malformed")
	}
	var claims struct {
		TenantID string `json:"tenant_id"`
	}
	if json.Unmarshal(payload, &claims) != nil || claims.TenantID == "" {
		return "", errors.New("exchange API key: regional token has no tenant_id claim")
	}
	return claims.TenantID, nil
}
