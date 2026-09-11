package dashboard

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"zhiyuwaf/internal/config"
	"zhiyuwaf/internal/store"
)

// TestJWTSecretAppliedAfterRouterBuild pins the production start-up order:
// NewServer() builds the router and its auth middleware (main.go:115), then
// applyEnvOverrides() writes ZHIYU_WAF_JWT_SECRET into the very same config
// (main.go:125). Because tokens are signed by reading cfg lazily but were
// verified against a secret captured when the middleware was constructed,
// setting that variable — which docker-compose.yml does by default — produced
// a token that failed verification on the next request. Every authenticated
// call returned 401 right after a successful login.
func TestJWTSecretAppliedAfterRouterBuild(t *testing.T) {
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })

	hash, err := bcrypt.GenerateFromPassword([]byte("testpassword123"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetSetting("admin_password_hash", string(hash)); err != nil {
		t.Fatal(err)
	}

	cfg := config.DefaultConfig()
	cfg.Dashboard.JWTSecret = "secret-at-router-build"

	// The router is built inside NewServer, so the auth middleware sees the
	// pre-override secret exactly as it does in production.
	ds := NewServer(cfg, s)
	protected := ds.server.Handler

	// Simulate applyEnvOverrides() running after the server was constructed.
	cfg.Dashboard.JWTSecret = "secret-from-environment"

	ts := httptest.NewServer(protected)
	t.Cleanup(ts.Close)

	body, err := json.Marshal(map[string]string{"username": "admin", "password": "testpassword123"})
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Post(ts.URL+"/api/v1/auth/login", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(resp.Body)
		t.Fatalf("login failed (%d): %s", resp.StatusCode, string(raw))
	}

	var login struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&login); err != nil {
		t.Fatal(err)
	}
	if login.Token == "" {
		t.Fatal("login returned an empty token")
	}

	req, err := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/rules", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+login.Token)

	authed, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer authed.Body.Close()
	if authed.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(authed.Body)
		t.Fatalf("authenticated request rejected (%d) after the JWT secret was replaced from the environment: %s",
			authed.StatusCode, string(raw))
	}
}

// TestJWTAuthFuncReadsSecretPerRequest covers the lazy-read contract directly.
func TestJWTAuthFuncReadsSecretPerRequest(t *testing.T) {
	secret := "first"
	mw := JWTAuthFunc(func() string { return secret })

	token, err := GenerateToken(secret, "admin", "admin")
	if err != nil {
		t.Fatal(err)
	}

	call := func() int {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/rules", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
		})).ServeHTTP(rec, req)
		return rec.Code
	}

	if code := call(); code != http.StatusOK {
		t.Fatalf("expected token to verify against the current secret, got %d", code)
	}

	// Rotating the secret must invalidate tokens signed with the old one.
	secret = "second"
	if code := call(); code != http.StatusUnauthorized {
		t.Fatalf("expected stale token to be rejected after rotation, got %d", code)
	}

	rotated, err := GenerateToken(secret, "admin", "admin")
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/api/v1/rules", nil)
	req.Header.Set("Authorization", "Bearer "+rotated)
	rec := httptest.NewRecorder()
	mw(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})).ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected token signed with the rotated secret to verify, got %d", rec.Code)
	}
}
