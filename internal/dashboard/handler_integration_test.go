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
	"zhiyuwaf/internal/model"
	"zhiyuwaf/internal/store"
)

func setupTestServer(t *testing.T) (*httptest.Server, *store.Store) {
	t.Helper()
	s, err := store.NewStore(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte("testpassword123"), bcrypt.DefaultCost)
	s.SetSetting("admin_password_hash", string(hash))
	cfg := config.DefaultConfig()
	cfg.Dashboard.JWTSecret = "test-secret-key"
	ds := NewServer(cfg, s)
	ts := httptest.NewServer(ds.setupRouter())
	t.Cleanup(func() {
		ts.Close()
		s.Close()
	})
	return ts, s
}

func loginAndGetToken(t *testing.T, baseURL string) string {
	t.Helper()
	return loginAndGetTokenWithPassword(t, baseURL, "admin", "testpassword123")
}

func loginAndGetTokenWithPassword(t *testing.T, baseURL, username, password string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": username, "password": password})
	resp, err := http.Post(baseURL+"/api/v1/auth/login", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("login failed (%d): %s", resp.StatusCode, string(b))
	}
	var result map[string]string
	json.NewDecoder(resp.Body).Decode(&result)
	return result["token"]
}

func loginStatus(t *testing.T, baseURL, username, password string) int {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"username": username, "password": password})
	resp, err := http.Post(baseURL+"/api/v1/auth/login", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	return resp.StatusCode
}

func authGet(t *testing.T, url, token string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func authPost(t *testing.T, url, token string, body io.Reader) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("POST", url, body)
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func authDelete(t *testing.T, url, token string) *http.Response {
	t.Helper()
	req, _ := http.NewRequest("DELETE", url, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

func TestIntegrationLoginFlow(t *testing.T) {
	ts, _ := setupTestServer(t)

	// Wrong password
	body, _ := json.Marshal(map[string]string{"username": "admin", "password": "wrong"})
	resp, _ := http.Post(ts.URL+"/api/v1/auth/login", "application/json", bytes.NewReader(body))
	if resp.StatusCode != 401 {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}

	// Correct password
	token := loginAndGetToken(t, ts.URL)
	if token == "" {
		t.Fatal("expected token, got empty")
	}

	// Authenticated request
	resp = authGet(t, ts.URL+"/api/v1/stats", token)
	if resp.StatusCode != 200 {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	resp.Body.Close()

	// No token
	req, _ := http.NewRequest("GET", ts.URL+"/api/v1/stats", nil)
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != 401 {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestIntegrationChangePasswordUpdatesCurrentUser(t *testing.T) {
	ts, s := setupTestServer(t)

	oldHash, err := bcrypt.GenerateFromPassword([]byte("oldpassword123"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser(model.User{
		ID:           "admin-user",
		Username:     "admin",
		PasswordHash: string(oldHash),
		Role:         "admin",
	}); err != nil {
		t.Fatal(err)
	}

	token := loginAndGetTokenWithPassword(t, ts.URL, "admin", "oldpassword123")
	body, _ := json.Marshal(map[string]string{
		"old_password": "oldpassword123",
		"new_password": "newpassword123",
	})
	resp := authPost(t, ts.URL+"/api/v1/auth/password", token, bytes.NewReader(body))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("change password failed (%d): %s", resp.StatusCode, string(b))
	}

	if status := loginStatus(t, ts.URL, "admin", "oldpassword123"); status != http.StatusUnauthorized {
		t.Fatalf("old password should be rejected, got %d", status)
	}
	if status := loginStatus(t, ts.URL, "admin", "newpassword123"); status != http.StatusOK {
		t.Fatalf("new password should be accepted, got %d", status)
	}
}

func TestIntegrationRuleCRUD(t *testing.T) {
	ts, _ := setupTestServer(t)
	token := loginAndGetToken(t, ts.URL)

	// Create rule
	rule := map[string]interface{}{
		"name":            "Test Rule",
		"description":     "Integration test rule",
		"severity":        "high",
		"enabled":         true,
		"patterns":        []string{`test-pattern`},
		"match_locations": []string{"url"},
	}
	body, _ := json.Marshal(rule)
	resp := authPost(t, ts.URL+"/api/v1/rules", token, bytes.NewReader(body))
	if resp.StatusCode != 201 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("create rule failed (%d): %s", resp.StatusCode, string(b))
	}
	resp.Body.Close()

	// List rules
	resp = authGet(t, ts.URL+"/api/v1/rules", token)
	if resp.StatusCode != 200 {
		t.Fatalf("list rules failed: %d", resp.StatusCode)
	}
	var rules []map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&rules)
	resp.Body.Close()

	found := false
	var ruleID string
	for _, r := range rules {
		if r["name"] == "Test Rule" {
			found = true
			ruleID = r["id"].(string)
			break
		}
	}
	if !found {
		t.Fatal("created rule not found in list")
	}

	// Delete rule
	resp = authDelete(t, ts.URL+"/api/v1/rules/"+ruleID, token)
	if resp.StatusCode != 200 {
		t.Fatalf("delete rule failed: %d", resp.StatusCode)
	}
	resp.Body.Close()
}

func TestIntegrationIPListFlow(t *testing.T) {
	ts, _ := setupTestServer(t)
	token := loginAndGetToken(t, ts.URL)

	// Add IP
	ipEntry := map[string]string{"ip_address": "192.168.1.100", "list_type": "blacklist", "note": "test"}
	body, _ := json.Marshal(ipEntry)
	resp := authPost(t, ts.URL+"/api/v1/iplist", token, bytes.NewReader(body))
	if resp.StatusCode != 201 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("add IP failed (%d): %s", resp.StatusCode, string(b))
	}
	resp.Body.Close()

	// List IPs
	resp = authGet(t, ts.URL+"/api/v1/iplist?type=blacklist", token)
	if resp.StatusCode != 200 {
		t.Fatalf("list IPs failed: %d", resp.StatusCode)
	}
	var entries []map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&entries)
	resp.Body.Close()

	found := false
	for _, e := range entries {
		if e["ip_address"] == "192.168.1.100" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("added IP not found in list")
	}
}

func TestIntegrationBackupExport(t *testing.T) {
	ts, _ := setupTestServer(t)
	token := loginAndGetToken(t, ts.URL)

	resp := authGet(t, ts.URL+"/api/v1/backup/export", token)
	if resp.StatusCode != 200 {
		t.Fatalf("backup export failed: %d", resp.StatusCode)
	}
	var backup map[string]interface{}
	json.NewDecoder(resp.Body).Decode(&backup)
	resp.Body.Close()

	if backup["version"] == nil {
		t.Fatal("backup missing version field")
	}
	if backup["rules"] == nil {
		t.Fatal("backup missing rules field")
	}
}

func TestIntegrationSettingsFlow(t *testing.T) {
	ts, _ := setupTestServer(t)
	token := loginAndGetToken(t, ts.URL)

	// Get settings
	resp := authGet(t, ts.URL+"/api/v1/settings", token)
	if resp.StatusCode != 200 {
		t.Fatalf("get settings failed: %d", resp.StatusCode)
	}
	resp.Body.Close()

	// Update settings (PUT, not POST). ai_enabled is on the writable allowlist.
	settings := map[string]string{"ai_enabled": "true"}
	body, _ := json.Marshal(settings)
	req, _ := http.NewRequest("PUT", ts.URL+"/api/v1/settings", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	resp, _ = http.DefaultClient.Do(req)
	if resp.StatusCode != 200 {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("update settings failed (%d): %s", resp.StatusCode, string(b))
	}
	resp.Body.Close()

	// The value round-trips through the settings endpoint.
	resp = authGet(t, ts.URL+"/api/v1/settings", token)
	if resp.StatusCode != 200 {
		t.Fatalf("get settings after update failed: %d", resp.StatusCode)
	}
	var saved map[string]string
	if err := json.NewDecoder(resp.Body).Decode(&saved); err != nil {
		t.Fatalf("decode settings: %v", err)
	}
	resp.Body.Close()
	if saved["ai_enabled"] != "true" {
		t.Fatalf("settings update did not persist: %#v", saved)
	}
}

func TestIntegrationAdminLegacyPasswordRepairsStaleUserHash(t *testing.T) {
	ts, s := setupTestServer(t)

	staleHash, err := bcrypt.GenerateFromPassword([]byte("stale-password-123"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser(model.User{
		ID:           "stale-admin-user",
		Username:     "admin",
		PasswordHash: string(staleHash),
		Role:         "admin",
	}); err != nil {
		t.Fatal(err)
	}

	canonicalPassword := "canonical-password-123"
	canonicalHash, err := bcrypt.GenerateFromPassword([]byte(canonicalPassword), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetSetting("admin_password_hash", string(canonicalHash)); err != nil {
		t.Fatal(err)
	}

	// This reproduces the production failure: an existing users.admin hash is
	// stale while the initial-setup password lives in the legacy setting.
	if status := loginStatus(t, ts.URL, "admin", canonicalPassword); status != http.StatusOK {
		t.Fatalf("canonical setup password should log in, got %d", status)
	}

	user, err := s.GetUserByUsername("admin")
	if err != nil || user == nil {
		t.Fatalf("expected admin user after repair: %v", err)
	}
	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(canonicalPassword)); err != nil {
		t.Fatalf("expected stale user hash to be repaired: %v", err)
	}
	if status := loginStatus(t, ts.URL, "admin", "stale-password-123"); status != http.StatusUnauthorized {
		t.Fatalf("stale password should remain rejected, got %d", status)
	}
}

func TestSyncAdminPasswordHashUpdatesExistingAdmin(t *testing.T) {
	_, s := setupTestServer(t)
	oldHash, err := bcrypt.GenerateFromPassword([]byte("old-password-123"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CreateUser(model.User{ID: "sync-admin-user", Username: "admin", PasswordHash: string(oldHash), Role: "admin"}); err != nil {
		t.Fatal(err)
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte("new-password-123"), bcrypt.DefaultCost)
	if err != nil {
		t.Fatal(err)
	}

	ds := NewServer(config.DefaultConfig(), s)
	if err := ds.syncAdminPasswordHash(string(newHash)); err != nil {
		t.Fatal(err)
	}
	user, err := s.GetUserByUsername("admin")
	if err != nil || bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte("new-password-123")) != nil {
		t.Fatalf("expected admin user hash to be synchronized: %v", err)
	}
	storedHash, err := s.GetSetting("admin_password_hash")
	if err != nil || bcrypt.CompareHashAndPassword([]byte(storedHash), []byte("new-password-123")) != nil {
		t.Fatalf("expected legacy setting to be synchronized: %v", err)
	}
}
