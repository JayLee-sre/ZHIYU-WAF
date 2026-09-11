package dashboard

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// TestSettingsEndpointRejectsProtectedAndUnknownKeys pins the allowlist: the
// generic settings endpoint may only persist reviewed keys, and a request
// containing anything else must be refused as a whole rather than partially
// applied.
func TestSettingsEndpointRejectsProtectedAndUnknownKeys(t *testing.T) {
	ts, st := setupTestServer(t)

	token, err := GenerateToken(testJWTSecret, "admin", "admin")
	if err != nil {
		t.Fatal(err)
	}

	put := func(body string) int {
		t.Helper()
		req, err := http.NewRequest(http.MethodPut, ts.URL+"/api/v1/settings", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")

		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}

	stored := func(key string) string {
		t.Helper()
		value, err := st.GetSetting(key)
		if err != nil {
			t.Fatal(err)
		}
		return value
	}

	// Clearing the setup flag would re-open the unauthenticated setup wizard,
	// which can reset the administrator password.
	if code := put(`{"setup_done":"false"}`); code != http.StatusBadRequest {
		t.Fatalf("setup_done write should be rejected, got %d", code)
	}
	if got := stored("setup_done"); got == "false" {
		t.Fatal("setup_done was modified through the settings endpoint")
	}

	// The base URL decides where the provider API key is sent, and has its own
	// validated endpoint.
	if code := put(`{"ai_openai_base_url":"https://attacker.example"}`); code != http.StatusBadRequest {
		t.Fatalf("ai_openai_base_url write should be rejected, got %d", code)
	}
	if got := stored("ai_openai_base_url"); got == "https://attacker.example" {
		t.Fatal("ai_openai_base_url was modified through the settings endpoint")
	}

	// Unknown keys are refused instead of being stored unreviewed.
	if code := put(`{"totally_unknown":"1"}`); code != http.StatusBadRequest {
		t.Fatalf("unknown key should be rejected, got %d", code)
	}
	if got := stored("totally_unknown"); got != "" {
		t.Fatalf("unknown key was persisted: %q", got)
	}

	// A request mixing a valid and an invalid key must not be partially applied.
	if code := put(`{"ai_enabled":"true","totally_unknown":"1"}`); code != http.StatusBadRequest {
		t.Fatalf("mixed request should be rejected, got %d", code)
	}
	if got := stored("ai_enabled"); got != "" {
		t.Fatalf("a rejected request was partially applied, ai_enabled=%q", got)
	}

	// A supported key is accepted and persisted.
	if code := put(`{"ai_enabled":"true"}`); code != http.StatusOK {
		t.Fatalf("supported key should be accepted, got %d", code)
	}
	if got := stored("ai_enabled"); got != "true" {
		t.Fatalf("supported key was not persisted, got %q", got)
	}
}

// TestAIBaseURLValidationRejectsNonHTTPEndpoints covers the values that would
// otherwise redirect the provider API key to something other than an HTTP API.
func TestAIBaseURLValidationRejectsNonHTTPEndpoints(t *testing.T) {
	bad := []string{
		"file:///etc/passwd",
		"gopher://127.0.0.1:11211/",
		"ftp://example.com",
		"https://",
	}
	for _, value := range bad {
		if err := validateAIBaseURL(value); err == nil {
			t.Errorf("expected %q to be rejected", value)
		}
	}

	good := []string{
		"",
		"https://api.openai.com/v1",
		"http://127.0.0.1:11434/v1",
		"  https://api.openai.com/v1  ",
	}
	for _, value := range good {
		if err := validateAIBaseURL(value); err != nil {
			t.Errorf("expected %q to be accepted, got %v", value, err)
		}
	}
}
