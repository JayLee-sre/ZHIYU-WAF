package dashboard

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// testJWTSecret must match the secret installed by setupTestServer.
const testJWTSecret = "test-secret-key"

// TestRoleEnforcementOnProtectedRoutes pins the authorisation policy: viewer is
// read-only, operator may run the WAF but not reconfigure it, and admin owns
// settings, AI credentials, backups, certificates and users.
//
// Allowed cases assert "not 403" rather than a specific success code, so the
// test keeps checking authorisation and not each handler's input validation.
func TestRoleEnforcementOnProtectedRoutes(t *testing.T) {
	ts, _ := setupTestServer(t)

	cases := []struct {
		name       string
		role       string
		method     string
		path       string
		body       string
		wantDenied bool
	}{
		// Reads stay available to every authenticated role.
		{"viewer reads rules", "viewer", http.MethodGet, "/api/v1/rules", "", false},
		{"viewer reads logs", "viewer", http.MethodGet, "/api/v1/logs", "", false},
		{"viewer reads sites", "viewer", http.MethodGet, "/api/v1/sites", "", false},

		// A viewer must not be able to change anything.
		{"viewer creates rule", "viewer", http.MethodPost, "/api/v1/rules", `{}`, true},
		{"viewer adds ip", "viewer", http.MethodPost, "/api/v1/iplist", `{}`, true},
		{"viewer writes settings", "viewer", http.MethodPut, "/api/v1/settings", `{"dynamic_protect":"true"}`, true},
		{"viewer imports backup", "viewer", http.MethodPost, "/api/v1/backup/import", `{}`, true},
		{"viewer updates ai provider", "viewer", http.MethodPut, "/api/v1/ai/providers/openai", `{}`, true},

		// Operator runs the WAF...
		{"operator creates rule", "operator", http.MethodPost, "/api/v1/rules", `{}`, false},
		{"operator batch adds ip", "operator", http.MethodPost, "/api/v1/iplist/batch", `[]`, false},
		{"operator reads settings", "operator", http.MethodGet, "/api/v1/settings", "", false},
		{"operator reads audit", "operator", http.MethodGet, "/api/v1/audit/events", "", false},

		// ...but configuration and trust material remain admin-only.
		{"operator writes settings", "operator", http.MethodPut, "/api/v1/settings", `{"dynamic_protect":"true"}`, true},
		{"operator reloads config", "operator", http.MethodPost, "/api/v1/config/reload", "", true},
		{"operator updates ai provider", "operator", http.MethodPut, "/api/v1/ai/providers/openai", `{}`, true},
		{"operator reads ai providers", "operator", http.MethodGet, "/api/v1/ai/providers", "", true},
		{"operator imports backup", "operator", http.MethodPost, "/api/v1/backup/import", `{}`, true},
		{"operator exports backup", "operator", http.MethodGet, "/api/v1/backup/export", "", true},
		{"operator lists users", "operator", http.MethodGet, "/api/v1/users", "", true},
		{"operator reloads certs", "operator", http.MethodPost, "/api/v1/certs/reload", "", true},

		// Admin reaches the full surface.
		{"admin writes settings", "admin", http.MethodPut, "/api/v1/settings", `{"dynamic_protect":"true"}`, false},
		{"admin lists users", "admin", http.MethodGet, "/api/v1/users", "", false},
		{"admin reads ai providers", "admin", http.MethodGet, "/api/v1/ai/providers", "", false},
		{"admin reads certs", "admin", http.MethodGet, "/api/v1/certs", "", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			token, err := GenerateToken(testJWTSecret, tc.role+"-user", tc.role)
			if err != nil {
				t.Fatal(err)
			}

			var body io.Reader
			if tc.body != "" {
				body = strings.NewReader(tc.body)
			}
			req, err := http.NewRequest(tc.method, ts.URL+tc.path, body)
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

			if denied := resp.StatusCode == http.StatusForbidden; denied != tc.wantDenied {
				t.Fatalf("%s %s as %s: got status %d, wantDenied=%v",
					tc.method, tc.path, tc.role, resp.StatusCode, tc.wantDenied)
			}
		})
	}
}

// A token whose role is not one of the recognised values must not be able to
// reach even the read-only routes.
func TestUnknownRoleIsRejected(t *testing.T) {
	ts, _ := setupTestServer(t)

	token, err := GenerateToken(testJWTSecret, "ghost", "superuser")
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodGet, ts.URL+"/api/v1/rules", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)

	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for an unrecognised role, got %d", resp.StatusCode)
	}
}
