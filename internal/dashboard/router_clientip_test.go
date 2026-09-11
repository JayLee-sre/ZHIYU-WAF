package dashboard

import (
	"net/http"
	"strings"
	"testing"

	"zhiyuwaf/internal/store"
)

// The unconditional RealIP middleware was removed from the router. It rewrote
// RemoteAddr from a request header before any handler ran, which let a caller
// choose the identity used for login rate limiting and audit attribution.
//
// True-Client-IP is the sharpest probe for a reintroduced middleware: chi's
// RealIP honours it first and unconditionally, while a legitimate local reverse
// proxy (and our own resolution) never consults it. X-Real-IP is deliberately
// not used here because a loopback peer is *meant* to supply it.
func TestForwardedHeadersDoNotDictateAuditClientIP(t *testing.T) {
	ts, st := setupTestServer(t)

	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/v1/auth/login",
		strings.NewReader(`{"username":"admin","password":"definitely-wrong"}`))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("True-Client-IP", "1.2.3.4")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for a wrong password, got %d", resp.StatusCode)
	}

	events, _, err := st.ListAuditEvents(0, 10, store.AuditFilter{Action: "login"})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 {
		t.Fatal("expected the failed login to be recorded in the audit trail")
	}
	if got := events[0].ClientIP; got == "1.2.3.4" {
		t.Fatalf("a request header dictated the audited client IP: %q", got)
	}
}
