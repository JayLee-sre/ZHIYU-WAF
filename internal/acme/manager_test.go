package acme

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestManagerEnabledOnlyWithDomains(t *testing.T) {
	if New(t.TempDir(), "", nil).Enabled() {
		t.Fatal("a manager without domains must be disabled")
	}
	if !New(t.TempDir(), "ops@example.com", []string{"example.com"}).Enabled() {
		t.Fatal("a manager with domains must be enabled")
	}

	var nilManager *Manager
	if nilManager.Enabled() {
		t.Fatal("a nil manager must be disabled")
	}
}

func TestManagerSetsContactEmail(t *testing.T) {
	withEmail := New(t.TempDir(), "ops@example.com", []string{"example.com"})
	if withEmail.Email != "ops@example.com" {
		t.Fatalf("Email = %q", withEmail.Email)
	}

	withoutEmail := New(t.TempDir(), "", []string{"example.com"})
	if withoutEmail.Email != "" {
		t.Fatalf("Email = %q, want empty", withoutEmail.Email)
	}
}

func TestTLSConfigUsesACMEGetCertificate(t *testing.T) {
	manager := New(t.TempDir(), "", []string{"example.com"})
	config := manager.TLSConfig()

	if config.GetCertificate == nil {
		t.Fatal("GetCertificate must be configured")
	}
	if config.MinVersion != tls.VersionTLS12 {
		t.Fatalf("MinVersion = %d, want TLS 1.2", config.MinVersion)
	}
	found := false
	for _, proto := range config.NextProtos {
		if proto == "h2" {
			found = true
		}
	}
	if !found {
		t.Fatalf("NextProtos = %v, want to advertise h2", config.NextProtos)
	}
}

func TestHTTPHandlerFallsBackForNonChallengePaths(t *testing.T) {
	manager := New(t.TempDir(), "", []string{"example.com"})

	fallbackHit := false
	fallback := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fallbackHit = true
		w.WriteHeader(http.StatusTeapot)
	})

	recorder := httptest.NewRecorder()
	manager.HTTPHandler(fallback).ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/somewhere", nil))

	if !fallbackHit {
		t.Fatal("the fallback handler should serve non-challenge requests")
	}
	if recorder.Code != http.StatusTeapot {
		t.Fatalf("status = %d, want %d", recorder.Code, http.StatusTeapot)
	}
}

func TestGetCertificateRejectsUnmanagedHost(t *testing.T) {
	manager := New(t.TempDir(), "", []string{"example.com"})
	if _, err := manager.GetCertificate(&tls.ClientHelloInfo{ServerName: "not-managed.test"}); err == nil {
		t.Fatal("expected the host policy to reject an unmanaged hostname")
	}
}
