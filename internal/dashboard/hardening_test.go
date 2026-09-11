package dashboard

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

// Chinese release notes are three bytes per rune, so a byte-index cut lands in
// the middle of a rune and used to emit a replacement character.
func TestTruncateReleaseNotesKeepsValidUTF8(t *testing.T) {
	notes := strings.Repeat("修复安全漏洞", 2000)

	got := truncateReleaseNotes(notes)

	if !utf8.ValidString(got) {
		t.Fatal("truncated release notes are not valid UTF-8")
	}
	if !strings.HasSuffix(got, "…") {
		t.Fatal("expected the truncation marker to be appended")
	}
	if strings.ContainsRune(got, utf8.RuneError) {
		t.Fatal("truncation produced a replacement character")
	}
	if len(got) > 4100 {
		t.Fatalf("truncation did not respect the byte budget: %d bytes", len(got))
	}
}

func TestTruncateReleaseNotesLeavesShortNotesIntact(t *testing.T) {
	if got := truncateReleaseNotes("  短说明  "); got != "短说明" {
		t.Fatalf("expected a trimmed note, got %q", got)
	}
}

func TestGenerateTokenRejectsEmptySecret(t *testing.T) {
	if _, err := GenerateToken("", "admin", "admin"); err == nil {
		t.Fatal("signing a token with an empty secret should be refused")
	}
}

// An empty key would validate any token signed with the empty key, so requests
// must be refused rather than accepted as an unknown-but-valid principal.
func TestJWTAuthRejectsRequestsWhenSecretIsEmpty(t *testing.T) {
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.MapClaims{
		"sub":  "admin",
		"role": "admin",
		"exp":  time.Now().Add(time.Hour).Unix(),
	})
	signed, err := token.SignedString([]byte(""))
	if err != nil {
		t.Fatal(err)
	}

	handler := JWTAuthFunc(func() string { return "" })(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("the protected handler must not run when the secret is empty")
	}))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/rules", nil)
	req.Header.Set("Authorization", "Bearer "+signed)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", rec.Code)
	}
}

// The metrics endpoint is unauthenticated, so a caller that is not on the local
// host must not be able to read operational data from it.
func TestRequireLocalCallerRejectsRemoteCaller(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Fatal("the handler must not run for a remote caller")
	})

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.RemoteAddr = "203.0.113.10:5000"
	rec := httptest.NewRecorder()
	RequireLocalCaller(next).ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for a remote caller, got %d", rec.Code)
	}
}

func TestRequireLocalCallerAllowsLoopback(t *testing.T) {
	peers := []string{"127.0.0.1:5000", "[::1]:5000"}
	for _, peer := range peers {
		called := false
		next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			called = true
			w.WriteHeader(http.StatusOK)
		})

		req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
		req.RemoteAddr = peer
		rec := httptest.NewRecorder()
		RequireLocalCaller(next).ServeHTTP(rec, req)

		if !called || rec.Code != http.StatusOK {
			t.Fatalf("loopback peer %s should be allowed, got called=%v status=%d", peer, called, rec.Code)
		}
	}
}

// Metrics must still be scrapable from the local host by default.
func TestMetricsEndpointIsScrapableLocally(t *testing.T) {
	ts, _ := setupTestServer(t)

	resp, err := http.Get(ts.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("local metrics scrape failed: %d", resp.StatusCode)
	}
}

// If the equalizer hash were ever empty, the unknown-account path would skip
// bcrypt entirely and answer measurably faster, reintroducing the enumeration
// signal the constant exists to remove.
func TestTimingEqualizerHashIsUsable(t *testing.T) {
	if len(timingEqualizerHash) == 0 {
		t.Fatal("timing equalizer hash is not initialised")
	}
	if err := bcrypt.CompareHashAndPassword(timingEqualizerHash, []byte("wrong-password")); err == nil {
		t.Fatal("the equalizer hash must not match an arbitrary password")
	}
}

func TestLoginWithUnknownUserIsStillRejected(t *testing.T) {
	ts, _ := setupTestServer(t)

	resp, err := http.Post(ts.URL+"/api/v1/auth/login", "application/json",
		strings.NewReader(`{"username":"definitely-not-a-user","password":"whatever"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}
}
