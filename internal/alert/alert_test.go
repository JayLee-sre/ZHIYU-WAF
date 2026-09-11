package alert

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

var (
	_ Alerter = (*EmailAlerter)(nil)
	_ Alerter = (*WebhookAlerter)(nil)
)

func TestAlerterNames(t *testing.T) {
	if got := NewWebhookAlerter("http://example.invalid", 1).Name(); got != "webhook" {
		t.Fatalf("webhook Name = %q", got)
	}
	if got := NewEmailAlerter("127.0.0.1", 1, "u", "p", "from@example.com", nil, 1).Name(); got != "email" {
		t.Fatalf("email Name = %q", got)
	}
}

func TestThrottleMapBlocksWithinWindow(t *testing.T) {
	throttle := NewThrottleMap(10)
	if !throttle.ShouldSend("rule:ip") {
		t.Fatal("the first alert must be sent")
	}
	if throttle.ShouldSend("rule:ip") {
		t.Fatal("a duplicate alert within the window must be suppressed")
	}
	if !throttle.ShouldSend("other") {
		t.Fatal("a different key must not be throttled")
	}
}

func TestThrottleMapDefaultWindow(t *testing.T) {
	if got := NewThrottleMap(0).window; got != 10*time.Minute {
		t.Fatalf("default window = %v, want 10m", got)
	}
	if got := NewThrottleMap(-5).window; got != 10*time.Minute {
		t.Fatalf("negative window should fall back to 10m, got %v", got)
	}
}

func TestThrottleMapPrunesStaleEntries(t *testing.T) {
	throttle := NewThrottleMap(1)
	throttle.items["stale"] = time.Now().Add(-5 * time.Minute)

	throttle.ShouldSend("fresh")

	if _, ok := throttle.items["stale"]; ok {
		t.Fatal("entries older than twice the window must be pruned")
	}
}

func TestWebhookAlerterPostsJSONAndThrottles(t *testing.T) {
	var requests atomic.Int32
	var received []byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if got := r.Header.Get("Content-Type"); got != "application/json" {
			t.Errorf("Content-Type = %q", got)
		}
		received, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	alerter := NewWebhookAlerter(server.URL, 10)
	alert := Alert{
		ID:        "a-1",
		Title:     "SQL injection",
		Severity:  "high",
		RuleID:    "SQLI-1",
		SourceIP:  "203.0.113.5",
		Timestamp: time.Now(),
	}
	if err := alerter.Send(alert); err != nil {
		t.Fatalf("send: %v", err)
	}
	if requests.Load() != 1 {
		t.Fatalf("requests = %d, want 1", requests.Load())
	}
	var decoded Alert
	if err := json.Unmarshal(received, &decoded); err != nil {
		t.Fatalf("decode webhook body: %v", err)
	}
	if decoded.RuleID != "SQLI-1" || decoded.SourceIP != "203.0.113.5" {
		t.Fatalf("unexpected webhook body: %+v", decoded)
	}

	if err := alerter.Send(alert); err != nil {
		t.Fatalf("throttled send must be a no-op, got %v", err)
	}
	if requests.Load() != 1 {
		t.Fatalf("throttled alert reached the server: requests = %d", requests.Load())
	}
}

func TestWebhookAlerterReportsServerError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	alerter := NewWebhookAlerter(server.URL, 10)
	if err := alerter.Send(Alert{RuleID: "R", SourceIP: "1.1.1.1"}); err == nil {
		t.Fatal("expected an error for a 5xx webhook response")
	}
}

func TestEmailAlerterThrottlesBeforeDialing(t *testing.T) {
	// Port 1 on loopback refuses immediately, so the first send fails fast while
	// still recording the throttle key. The retry must then be skipped entirely.
	alerter := NewEmailAlerter("127.0.0.1", 1, "user", "pass", "from@example.com", []string{"to@example.com"}, 10)
	alert := Alert{RuleID: "R-1", SourceIP: "203.0.113.9", Timestamp: time.Now()}

	if err := alerter.Send(alert); err == nil {
		t.Skip("local SMTP port unexpectedly reachable; throttling assertion is not meaningful")
	}
	if err := alerter.Send(alert); err != nil {
		t.Fatalf("throttled send should be a no-op, got %v", err)
	}
}
