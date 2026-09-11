package model

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// TestUserJSONNeverExposesPasswordHash guards the one security-relevant
// property of the model package: the credential field is never serialized.
func TestUserJSONNeverExposesPasswordHash(t *testing.T) {
	user := User{
		ID:           "u-1",
		Username:     "alice",
		PasswordHash: "super-secret-hash",
		Role:         "admin",
		CreatedAt:    time.Unix(1700000000, 0).UTC(),
	}

	raw, err := json.Marshal(user)
	if err != nil {
		t.Fatalf("marshal user: %v", err)
	}
	encoded := string(raw)
	if strings.Contains(encoded, "super-secret-hash") {
		t.Fatalf("password hash leaked into JSON: %s", encoded)
	}
	if strings.Contains(strings.ToLower(encoded), "password") {
		t.Fatalf("password field must not be serialized: %s", encoded)
	}

	var decoded User
	if err := json.Unmarshal([]byte(`{"id":"u-1","username":"alice","role":"viewer"}`), &decoded); err != nil {
		t.Fatalf("unmarshal user: %v", err)
	}
	if decoded.PasswordHash != "" {
		t.Fatalf("password hash must not be populated from JSON, got %q", decoded.PasswordHash)
	}
}

func TestBlockedIPJSONExpiresAtBehaviour(t *testing.T) {
	permanent := BlockedIP{ID: 1, IP: "203.0.113.7", Permanent: true, Source: "manual"}
	raw, err := json.Marshal(permanent)
	if err != nil {
		t.Fatalf("marshal permanent block: %v", err)
	}
	if strings.Contains(string(raw), "expires_at") {
		t.Fatalf("permanent block must omit expires_at: %s", raw)
	}

	expires := time.Unix(1700003600, 0).UTC()
	temporary := BlockedIP{ID: 2, IP: "203.0.113.8", ExpiresAt: &expires}
	raw, err = json.Marshal(temporary)
	if err != nil {
		t.Fatalf("marshal temporary block: %v", err)
	}
	if !strings.Contains(string(raw), "expires_at") {
		t.Fatalf("temporary block must include expires_at: %s", raw)
	}
}

func TestSecurityEventJSONRoundTrip(t *testing.T) {
	created := time.Unix(1700000000, 0).UTC()
	original := SecurityEvent{
		ID:         7,
		RequestID:  "req-1",
		SiteID:     3,
		ClientIP:   "198.51.100.9",
		Method:     "POST",
		Host:       "example.com",
		Path:       "/login",
		RuleID:     "SQLI-1",
		Category:   "sqli",
		Severity:   75,
		Confidence: 0.95,
		RiskScore:  90,
		Action:     "block",
		UserAgent:  "curl/8.0",
		CreatedAt:  created,
	}

	raw, err := json.Marshal(original)
	if err != nil {
		t.Fatalf("marshal security event: %v", err)
	}

	var decoded SecurityEvent
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("unmarshal security event: %v", err)
	}
	if decoded.ID != original.ID || decoded.RequestID != original.RequestID ||
		decoded.ClientIP != original.ClientIP || decoded.RuleID != original.RuleID ||
		decoded.Severity != original.Severity || decoded.Confidence != original.Confidence ||
		decoded.RiskScore != original.RiskScore || decoded.Action != original.Action {
		t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", decoded, original)
	}
	if !decoded.CreatedAt.Equal(original.CreatedAt) {
		t.Fatalf("created_at mismatch: got %v want %v", decoded.CreatedAt, original.CreatedAt)
	}
}

func TestAttackLogJSONFieldNames(t *testing.T) {
	raw, err := json.Marshal(AttackLog{
		ID:            "log-1",
		ClientIP:      "203.0.113.4",
		BodyPreview:   "preview",
		FalsePositive: true,
	})
	if err != nil {
		t.Fatalf("marshal attack log: %v", err)
	}
	encoded := string(raw)
	for _, key := range []string{"client_ip", "body_preview", "false_positive"} {
		if !strings.Contains(encoded, key) {
			t.Fatalf("expected JSON key %q in %s", key, encoded)
		}
	}
}

func TestDetectionResultZeroValueIsNotBlocking(t *testing.T) {
	var result DetectionResult
	if result.Blocked {
		t.Fatal("zero-value detection must not block")
	}
	if result.Latency != 0 || result.RuleID != "" {
		t.Fatalf("unexpected zero-value detection: %+v", result)
	}
}
