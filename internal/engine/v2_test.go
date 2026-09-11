package engine

import (
	"context"
	"strings"
	"testing"
	"time"

	"zhiyuwaf/internal/model"
)

func xssRuleSet(t *testing.T) *RuleSet {
	t.Helper()
	rs := NewRuleSet()
	rs.AddRule(&PatternRule{
		BaseRule: BaseRule{
			RuleID:           "XSS-TEST",
			RuleName:         "Test XSS",
			RuleSeverity:     "high",
			CompiledPatterns: mustCompile(t, `(?i)<script[^>]*>`),
			MatchLocations:   []string{"body"},
		},
	})
	return rs
}

func bodyRequest(body string) *model.ParsedRequest {
	return &model.ParsedRequest{
		ID:        "req-1",
		Timestamp: time.Now(),
		ClientIP:  "203.0.113.9",
		Method:    "POST",
		Path:      "/comment",
		Body:      []byte(body),
	}
}

// TestDetectV2ConfidenceTracksDecodingDepth pins the mapping between how much
// work was required to reveal a payload and the confidence the detector
// reports. Literal matches must stay at full confidence so the change cannot
// loosen blocking of direct attacks.
func TestDetectV2ConfidenceTracksDecodingDepth(t *testing.T) {
	rs := xssRuleSet(t)
	cases := []struct {
		name      string
		body      string
		wantMatch bool
		wantConf  float64
	}{
		{"literal payload keeps full confidence", `<script>alert(1)</script>`, true, 1.0},
		{"html-escaped payload is slightly weaker", `&lt;script&gt;`, true, 0.95},
		{"double-encoded payload is weakest", `%253Cscript%253E`, true, 0.9},
		{"clean body matches nothing", `hello world`, false, 0},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := rs.DetectV2(context.Background(), bodyRequest(tc.body))
			if !tc.wantMatch {
				if len(got) != 0 {
					t.Fatalf("expected no detection, got %#v", got)
				}
				return
			}
			if len(got) != 1 {
				t.Fatalf("expected exactly one detection, got %#v", got)
			}
			if got[0].Confidence != tc.wantConf {
				t.Fatalf("confidence = %v, want %v", got[0].Confidence, tc.wantConf)
			}
			if got[0].Severity != 75 {
				t.Fatalf("severity = %d, want 75", got[0].Severity)
			}
			if got[0].Category != "xss" {
				t.Fatalf("category = %q, want xss", got[0].Category)
			}
		})
	}
}

// TestExtractLocationVariantsKeepsTextContract guards the refactor: the
// rank-aware variant list must expose exactly the same texts, in the same
// order, as the legacy string API that other packages still use.
func TestExtractLocationVariantsKeepsTextContract(t *testing.T) {
	req := bodyRequest(`%253Cscript%253E`)
	texts := ExtractLocationText("body", req)
	variants := ExtractLocationVariants("body", req)
	if len(texts) != len(variants) {
		t.Fatalf("length mismatch: %d texts vs %d variants", len(texts), len(variants))
	}
	for i := range texts {
		if texts[i] != variants[i].Text {
			t.Fatalf("mismatch at %d: %q vs %q", i, texts[i], variants[i].Text)
		}
	}
}

func TestExtractLocationTextHandlesNilRequest(t *testing.T) {
	if got := ExtractLocationText("body", nil); got != nil {
		t.Fatalf("expected nil for nil request, got %#v", got)
	}
}

// TestDetectV2MessageDescribesEvidenceOnly pins the V2 wording contract: the
// detector reports what matched and where, without claiming an enforcement
// action it does not perform and without echoing attacker-controlled payload
// text into stored risk reasons.
func TestDetectV2MessageDescribesEvidenceOnly(t *testing.T) {
	got := xssRuleSet(t).DetectV2(context.Background(), bodyRequest(`<script>alert(1)</script>`))
	if len(got) != 1 {
		t.Fatalf("expected one detection, got %#v", got)
	}
	message := got[0].Message
	if strings.Contains(message, "blocked") {
		t.Fatalf("V2 detection must not claim an enforcement action: %q", message)
	}
	if strings.Contains(message, "<script") {
		t.Fatalf("V2 detection must not echo the matched payload: %q", message)
	}
	if !strings.Contains(message, "body") {
		t.Fatalf("message should name the match location: %q", message)
	}
}
