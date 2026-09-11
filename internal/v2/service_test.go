package v2

import (
	"context"
	"net"
	"regexp"
	"testing"
	"time"

	"zhiyuwaf/internal/behavior"
	"zhiyuwaf/internal/core"
	"zhiyuwaf/internal/engine"
	"zhiyuwaf/internal/model"
)

// sqlInjectionRule builds a minimal detector that matches a classic SQL
// injection payload placed in the query string.
func sqlInjectionRule() *engine.PatternRule {
	return &engine.PatternRule{BaseRule: engine.BaseRule{
		RuleID:           "SQLI-1",
		RuleName:         "SQL Injection",
		RuleSeverity:     "critical",
		CompiledPatterns: []*regexp.Regexp{regexp.MustCompile(`(?i)union\s+select`)},
		MatchLocations:   []string{"query"},
	}}
}

func testRequest(ip, path string) *model.ParsedRequest {
	return &model.ParsedRequest{
		ID:          "req-1",
		Timestamp:   time.Now(),
		ClientIP:    ip,
		Method:      "GET",
		URL:         path,
		Path:        path,
		QueryParams: map[string][]string{"q": {"1"}},
		Headers:     map[string][]string{"User-Agent": {"test"}, "Content-Type": {"text/plain"}},
		Body:        []byte("body"),
	}
}

func newTestService(t *testing.T, cfg Config, rules *engine.RuleSet) *Service {
	t.Helper()
	service, err := New(cfg, rules)
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	t.Cleanup(service.Close)
	return service
}

func TestServiceInspectRejectsBadInput(t *testing.T) {
	var nilService *Service
	if _, _, err := nilService.Inspect(context.Background(), testRequest("203.0.113.1", "/")); err == nil {
		t.Fatal("a nil service must return an error")
	}

	service := newTestService(t, Config{}, engine.NewRuleSet())
	if _, _, err := service.Inspect(context.Background(), nil); err == nil {
		t.Fatal("a nil request must return an error")
	}
	if _, _, err := service.Inspect(context.Background(), &model.ParsedRequest{ClientIP: "not-an-ip"}); err == nil {
		t.Fatal("an invalid client IP must return an error")
	}
}

func TestServiceAllowForCleanRequest(t *testing.T) {
	service := newTestService(t, Config{}, engine.NewRuleSet())

	decision, requestContext, err := service.Inspect(context.Background(), testRequest("203.0.113.2", "/index.html"))
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if decision.Action != core.ActionAllow {
		t.Fatalf("action = %s, want allow", decision.Action)
	}
	if len(decision.Detections) != 0 {
		t.Fatalf("unexpected detections: %+v", decision.Detections)
	}
	if requestContext.RequestID != "req-1" || requestContext.ClientIP.String() != "203.0.113.2" {
		t.Fatalf("unexpected request context: %+v", requestContext)
	}
}

func TestServiceRuleStageProducesDetection(t *testing.T) {
	rules := engine.NewRuleSet()
	rules.AddRule(sqlInjectionRule())
	service := newTestService(t, Config{}, rules)

	request := testRequest("203.0.113.3", "/search")
	request.QueryParams = map[string][]string{"q": {"1 union select password from users"}}

	decision, _, err := service.Inspect(context.Background(), request)
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	detection := findDetection(decision, "SQLI-1")
	if detection == nil {
		t.Fatalf("expected an SQLI-1 detection, got %+v", decision.Detections)
	}
	if detection.Severity != 95 || detection.Category != "sqli" || detection.Confidence != 1 {
		t.Fatalf("unexpected detection: %+v", detection)
	}
	if decision.Action != core.ActionBlock {
		t.Fatalf("action = %s, want block", decision.Action)
	}
}

func TestServiceUpdateRulesSwapsDetectors(t *testing.T) {
	service := newTestService(t, Config{}, engine.NewRuleSet())

	request := testRequest("203.0.113.4", "/search")
	request.QueryParams = map[string][]string{"q": {"1 union select"}}

	if decision, _, err := service.Inspect(context.Background(), request); err != nil {
		t.Fatalf("inspect: %v", err)
	} else if len(decision.Detections) != 0 {
		t.Fatalf("no rules are configured yet, got %+v", decision.Detections)
	}

	rules := engine.NewRuleSet()
	rules.AddRule(sqlInjectionRule())
	service.UpdateRules(rules)

	decision, _, err := service.Inspect(context.Background(), request)
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if findDetection(decision, "SQLI-1") == nil {
		t.Fatalf("rules should apply after UpdateRules, got %+v", decision.Detections)
	}
}

func TestServiceBlacklistAndListNormalization(t *testing.T) {
	service := newTestService(t, Config{}, engine.NewRuleSet())
	service.UpdateIPLists(
		map[string]bool{"198.51.100.20": true},
		map[string]bool{
			"::ffff:203.0.113.40": true,  // IPv4-mapped form must be canonicalized
			"203.0.113.41":        false, // disabled entries must be ignored
			"garbage":             true,  // non-IP entries must be dropped
		},
	)

	decision, _, err := service.Inspect(context.Background(), testRequest("203.0.113.40", "/"))
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if findDetection(decision, "ACL-BLACKLIST") == nil {
		t.Fatalf("expected an ACL-BLACKLIST detection, got %+v", decision.Detections)
	}
	if decision.Action != core.ActionBlock {
		t.Fatalf("action = %s, want block", decision.Action)
	}

	disabled, _, err := service.Inspect(context.Background(), testRequest("203.0.113.41", "/"))
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if len(disabled.Detections) != 0 {
		t.Fatalf("disabled blacklist entry must not block: %+v", disabled.Detections)
	}
}

func TestServiceWhitelistBypassesRateLimitAndRules(t *testing.T) {
	rules := engine.NewRuleSet()
	rules.AddRule(sqlInjectionRule())
	service := newTestService(t, Config{RequestsPerMinute: 1, BurstSize: 1}, rules)
	service.UpdateIPLists(map[string]bool{"203.0.113.60": true}, nil)

	request := testRequest("203.0.113.60", "/search")
	request.QueryParams = map[string][]string{"q": {"1 union select"}}

	for i := 0; i < 3; i++ {
		decision, _, err := service.Inspect(context.Background(), request)
		if err != nil {
			t.Fatalf("inspect %d: %v", i, err)
		}
		if decision.Action != core.ActionAllow {
			t.Fatalf("whitelisted request %d action = %s, want allow", i, decision.Action)
		}
		if len(decision.Detections) != 0 {
			t.Fatalf("whitelisted request %d produced detections: %+v", i, decision.Detections)
		}
	}
}

func TestServiceRateLimitDetectsBurst(t *testing.T) {
	service := newTestService(t, Config{RequestsPerMinute: 1, BurstSize: 1}, engine.NewRuleSet())

	first, _, err := service.Inspect(context.Background(), testRequest("203.0.113.61", "/"))
	if err != nil {
		t.Fatalf("first inspect: %v", err)
	}
	if first.Action != core.ActionAllow {
		t.Fatalf("first request action = %s, want allow", first.Action)
	}

	second, _, err := service.Inspect(context.Background(), testRequest("203.0.113.61", "/"))
	if err != nil {
		t.Fatalf("second inspect: %v", err)
	}
	if findDetection(second, "RATE-IP") == nil {
		t.Fatalf("expected a RATE-IP detection, got %+v", second.Detections)
	}
}

func TestServiceBehaviorStageFlagsRepeatedAttacks(t *testing.T) {
	service := newTestService(t, Config{}, engine.NewRuleSet())

	ctx := context.Background()
	ip := net.ParseIP("203.0.113.70")
	for i := 0; i < 5; i++ {
		service.behavior.Observe(ctx, behavior.Event{IP: ip, Type: behavior.EventAttack, CreatedAt: time.Now()})
	}

	decision, _, err := service.Inspect(ctx, testRequest("203.0.113.70", "/"))
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if findDetection(decision, "BEHAVIOR-ATTACK") == nil {
		t.Fatalf("expected a BEHAVIOR-ATTACK detection, got %+v", decision.Detections)
	}
}

func TestServiceCloseIsIdempotent(t *testing.T) {
	service, err := New(Config{RequestsPerMinute: 60, BurstSize: 5}, engine.NewRuleSet())
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	service.Close()
	service.Close()
}

func TestRequestContextCopiesFields(t *testing.T) {
	original := testRequest("203.0.113.80", "/a/b")
	original.Headers = map[string][]string{"Content-Type": {"application/json"}, "User-Agent": {"agent/1"}}

	converted, err := requestContext(original)
	if err != nil {
		t.Fatalf("requestContext: %v", err)
	}
	if converted.RequestID != "req-1" || converted.Method != "GET" {
		t.Fatalf("unexpected context: %+v", converted)
	}

	// Mutating the source must not affect the converted context.
	original.Body[0] = 'X'
	original.QueryParams["q"][0] = "changed"
	if string(converted.Body) != "body" {
		t.Fatalf("body must be copied, got %q", string(converted.Body))
	}
	if converted.Query.Get("q") != "1" {
		t.Fatalf("query must be copied, got %q", converted.Query.Get("q"))
	}
	if converted.Header.Get("Content-Type") != "application/json" || converted.Header.Get("User-Agent") != "agent/1" {
		t.Fatalf("headers must be copied: %+v", converted.Header)
	}
}

func TestCanonicalIP(t *testing.T) {
	cases := map[string]string{
		"203.0.113.9":        "203.0.113.9",
		"::ffff:203.0.113.9": "203.0.113.9",
		"2001:db8::1":        "2001:db8::1",
	}
	for input, want := range cases {
		if got := canonicalIP(net.ParseIP(input)); got != want {
			t.Errorf("canonicalIP(%q) = %q, want %q", input, got, want)
		}
	}
	if got := canonicalIP(nil); got != "" {
		t.Errorf("canonicalIP(nil) = %q, want empty", got)
	}
}

func TestNormalizeListDropsDisabledAndInvalidEntries(t *testing.T) {
	normalized := normalizeList(map[string]bool{
		"203.0.113.1":        true,
		"::ffff:203.0.113.2": true,
		"203.0.113.3":        false,
		"not-an-ip":          true,
	})
	if len(normalized) != 2 {
		t.Fatalf("normalized list = %v, want 2 entries", normalized)
	}
	if !normalized["203.0.113.1"] || !normalized["203.0.113.2"] {
		t.Fatalf("unexpected normalized entries: %v", normalized)
	}
}

func TestContextFromWrapsNonContext(t *testing.T) {
	std := context.Background()
	if got := contextFrom(std); got != std {
		t.Fatal("a standard context must be returned unchanged")
	}

	wrapped := contextFrom(plainContext{})
	if wrapped.Err() != nil {
		t.Fatalf("wrapped Err = %v", wrapped.Err())
	}
	if _, ok := wrapped.Deadline(); ok {
		t.Fatal("wrapped context must not report a deadline")
	}
	if wrapped.Value("k") != nil {
		t.Fatal("wrapped context must not return values")
	}
}

type plainContext struct{}

func (plainContext) Done() <-chan struct{} { return nil }
func (plainContext) Err() error            { return nil }

func findDetection(decision *core.Decision, ruleID string) *core.Detection {
	if decision == nil {
		return nil
	}
	for i := range decision.Detections {
		if decision.Detections[i].RuleID == ruleID {
			return &decision.Detections[i]
		}
	}
	return nil
}
