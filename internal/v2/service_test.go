package v2

import (
	"context"
	"net"
	"regexp"
	"strings"
	"sync"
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

// stubGeoResolver is a deterministic GeoResolver double: it answers from the
// country map it is given and records the background warm-ups it receives.
type stubGeoResolver struct {
	mu     sync.Mutex
	codes  map[string]string
	warmed []string
}

func newStubGeoResolver(codes map[string]string) *stubGeoResolver {
	return &stubGeoResolver{codes: codes}
}

func (s *stubGeoResolver) CachedCountryCode(ip string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	code, cached := s.codes[ip]
	return code, cached
}

func (s *stubGeoResolver) WarmCache(ip string) {
	s.mu.Lock()
	s.warmed = append(s.warmed, ip)
	s.mu.Unlock()
}

func (s *stubGeoResolver) setCountry(ip, code string) {
	s.mu.Lock()
	s.codes[ip] = code
	s.mu.Unlock()
}

func (s *stubGeoResolver) warmUps() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.warmed...)
}

func TestServiceGeoStageBlocksCachedCountry(t *testing.T) {
	service := newTestService(t, Config{}, engine.NewRuleSet())
	resolver := newStubGeoResolver(map[string]string{"203.0.113.90": "KP"})
	service.SetGeoResolver(resolver)
	// Lower-case rules must match the resolver's upper-case answer.
	service.UpdateGeoRules([]string{" kp "})

	decision, _, err := service.Inspect(context.Background(), testRequest("203.0.113.90", "/"))
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	detection := findDetection(decision, "GEO-BLOCK")
	if detection == nil {
		t.Fatalf("expected a GEO-BLOCK detection, got %+v", decision.Detections)
	}
	if detection.Category != "geo" || detection.Severity != geoBlockSeverity || detection.Confidence != 1 {
		t.Fatalf("unexpected detection: %+v", detection)
	}
	if decision.Action != core.ActionBlock {
		t.Fatalf("action = %s, want block", decision.Action)
	}
	if warmUps := resolver.warmUps(); len(warmUps) != 0 {
		t.Fatalf("a cache hit must not schedule a lookup, got %v", warmUps)
	}
}

// TestServiceGeoStageWarmsCacheInsteadOfBlocking pins the latency contract: the
// first request from an unknown address is never held up by the external
// provider, it only schedules the lookup that decides the next request.
func TestServiceGeoStageWarmsCacheInsteadOfBlocking(t *testing.T) {
	service := newTestService(t, Config{}, engine.NewRuleSet())
	resolver := newStubGeoResolver(map[string]string{})
	service.SetGeoResolver(resolver)
	service.UpdateGeoRules([]string{"KP"})

	ctx := context.Background()
	decision, _, err := service.Inspect(ctx, testRequest("203.0.113.91", "/"))
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if decision.Action != core.ActionAllow || findDetection(decision, "GEO-BLOCK") != nil {
		t.Fatalf("an unresolved country must fail open, got %+v", decision)
	}
	if warmUps := resolver.warmUps(); len(warmUps) != 1 || warmUps[0] != "203.0.113.91" {
		t.Fatalf("warm-ups = %v, want one lookup for the client address", warmUps)
	}

	// Once the background lookup has landed, the same client is blocked.
	resolver.setCountry("203.0.113.91", "KP")
	decision, _, err = service.Inspect(ctx, testRequest("203.0.113.91", "/"))
	if err != nil {
		t.Fatalf("inspect after warm-up: %v", err)
	}
	if findDetection(decision, "GEO-BLOCK") == nil || decision.Action != core.ActionBlock {
		t.Fatalf("expected the warmed country to be blocked, got %+v", decision)
	}
	if warmUps := resolver.warmUps(); len(warmUps) != 1 {
		t.Fatalf("a warmed address must not be looked up again: %v", warmUps)
	}
}

func TestServiceGeoStageSkipsWhitelistedAndAllowedCountries(t *testing.T) {
	service := newTestService(t, Config{}, engine.NewRuleSet())
	resolver := newStubGeoResolver(map[string]string{"203.0.113.92": "KP", "203.0.113.93": "US"})
	service.SetGeoResolver(resolver)
	service.UpdateGeoRules([]string{"KP"})
	service.UpdateIPLists(map[string]bool{"203.0.113.92": true}, nil)

	decision, _, err := service.Inspect(context.Background(), testRequest("203.0.113.92", "/"))
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if findDetection(decision, "GEO-BLOCK") != nil {
		t.Fatalf("a whitelisted client must bypass geo blocking: %+v", decision.Detections)
	}
	if warmUps := resolver.warmUps(); len(warmUps) != 0 {
		t.Fatalf("a whitelisted client must not query geo at all: %v", warmUps)
	}

	decision, _, err = service.Inspect(context.Background(), testRequest("203.0.113.93", "/"))
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if findDetection(decision, "GEO-BLOCK") != nil {
		t.Fatalf("an allowed country must not be blocked: %+v", decision.Detections)
	}
}

func TestServiceGeoStageDisabledWithoutResolver(t *testing.T) {
	service := newTestService(t, Config{}, engine.NewRuleSet())
	service.UpdateGeoRules([]string{"KP"})

	decision, _, err := service.Inspect(context.Background(), testRequest("203.0.113.94", "/"))
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if len(decision.Detections) != 0 {
		t.Fatalf("geo rules without a resolver must be inert: %+v", decision.Detections)
	}
}

// stubAnalyzer is a deterministic deep-analysis double: it answers with a fixed
// verdict, counts the requests it saw and can hold its answer until the request
// context is done.
type stubAnalyzer struct {
	mu     sync.Mutex
	calls  int
	result *model.DetectionResult
	hold   bool // when true, the answer waits for the request to end
}

func (s *stubAnalyzer) AnalyzeAsync(ctx context.Context, _ *model.ParsedRequest) <-chan *model.DetectionResult {
	s.mu.Lock()
	s.calls++
	hold := s.hold
	s.mu.Unlock()

	ch := make(chan *model.DetectionResult, 1)
	if hold {
		// Abandon the answer once the request is over, like a provider call
		// that gets cancelled mid-flight: the caller sees only the deadline.
		<-ctx.Done()
		return ch
	}
	ch <- s.result
	close(ch)
	return ch
}

func (s *stubAnalyzer) callCount() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls
}

func TestServiceAIStageAddsProviderVerdict(t *testing.T) {
	service := newTestService(t, Config{}, engine.NewRuleSet())
	analyzer := &stubAnalyzer{result: &model.DetectionResult{
		Blocked:  true,
		RuleID:   "AI-SQLI",
		RuleName: "AI: SQL Injection",
		Severity: "high",
		Source:   "ai",
		Message:  "the payload attempts to read the users table",
	}}
	service.SetAIAnalyzer(analyzer)

	decision, _, err := service.Inspect(context.Background(), testRequest("203.0.113.100", "/suspicious"))
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	detection := findDetection(decision, "AI-SQLI")
	if detection == nil {
		t.Fatalf("expected an AI-SQLI detection, got %+v", decision.Detections)
	}
	if detection.Category != "ai" || detection.Severity != aiVerdictSeverity || detection.Source != "ai" {
		t.Fatalf("unexpected detection: %+v", detection)
	}
	if detection.Message != "the payload attempts to read the users table" {
		t.Fatalf("provider reasoning must be preserved, got %q", detection.Message)
	}
	if decision.Action != core.ActionBlock {
		t.Fatalf("action = %s, want block: a malicious verdict carries the provider's own confidence gate", decision.Action)
	}
	if analyzer.callCount() != 1 {
		t.Fatalf("analyzer calls = %d, want 1", analyzer.callCount())
	}
}

func TestServiceAIStageNamesUnidentifiedVerdict(t *testing.T) {
	service := newTestService(t, Config{}, engine.NewRuleSet())
	service.SetAIAnalyzer(&stubAnalyzer{result: &model.DetectionResult{Blocked: true, Message: "malicious"}})

	decision, _, err := service.Inspect(context.Background(), testRequest("203.0.113.101", "/"))
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	detection := findDetection(decision, "AI-DETECTED")
	if detection == nil {
		t.Fatalf("expected an AI-DETECTED detection, got %+v", decision.Detections)
	}
	if detection.Name != "AI Detection" {
		t.Fatalf("detection name = %q, want a fallback name", detection.Name)
	}
}

func TestServiceAIStageIgnoresCleanVerdict(t *testing.T) {
	service := newTestService(t, Config{}, engine.NewRuleSet())
	service.SetAIAnalyzer(&stubAnalyzer{result: &model.DetectionResult{Blocked: false}})

	decision, _, err := service.Inspect(context.Background(), testRequest("203.0.113.102", "/"))
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if len(decision.Detections) != 0 || decision.Action != core.ActionAllow {
		t.Fatalf("a clean verdict must not add evidence: %+v", decision)
	}
}

func TestServiceAIStageHandlesMissingVerdict(t *testing.T) {
	service := newTestService(t, Config{}, engine.NewRuleSet())
	service.SetAIAnalyzer(&stubAnalyzer{}) // nil result, as a fail-open analyzer returns

	decision, _, err := service.Inspect(context.Background(), testRequest("203.0.113.103", "/"))
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if len(decision.Detections) != 0 {
		t.Fatalf("a missing verdict must not add evidence: %+v", decision.Detections)
	}
}

// TestServiceAIStageSkipsWhenLocalStagesMatch keeps the provider bill tied to
// traffic the local rules could not explain.
func TestServiceAIStageSkipsWhenLocalStagesMatch(t *testing.T) {
	rules := engine.NewRuleSet()
	rules.AddRule(sqlInjectionRule())
	service := newTestService(t, Config{}, rules)
	analyzer := &stubAnalyzer{result: &model.DetectionResult{Blocked: true, RuleID: "AI-SQLI"}}
	service.SetAIAnalyzer(analyzer)

	request := testRequest("203.0.113.104", "/search")
	request.QueryParams = map[string][]string{"q": {"1 union select"}}

	decision, _, err := service.Inspect(context.Background(), request)
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if findDetection(decision, "SQLI-1") == nil {
		t.Fatalf("the local rule should still decide, got %+v", decision.Detections)
	}
	if analyzer.callCount() != 0 {
		t.Fatalf("the analyzer must not run once local evidence exists, calls = %d", analyzer.callCount())
	}
}

func TestServiceAIStageRespectsSiteSwitchAndWhitelist(t *testing.T) {
	service := newTestService(t, Config{}, engine.NewRuleSet())
	analyzer := &stubAnalyzer{result: &model.DetectionResult{Blocked: true, RuleID: "AI-SQLI"}}
	service.SetAIAnalyzer(analyzer)
	service.UpdateIPLists(map[string]bool{"203.0.113.106": true}, nil)

	// The per-site "AI deep analysis" switch reaches the stage as SkipAI.
	disabled := testRequest("203.0.113.105", "/")
	disabled.SkipAI = true
	if _, _, err := service.Inspect(context.Background(), disabled); err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if analyzer.callCount() != 0 {
		t.Fatalf("a site with AI disabled must not call the provider, calls = %d", analyzer.callCount())
	}

	// Whitelisted clients are never deep-analyzed.
	if _, _, err := service.Inspect(context.Background(), testRequest("203.0.113.106", "/")); err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if analyzer.callCount() != 0 {
		t.Fatalf("a whitelisted client must not call the provider, calls = %d", analyzer.callCount())
	}

	// An ordinary client of an AI-enabled site does reach the provider...
	if _, _, err := service.Inspect(context.Background(), testRequest("203.0.113.107", "/")); err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if analyzer.callCount() != 1 {
		t.Fatalf("analyzer calls = %d, want 1", analyzer.callCount())
	}

	// ...and clearing the analyzer disables the stage again.
	service.SetAIAnalyzer(nil)
	if _, _, err := service.Inspect(context.Background(), testRequest("203.0.113.108", "/")); err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if analyzer.callCount() != 1 {
		t.Fatalf("a cleared analyzer must not be called, calls = %d", analyzer.callCount())
	}
}

// TestServiceAIStageFailsOpenWhenRequestEnds covers the degradation path: a
// request that is already over must not turn the missing verdict into a block.
func TestServiceAIStageFailsOpenWhenRequestEnds(t *testing.T) {
	service := newTestService(t, Config{}, engine.NewRuleSet())
	analyzer := &stubAnalyzer{hold: true, result: &model.DetectionResult{Blocked: true, RuleID: "AI-SQLI"}}
	service.SetAIAnalyzer(analyzer)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()

	decision, _, err := service.Inspect(ctx, testRequest("203.0.113.108", "/"))
	if err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if len(decision.Detections) != 0 || decision.Action != core.ActionAllow {
		t.Fatalf("an expired request must fail open: %+v", decision)
	}
}

func TestServiceProviderSettersAreNilSafe(t *testing.T) {
	var nilService *Service
	nilService.SetGeoResolver(newStubGeoResolver(nil))
	nilService.UpdateGeoRules([]string{"KP"})
	nilService.SetAIAnalyzer(&stubAnalyzer{})
}

func TestParsedRequestForAnalyzerProjectsFields(t *testing.T) {
	if parsedRequestForAnalyzer(nil) != nil {
		t.Fatal("a nil request must not be projected")
	}
	if parsedRequestForAnalyzer(&core.RequestContext{}) != nil {
		t.Fatal("a request without a client IP must not be projected")
	}

	request := testRequest("203.0.113.110", "/deep")
	request.Body = []byte(strings.Repeat("a", analyzerBodyPreviewBytes+50))
	requestCtx, err := requestContext(request)
	if err != nil {
		t.Fatalf("requestContext: %v", err)
	}

	parsed := parsedRequestForAnalyzer(requestCtx)
	if parsed == nil {
		t.Fatal("expected a provider payload")
	}
	if parsed.ID != "req-1" || parsed.ClientIP != "203.0.113.110" || parsed.Path != "/deep" {
		t.Fatalf("unexpected projection: %+v", parsed)
	}
	if len(parsed.BodyPreview) != analyzerBodyPreviewBytes {
		t.Fatalf("body preview length = %d, want %d", len(parsed.BodyPreview), analyzerBodyPreviewBytes)
	}
	if parsed.QueryParams["q"][0] != "1" {
		t.Fatalf("query params must be projected: %+v", parsed.QueryParams)
	}
}
