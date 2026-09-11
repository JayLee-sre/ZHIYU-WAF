package proxy

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"
	"time"

	"zhiyuwaf/internal/core"
	"zhiyuwaf/internal/engine"
	"zhiyuwaf/internal/model"
	v2service "zhiyuwaf/internal/v2"
)

func TestExtractRealClientIPIgnoresSpoofedForwardedHeaders(t *testing.T) {
	req := httptestRequest("GET", "/", nil)
	req.Header.Set("X-Forwarded-For", "8.8.8.8")
	req.Header.Set("X-Real-IP", "9.9.9.9")
	req.RemoteAddr = "203.0.113.10:12345"

	got := extractRealClientIPFromReq(req)
	if got != "203.0.113.10" {
		t.Fatalf("expected direct peer IP, got %q", got)
	}
}

func TestExtractRealClientIPTrustsLocalProxyHeaders(t *testing.T) {
	req := httptestRequest("GET", "/", nil)
	req.Header.Set("X-Forwarded-For", "8.8.8.8, 127.0.0.1")
	req.RemoteAddr = "127.0.0.1:12345"

	got := extractRealClientIPFromReq(req)
	if got != "8.8.8.8" {
		t.Fatalf("expected forwarded client IP, got %q", got)
	}
}

// A client that prepends its own address must not displace the address the
// trusted local proxy appended, otherwise it can choose which IP gets blocked.
func TestExtractRealClientIPIgnoresClientPrependedEntry(t *testing.T) {
	req := httptestRequest("GET", "/", nil)
	req.Header.Set("X-Forwarded-For", "1.1.1.1, 203.0.113.10")
	req.RemoteAddr = "127.0.0.1:12345"

	got := extractRealClientIPFromReq(req)
	if got != "203.0.113.10" {
		t.Fatalf("expected proxy-appended client IP, got %q", got)
	}
}

func TestBuildParsedRequestRejectsOversizedBody(t *testing.T) {
	handler := NewHandler("127.0.0.1:80", engine.NewPipeline(engine.NewRuleSet(), 60, 10), 30, 30)
	body := bytes.NewReader(bytes.Repeat([]byte("a"), int(maxInspectableBodyBytes)+1))
	req := httptestRequest("POST", "/upload", body)

	_, err := handler.buildParsedRequest(req, 30*time.Second)
	if err == nil {
		t.Fatal("expected oversized body error")
	}
}

func TestMaintenanceModeReturnsMaintenancePage(t *testing.T) {
	handler := NewHandler("127.0.0.1:80", engine.NewPipeline(engine.NewRuleSet(), 60, 10), 30, 30)
	handler.SetSiteResolver(NewMemorySiteResolver([]model.Site{{
		ID:              "site-1",
		Name:            "测试站点",
		Domains:         []string{"www.example.com"},
		Upstream:        "127.0.0.1:65535",
		Enabled:         true,
		MaintenanceMode: true,
	}}))

	req := httptest.NewRequest("GET", "http://www.example.com/", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected maintenance status %d, got %d", http.StatusServiceUnavailable, rec.Code)
	}
	if got := rec.Header().Get("Content-Type"); got != "text/html; charset=utf-8" {
		t.Fatalf("unexpected content type: %q", got)
	}
	if !bytes.Contains(rec.Body.Bytes(), []byte("维护模式")) {
		t.Fatalf("maintenance page missing expected text: %s", rec.Body.String())
	}
}

func httptestRequest(method, target string, body *bytes.Reader) *http.Request {
	var reqBody io.Reader
	if body != nil {
		reqBody = body
	}
	req, err := http.NewRequest(method, target, reqBody)
	if err != nil {
		panic(err)
	}
	req.RemoteAddr = "127.0.0.1:12345"
	req.Header.Set("User-Agent", "test")
	return req
}

func TestObservationPersistenceDecisionDowngradesEnforcement(t *testing.T) {
	for _, action := range []core.Action{core.ActionBlock, core.ActionRateLimit} {
		original := &core.Decision{Action: action}
		observed := observationPersistenceDecision(original, true)
		if observed == original {
			t.Fatalf("expected copied decision for %s", action)
		}
		if observed.Action != core.ActionLog {
			t.Fatalf("expected audit-only action for %s, got %s", action, observed.Action)
		}
		if original.Action != action {
			t.Fatalf("original action was mutated: got %s want %s", original.Action, action)
		}
	}

	allowed := &core.Decision{Action: core.ActionAllow}
	if got := observationPersistenceDecision(allowed, true); got != allowed {
		t.Fatal("allow decision should not be copied or changed")
	}
	blocking := &core.Decision{Action: core.ActionBlock}
	if got := observationPersistenceDecision(blocking, false); got != blocking {
		t.Fatal("enforcement decision should stay intact outside observation mode")
	}
}

func TestTrimSpace(t *testing.T) {
	if got := trimSpace("\t 1.2.3.4 \r\n"); got != "1.2.3.4" {
		t.Fatalf("unexpected trimmed value: %q", got)
	}
}

func TestServeHTTPV2DetectionPublishesAttackLog(t *testing.T) {
	rules := engine.NewRuleSet()
	rules.AddRule(&engine.PatternRule{BaseRule: engine.BaseRule{
		RuleID:           "SQLI-1",
		RuleName:         "SQL Injection",
		RuleSeverity:     "critical",
		CompiledPatterns: []*regexp.Regexp{regexp.MustCompile(`(?i)union\s+select`)},
		MatchLocations:   []string{"query"},
	}})

	pipeline := engine.NewPipeline(engine.NewRuleSet(), 1000, 100)
	defer pipeline.Close()

	service, err := v2service.New(v2service.Config{}, rules)
	if err != nil {
		t.Fatalf("new v2 service: %v", err)
	}
	defer service.Close()

	handler := NewHandler("127.0.0.1:1", pipeline, 30, 30)
	handler.SetV2Service(service)

	req := httptest.NewRequest("GET", "http://example.com/search?q=1%20union%20select", nil)
	req.RemoteAddr = "203.0.113.9:12345"
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}

	select {
	case entry := <-pipeline.AttackLogChan():
		if entry.RuleID != "SQLI-1" {
			t.Fatalf("RuleID = %q, want SQLI-1", entry.RuleID)
		}
		if entry.Severity != "critical" {
			t.Fatalf("Severity = %q, want critical", entry.Severity)
		}
		if entry.Source == "" {
			t.Fatal("Source must not be empty")
		}
		if entry.ClientIP != "203.0.113.9" {
			t.Fatalf("ClientIP = %q, want 203.0.113.9", entry.ClientIP)
		}
		if entry.Action != string(core.ActionBlock) {
			t.Fatalf("Action = %q, want %q", entry.Action, core.ActionBlock)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("expected an attack log entry for the V2 detection")
	}
}

func TestAttackLogForDecisionSkipsCleanTraffic(t *testing.T) {
	clean := &core.Decision{Action: core.ActionAllow}
	if _, ok := attackLogForDecision(&model.ParsedRequest{ID: "r"}, clean); ok {
		t.Fatal("a clean decision must not produce an attack log")
	}
	if _, ok := attackLogForDecision(nil, clean); ok {
		t.Fatal("a nil request must not produce an attack log")
	}

	detected := &core.Decision{
		Action:     core.ActionBlock,
		Detections: []core.Detection{{RuleID: "XSS-1", Name: "XSS"}},
		Risk:       core.RiskResult{Score: 95, Level: "critical"},
	}
	entry, ok := attackLogForDecision(&model.ParsedRequest{ID: "r", ClientIP: "203.0.113.1"}, detected)
	if !ok {
		t.Fatal("a detected decision must produce an attack log")
	}
	if entry.RuleID != "XSS-1" || entry.Severity != "critical" || entry.Action != string(core.ActionBlock) {
		t.Fatalf("unexpected attack log: %+v", entry)
	}
}
