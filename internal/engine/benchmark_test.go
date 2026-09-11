package engine

import (
	"context"
	"net"
	"testing"

	"zhiyuwaf/internal/core"
)

// These benchmarks follow the production detector (DetectV2), not the pipeline
// event stream, so a rule-asset regression shows up where it matters.

func benchmarkRuleSet(b *testing.B) *RuleSet {
	b.Helper()
	rs := NewRuleSet()
	if err := rs.LoadFromDir("../../configs/rules"); err != nil {
		b.Fatalf("load rules: %v", err)
	}
	return rs
}

func benchmarkRequest(method, path string, query map[string][]string, userAgent string, body []byte) *core.RequestContext {
	return &core.RequestContext{
		RequestID: "bench",
		ClientIP:  net.ParseIP("1.2.3.4"),
		Method:    method,
		Host:      "example.test",
		Path:      path,
		Query:     query,
		Header: map[string][]string{
			"User-Agent": {userAgent},
			"Accept":     {"text/html"},
		},
		Body: body,
	}
}

func BenchmarkDetectV2(b *testing.B) {
	rs := benchmarkRuleSet(b)
	req := benchmarkRequest("GET", "/admin/login", map[string][]string{"user": {"admin"}, "pass": {"test"}}, "Mozilla/5.0", nil)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rs.DetectV2(context.Background(), req)
	}
}

func BenchmarkDetectV2WithBody(b *testing.B) {
	rs := benchmarkRuleSet(b)
	req := benchmarkRequest("POST", "/api/login", nil, "curl/7.68.0", []byte(`{"username":"admin","password":"test' OR 1=1--"}`))

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rs.DetectV2(context.Background(), req)
	}
}

func BenchmarkDetectV2Clean(b *testing.B) {
	rs := benchmarkRuleSet(b)
	req := benchmarkRequest("GET", "/api/v1/products", map[string][]string{"page": {"1"}, "limit": {"20"}}, "Mozilla/5.0", nil)

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rs.DetectV2(context.Background(), req)
	}
}

func BenchmarkDetectV2Parallel(b *testing.B) {
	rs := benchmarkRuleSet(b)
	req := benchmarkRequest("GET", "/admin/login", map[string][]string{"user": {"admin"}}, "sqlmap/1.0", nil)

	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			rs.DetectV2(context.Background(), req)
		}
	})
}
