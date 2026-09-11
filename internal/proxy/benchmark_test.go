package proxy

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"zhiyuwaf/internal/engine"
	v2service "zhiyuwaf/internal/v2"
)

// newBenchmarkHandler wires the handler exactly the way production does: the V2
// service owns decisions and the legacy pipeline only supplies the observation
// flag and the shared attack-log stream. Without the V2 service the benchmarks
// would measure an uninspected pass-through instead of the real decision path.
func newBenchmarkHandler(b *testing.B) *Handler {
	b.Helper()

	rules := engine.NewRuleSet()
	if err := rules.LoadFromDir("../../configs/rules"); err != nil {
		b.Fatalf("load rules: %v", err)
	}

	pipeline := engine.NewPipeline(engine.NewRuleSet(), 100000, 10000)
	b.Cleanup(pipeline.Close)

	// Drain the attack-log stream like the production consumer does, so the
	// bounded channel does not fill up and log a drop on every iteration.
	go func() {
		for range pipeline.AttackLogChan() {
		}
	}()

	service, err := v2service.New(v2service.Config{RequestsPerMinute: 100000, BurstSize: 10000}, rules)
	if err != nil {
		b.Fatalf("new v2 service: %v", err)
	}
	b.Cleanup(service.Close)

	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		w.Write([]byte("OK"))
	}))
	b.Cleanup(backend.Close)

	handler := NewHandler(backend.URL, pipeline, 30, 30)
	handler.SetV2Service(service)
	return handler
}

func BenchmarkHandler(b *testing.B) {
	handler := newBenchmarkHandler(b)

	req := httptest.NewRequest("GET", "/test", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}
}

func BenchmarkHandlerWithAttack(b *testing.B) {
	handler := newBenchmarkHandler(b)

	req := httptest.NewRequest("GET", "/test?id=1%20UNION%20SELECT%20*%20FROM%20users", nil)
	req.Header.Set("User-Agent", "sqlmap/1.0")

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		handler.ServeHTTP(httptest.NewRecorder(), req)
	}
}
