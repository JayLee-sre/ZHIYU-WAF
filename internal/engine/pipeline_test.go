package engine

import (
	"regexp"
	"testing"
	"time"

	"zhiyuwaf/internal/model"
)

// TestPipeline_AttackLogChannel pins the Pipeline responsibility the request
// path still depends on: publishing decision events to the shared stream that
// persistence, alerting and the dashboard live feed consume.
func TestPipeline_AttackLogChannel(t *testing.T) {
	p := NewPipeline()
	p.EmitAttackLog(model.AttackLog{ClientIP: "1.2.3.4", RuleID: "IP-BLACK"})

	select {
	case entry := <-p.AttackLogChan():
		if entry.ClientIP != "1.2.3.4" {
			t.Errorf("expected IP 1.2.3.4, got %s", entry.ClientIP)
		}
		if entry.RuleID != "IP-BLACK" {
			t.Errorf("expected IP-BLACK, got %s", entry.RuleID)
		}
	case <-time.After(100 * time.Millisecond):
		t.Error("expected attack log in channel")
	}
}

// TestPipeline_CloseStopsEmitting covers the shutdown contract: the consumer sees
// a closed channel, and a late decision event cannot panic or block the caller.
func TestPipeline_CloseStopsEmitting(t *testing.T) {
	p := NewPipeline()
	p.Close()

	if _, ok := <-p.AttackLogChan(); ok {
		t.Error("closing the pipeline must close the attack log channel")
	}
	p.EmitAttackLog(model.AttackLog{ClientIP: "1.2.3.4"})
}

func TestPipeline_ObservationMode(t *testing.T) {
	p := NewPipeline()

	if p.IsObservationMode() {
		t.Error("observation mode must start disabled")
	}
	p.SetObservationMode(true)
	if !p.IsObservationMode() {
		t.Error("observation mode should be enabled")
	}
	p.SetObservationMode(false)
	if p.IsObservationMode() {
		t.Error("observation mode should be disabled again")
	}
}

func mustCompile(t *testing.T, patterns ...string) []*regexp.Regexp {
	t.Helper()
	var result []*regexp.Regexp
	for _, p := range patterns {
		re, err := regexp.Compile(p)
		if err != nil {
			t.Fatalf("failed to compile pattern %q: %v", p, err)
		}
		result = append(result, re)
	}
	return result
}
