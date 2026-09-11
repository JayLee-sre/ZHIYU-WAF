package core

import (
	"context"
	"errors"
	"net"
	"net/url"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

type testRiskEngine struct{}

func (testRiskEngine) Evaluate(_ Context, _ *RequestContext, detections []Detection) RiskResult {
	if len(detections) == 0 {
		return RiskResult{Action: ActionAllow, Level: "low"}
	}
	return RiskResult{Score: 90, Level: "critical", Action: ActionBlock, Reasons: []string{"test"}}
}

func TestPipelineProcessesStagesInOrderAndDecidesOnce(t *testing.T) {
	var order []string
	first := FunctionalStage{StageName: "first", Handler: func(_ Context, _ *RequestContext, state *PipelineState) error {
		order = append(order, "first")
		state.AddDetection(Detection{RuleID: "R-1", Severity: 120, Confidence: 2})
		return nil
	}}
	second := FunctionalStage{StageName: "second", Handler: func(_ Context, _ *RequestContext, state *PipelineState) error {
		order = append(order, "second")
		state.AddDetection(Detection{RuleID: "R-2", Severity: 50, Confidence: 0.8})
		return nil
	}}
	pipeline, err := NewPipeline(testRiskEngine{}, first, second)
	if err != nil {
		t.Fatalf("NewPipeline: %v", err)
	}
	request := &RequestContext{RequestID: "req-1", ClientIP: net.ParseIP("203.0.113.9"), Query: url.Values{}}
	decision, err := pipeline.Process(context.Background(), request)
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	if !reflect.DeepEqual(order, []string{"first", "second"}) {
		t.Fatalf("unexpected stage order: %v", order)
	}
	if decision.Action != ActionBlock || decision.Risk.Score != 90 {
		t.Fatalf("unexpected decision: %#v", decision)
	}
	if decision.Detections[0].Severity != 100 || decision.Detections[0].Confidence != 1 {
		t.Fatalf("detection was not clamped: %#v", decision.Detections[0])
	}
}

func TestPipelineStopsOnStageError(t *testing.T) {
	pipeline, err := NewPipeline(testRiskEngine{}, FunctionalStage{StageName: "broken", Handler: func(_ Context, _ *RequestContext, _ *PipelineState) error {
		return errors.New("broken stage")
	}})
	if err != nil {
		t.Fatal(err)
	}
	_, err = pipeline.Process(context.Background(), &RequestContext{})
	if err == nil || err.Error() != "stage broken: broken stage" {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestRequestContextCloneIsIndependent(t *testing.T) {
	request := &RequestContext{
		ClientIP:  net.ParseIP("2001:db8::1"),
		Query:     url.Values{"a": {"one"}},
		Metadata:  map[string]any{"x": "one"},
		Body:      []byte("body"),
		StartTime: time.Now(),
	}
	clone := request.Clone()
	clone.Query.Set("a", "two")
	clone.Metadata["x"] = "two"
	clone.Body[0] = 'B'
	if request.Query.Get("a") != "one" || request.Metadata["x"] != "one" || string(request.Body) != "body" {
		t.Fatalf("clone mutated original: %#v", request)
	}
}

type observedStage struct {
	name     string
	duration time.Duration
	err      error
}

type recordingObserver struct {
	mu      sync.Mutex
	entries []observedStage
}

func (o *recordingObserver) ObserveStage(name string, duration time.Duration, err error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.entries = append(o.entries, observedStage{name: name, duration: duration, err: err})
}

func (o *recordingObserver) observed() []observedStage {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]observedStage(nil), o.entries...)
}

// TestPipelineRecoversFromStagePanic pins the fail-safe contract: a defective
// detector degrades one request instead of unwinding the serving goroutine, and
// the pipeline keeps working for subsequent requests.
func TestPipelineRecoversFromStagePanic(t *testing.T) {
	pipeline, err := NewPipeline(testRiskEngine{}, FunctionalStage{StageName: "boom", Handler: func(_ Context, _ *RequestContext, _ *PipelineState) error {
		panic("handler exploded")
	}})
	if err != nil {
		t.Fatal(err)
	}

	decision, err := pipeline.Process(context.Background(), &RequestContext{})
	if err == nil {
		t.Fatal("expected an error from the panicking stage")
	}
	if decision != nil {
		t.Fatalf("expected no decision, got %#v", decision)
	}
	if !strings.Contains(err.Error(), "stage boom: panicked: handler exploded") {
		t.Fatalf("unexpected error: %v", err)
	}
	var panicErr *StagePanicError
	if !errors.As(err, &panicErr) {
		t.Fatalf("error does not wrap StagePanicError: %v", err)
	}
	if panicErr.Stage != "boom" || len(panicErr.Stack) == 0 {
		t.Fatalf("panic error is missing triage data: %#v", panicErr)
	}

	// The process must stay usable: a second call reaches the same conclusion
	// rather than hanging or crashing.
	if _, err := pipeline.Process(context.Background(), &RequestContext{}); err == nil {
		t.Fatal("expected the second request to report the same fault")
	}
}

func TestPipelineObserverReceivesStageTimings(t *testing.T) {
	observer := &recordingObserver{}
	failing := errors.New("stage failed")
	stage := FunctionalStage{StageName: "observed", Handler: func(_ Context, _ *RequestContext, _ *PipelineState) error {
		return failing
	}}
	pipeline, err := NewPipelineWithOptions(testRiskEngine{}, Options{Observer: observer}, stage)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pipeline.Process(context.Background(), &RequestContext{}); err == nil {
		t.Fatal("expected the stage error to surface")
	}

	entries := observer.observed()
	if len(entries) != 1 {
		t.Fatalf("expected one observation, got %#v", entries)
	}
	if entries[0].name != "observed" {
		t.Fatalf("unexpected stage name: %q", entries[0].name)
	}
	if entries[0].duration < 0 {
		t.Fatalf("unexpected duration: %v", entries[0].duration)
	}
	if !errors.Is(entries[0].err, failing) {
		t.Fatalf("observer did not receive the stage error: %v", entries[0].err)
	}
}

// TestPipelineStageTimeoutIsApplied documents that a configured stage budget
// reaches cooperative stages through the context they are handed.
func TestPipelineStageTimeoutIsApplied(t *testing.T) {
	const budget = 20 * time.Millisecond
	observer := &recordingObserver{}
	slow := FunctionalStage{StageName: "slow", Handler: func(ctx Context, _ *RequestContext, _ *PipelineState) error {
		select {
		case <-ctx.Done():
		case <-time.After(2 * time.Second):
			t.Error("stage context was never cancelled")
		}
		return nil
	}}
	pipeline, err := NewPipelineWithOptions(testRiskEngine{}, Options{StageTimeout: budget, Observer: observer}, slow)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pipeline.Process(context.Background(), &RequestContext{}); err != nil {
		t.Fatalf("Process: %v", err)
	}
	entries := observer.observed()
	if len(entries) != 1 {
		t.Fatalf("expected one observation, got %#v", entries)
	}
	if entries[0].duration < budget {
		t.Fatalf("stage budget was not applied: ran for %v, budget %v", entries[0].duration, budget)
	}
}

func TestNewPipelineWithOptionsRejectsInvalidConfiguration(t *testing.T) {
	if _, err := NewPipelineWithOptions(testRiskEngine{}, Options{StageTimeout: -time.Second}); err == nil {
		t.Fatal("expected a negative stage timeout to be rejected")
	}
	if _, err := NewPipeline(testRiskEngine{}, FunctionalStage{StageName: ""}); err == nil {
		t.Fatal("expected an unnamed stage to be rejected")
	}
}
