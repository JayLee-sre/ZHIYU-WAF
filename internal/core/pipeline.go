package core

import (
	"context"
	"fmt"
	"runtime/debug"
	"time"
)

// StageObserver receives per-stage timing and failure signals. Implementations
// must be safe for concurrent use because a single Pipeline serves many
// requests at once.
type StageObserver interface {
	ObserveStage(name string, duration time.Duration, err error)
}

// Options tunes optional pipeline behaviour. The zero value preserves the
// original sequential, unbounded behaviour.
type Options struct {
	// StageTimeout bounds how long a single stage may run. A zero value
	// disables the bound. The limit is cooperative: a stage that never polls
	// the supplied context cannot be preempted, but any stage that does (the
	// rule engine checks it between match locations) is interrupted.
	StageTimeout time.Duration
	// Observer is optional. A nil observer disables stage telemetry.
	Observer StageObserver
}

// Pipeline executes stages in a deterministic order and delegates the final
// action exclusively to its RiskEngine. It is safe for concurrent requests as
// stages are expected to keep request-local state in PipelineState.
type Pipeline struct {
	stages       []Stage
	risk         RiskEngine
	stageTimeout time.Duration
	observer     StageObserver
}

// NewPipeline constructs a pipeline with an explicit stage ordering.
func NewPipeline(risk RiskEngine, stages ...Stage) (*Pipeline, error) {
	return NewPipelineWithOptions(risk, Options{}, stages...)
}

// NewPipelineWithOptions constructs a pipeline with optional stage telemetry and
// a cooperative per-stage timeout. Configuration is fixed at construction time
// so Process stays lock-free and safe for concurrent use.
func NewPipelineWithOptions(risk RiskEngine, options Options, stages ...Stage) (*Pipeline, error) {
	if risk == nil {
		return nil, fmt.Errorf("risk engine is required")
	}
	if options.StageTimeout < 0 {
		return nil, fmt.Errorf("stage timeout must not be negative")
	}
	for i, stage := range stages {
		if stage == nil {
			return nil, fmt.Errorf("stage %d is nil", i)
		}
		if stage.Name() == "" {
			return nil, fmt.Errorf("stage %d has no name", i)
		}
	}
	return &Pipeline{
		stages:       append([]Stage(nil), stages...),
		risk:         risk,
		stageTimeout: options.StageTimeout,
		observer:     options.Observer,
	}, nil
}

// Stages returns a copy of the configured processing order for diagnostics.
func (p *Pipeline) Stages() []string {
	if p == nil {
		return nil
	}
	out := make([]string, 0, len(p.stages))
	for _, stage := range p.stages {
		out = append(out, stage.Name())
	}
	return out
}

// Process runs stages, preserving cancellation semantics. Stage failures are
// returned to the caller; callers can choose a fail-open response while still
// recording the operational fault separately.
//
// A stage that panics is converted into a StagePanicError rather than unwinding
// the caller's goroutine, so a defective detector degrades a single request
// instead of tearing down the listener that is serving it.
func (p *Pipeline) Process(ctx context.Context, req *RequestContext) (*Decision, error) {
	if p == nil || p.risk == nil {
		return nil, fmt.Errorf("pipeline is not initialized")
	}
	if req == nil {
		return nil, fmt.Errorf("request context is required")
	}
	if req.Metadata == nil {
		req.Metadata = make(map[string]any)
	}
	state := &PipelineState{Metadata: make(map[string]any)}
	for _, stage := range p.stages {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		stageCtx, cancel := p.stageContext(ctx)
		started := time.Now()
		err := processStage(stageCtx, stage, req, state)
		cancel()
		if p.observer != nil {
			p.observer.ObserveStage(stage.Name(), time.Since(started), err)
		}
		if err != nil {
			return nil, fmt.Errorf("stage %s: %w", stage.Name(), err)
		}
	}
	risk := p.risk.Evaluate(ctx, req, state.Detections)
	return &Decision{
		Action:     risk.Action,
		Risk:       risk,
		Detections: append([]Detection(nil), state.Detections...),
		RequestID:  req.RequestID,
	}, nil
}

// stageContext bounds a single stage when a timeout is configured. The returned
// cancel function is always safe to call, including on the unbounded path.
func (p *Pipeline) stageContext(ctx context.Context) (Context, func()) {
	if p.stageTimeout <= 0 {
		return ctx, func() {}
	}
	stageCtx, cancel := context.WithTimeout(ctx, p.stageTimeout)
	return stageCtx, cancel
}

// processStage isolates one stage so that a panic is reported as an ordinary
// error. Cancellation is deliberately not converted here: a stage that observes
// a deadline reports it through its own returned error.
func processStage(ctx Context, stage Stage, req *RequestContext, state *PipelineState) (err error) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err = &StagePanicError{Stage: stage.Name(), Value: recovered, Stack: debug.Stack()}
		}
	}()
	return stage.Process(ctx, req, state)
}

// StagePanicError reports a stage that panicked. Stack is captured at recovery
// time so the fault can be triaged from logs.
//
// The stack is part of Error() because this error is expected to be logged by a
// fail-open caller rather than returned to an untrusted client. Callers that
// surface errors to users should use errors.As and report Stage and Value only.
type StagePanicError struct {
	Stage string
	Value any
	Stack []byte
}

func (e *StagePanicError) Error() string {
	return fmt.Sprintf("panicked: %v\n%s", e.Value, e.Stack)
}

// FunctionalStage turns a small pure function into a named Stage. It keeps
// adapters for rules, ACL, normalizers, and behavior engines concise.
type FunctionalStage struct {
	StageName string
	Handler   func(ctx Context, req *RequestContext, state *PipelineState) error
}

func (s FunctionalStage) Name() string { return s.StageName }

func (s FunctionalStage) Process(ctx Context, req *RequestContext, state *PipelineState) error {
	if s.Handler == nil {
		return nil
	}
	return s.Handler(ctx, req, state)
}
