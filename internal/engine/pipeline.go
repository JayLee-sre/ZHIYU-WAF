package engine

import (
	"log"
	"sync"
	"sync/atomic"

	"zhiyuwaf/internal/model"
)

// Pipeline owns the shared downstream event stream that feeds persistence,
// alerting and the dashboard live feed, plus the global observation flag.
//
// It is deliberately not a decision path: V2 (internal/v2) owns request
// decisions. The legacy V1 stage machine was removed once its last unique
// capabilities — geo-blocking and AI deep analysis — were ported to V2, so this
// type no longer carries detectors, IP lists or provider hooks that a caller
// could mistake for enforcement.
type Pipeline struct {
	attackLogCh     chan model.AttackLog
	observationMode bool
	mu              sync.RWMutex
	emitMu          sync.RWMutex // guards attackLogCh against concurrent Close
	closed          int32        // atomic: 1 if closed
}

func NewPipeline() *Pipeline {
	return &Pipeline{
		attackLogCh: make(chan model.AttackLog, 1000),
	}
}

// Close shuts down the pipeline's event stream.
func (p *Pipeline) Close() {
	atomic.StoreInt32(&p.closed, 1)
	p.emitMu.Lock()
	defer p.emitMu.Unlock()
	close(p.attackLogCh)
}

func (p *Pipeline) AttackLogChan() <-chan model.AttackLog {
	return p.attackLogCh
}

// EmitAttackLog publishes a decision event to the shared attack-log stream that
// feeds persistence, alerting and the dashboard live feed.
//
// Emitting is non-blocking and safe to call concurrently with Close: the caller
// never stalls the request path, and a send can never race the channel close.
func (p *Pipeline) EmitAttackLog(entry model.AttackLog) {
	if p == nil {
		return
	}
	p.emitMu.RLock()
	defer p.emitMu.RUnlock()
	if atomic.LoadInt32(&p.closed) == 1 {
		return
	}
	select {
	case p.attackLogCh <- entry:
	default:
		log.Println("attack log channel full, dropping log")
	}
}

func (p *Pipeline) SetObservationMode(enabled bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.observationMode = enabled
}

func (p *Pipeline) IsObservationMode() bool {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.observationMode
}
