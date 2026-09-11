// Package v2 wires V2 domain stages to existing local rule assets.
package v2

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"zhiyuwaf/internal/behavior"
	"zhiyuwaf/internal/core"
	"zhiyuwaf/internal/engine"
	"zhiyuwaf/internal/engine/builtin"
	"zhiyuwaf/internal/model"
	"zhiyuwaf/internal/normalize"
	"zhiyuwaf/internal/risk"
)

// Config controls only local V2 behavior. Providers and host firewall actions
// are intentionally configured outside this service.
type Config struct {
	RequestsPerMinute int
	BurstSize         int
	Behavior          behavior.Config
	Risk              risk.Config
}

// GeoResolver answers country questions about a client IP. Both methods must be
// cheap: CachedCountryCode is read on the request path and a cache miss reports
// ok=false instead of performing an external lookup, because the free geo
// provider can take seconds to answer and that latency would land on the
// protected site. Callers warm the cache through WarmCache and decide from the
// next request onwards.
type GeoResolver interface {
	CachedCountryCode(ip string) (string, bool)
	WarmCache(ip string)
}

// Analyzer is the optional deep-analysis provider. It is declared here, rather
// than imported, so V2 depends only on the method set it actually uses.
type Analyzer interface {
	AnalyzeAsync(ctx context.Context, req *model.ParsedRequest) <-chan *model.DetectionResult
}

// geoBlockSeverity and aiVerdictSeverity are policy verdicts, not heuristics. A
// country the operator blocked and an analyzer verdict that already passed the
// analyzer's own confidence, quota and circuit-breaker gates must reach the risk
// engine's block threshold, otherwise the configured policy would silently
// degrade into a rate limit or a log line. The analyzer's fail-closed
// "AI unavailable" verdict is included on purpose: it is how a fail_open=false
// deployment asks for a block when the provider cannot answer.
const (
	geoBlockSeverity  = 95
	aiVerdictSeverity = 95
)

// analyzerBodyPreviewBytes mirrors the preview the proxy builds, so the analyzer
// cache keys stay identical to the ones produced before the port.
const analyzerBodyPreviewBytes = 500

// Service owns request-local V2 processing and bounded local state.
type Service struct {
	pipeline   *core.Pipeline
	rules      *engine.RuleSet
	behavior   *behavior.Engine
	limiter    *builtin.RateLimiter
	geoChecker *builtin.GeoChecker

	// stateMu guards the reload-swappable local state: rule assets, IP lists and
	// the optional geo/AI providers. Each field is replaced wholesale by the
	// dashboard hot-reload callbacks while requests are in flight.
	stateMu   sync.RWMutex
	whitelist map[string]bool
	blacklist map[string]bool
	geo       GeoResolver
	analyzer  Analyzer
}

func New(cfg Config, rules *engine.RuleSet) (*Service, error) {
	service := &Service{
		rules:      rules,
		behavior:   behavior.New(cfg.Behavior),
		limiter:    builtin.NewRateLimiter(cfg.RequestsPerMinute, cfg.BurstSize),
		geoChecker: builtin.NewGeoChecker(),
		whitelist:  make(map[string]bool),
		blacklist:  make(map[string]bool),
	}
	pipeline, err := core.NewPipeline(risk.New(cfg.Risk),
		normalize.Normalizer{},
		core.FunctionalStage{StageName: "acl", Handler: service.aclStage},
		core.FunctionalStage{StageName: "geo", Handler: service.geoStage},
		core.FunctionalStage{StageName: "rate_limit", Handler: service.rateStage},
		core.FunctionalStage{StageName: "rules", Handler: service.ruleStage},
		core.FunctionalStage{StageName: "behavior", Handler: service.behaviorStage},
		core.FunctionalStage{StageName: "ai", Handler: service.aiStage},
	)
	if err != nil {
		service.Close()
		return nil, err
	}
	service.pipeline = pipeline
	return service, nil
}

func (s *Service) Close() {
	if s == nil {
		return
	}
	if s.behavior != nil {
		s.behavior.Close()
	}
	if s.limiter != nil {
		s.limiter.Stop()
	}
}

func (s *Service) UpdateRules(rules *engine.RuleSet) {
	if s == nil {
		return
	}
	s.stateMu.Lock()
	s.rules = rules
	s.stateMu.Unlock()
}

func (s *Service) UpdateIPLists(whitelist, blacklist map[string]bool) {
	if s == nil {
		return
	}
	s.stateMu.Lock()
	defer s.stateMu.Unlock()
	s.whitelist = normalizeList(whitelist)
	s.blacklist = normalizeList(blacklist)
}

// SetGeoResolver installs the geo lookup backing the "blocked countries" rule.
// A nil resolver disables geo classification.
func (s *Service) SetGeoResolver(resolver GeoResolver) {
	if s == nil {
		return
	}
	s.stateMu.Lock()
	s.geo = resolver
	s.stateMu.Unlock()
}

// UpdateGeoRules replaces the set of blocked country codes.
func (s *Service) UpdateGeoRules(blocked []string) {
	if s == nil {
		return
	}
	s.geoChecker.Update(blocked)
}

// SetAIAnalyzer installs or clears the optional deep-analysis provider.
func (s *Service) SetAIAnalyzer(analyzer Analyzer) {
	if s == nil {
		return
	}
	s.stateMu.Lock()
	s.analyzer = analyzer
	s.stateMu.Unlock()
}

// Inspect converts a proxy-neutral ParsedRequest into the V2 core context and
// returns a single transparent decision. It performs no persistence or host
// firewall operation.
func (s *Service) Inspect(ctx context.Context, request *model.ParsedRequest) (*core.Decision, *core.RequestContext, error) {
	if s == nil || s.pipeline == nil {
		return nil, nil, fmt.Errorf("V2 service is not initialized")
	}
	v2Request, err := requestContext(request)
	if err != nil {
		return nil, nil, err
	}
	decision, err := s.pipeline.Process(ctx, v2Request)
	if err != nil {
		return nil, v2Request, err
	}
	now := time.Now()
	s.behavior.Observe(ctx, behavior.Event{IP: v2Request.ClientIP, Type: behavior.EventRequest, CreatedAt: now})
	if len(decision.Detections) > 0 {
		s.behavior.Observe(ctx, behavior.Event{IP: v2Request.ClientIP, Type: behavior.EventAttack, CreatedAt: now})
	}
	return decision, v2Request, nil
}

func (s *Service) aclStage(_ core.Context, request *core.RequestContext, state *core.PipelineState) error {
	ip := canonicalIP(request.ClientIP)
	if ip == "" {
		return fmt.Errorf("client IP is required")
	}
	s.stateMu.RLock()
	whitelisted := s.whitelist[ip]
	blacklisted := s.blacklist[ip]
	s.stateMu.RUnlock()
	if whitelisted {
		state.Metadata["acl_whitelisted"] = true
		return nil
	}
	if blacklisted {
		state.AddDetection(core.Detection{RuleID: "ACL-BLACKLIST", Name: "IP Blacklist", Category: "acl", Severity: 100, Confidence: 1, Message: "client IP is in the local blocklist", Source: "local"})
	}
	return nil
}

// geoStage blocks requests whose client IP resolves to an operator-blocked
// country. The lookup is external and slow, so the stage only consults the
// resolver cache: a miss schedules a background lookup and lets the request
// through. Enforcement therefore starts with the second request from an address,
// which is the documented price of keeping the hot path free of a provider call.
func (s *Service) geoStage(_ core.Context, request *core.RequestContext, state *core.PipelineState) error {
	if state.Metadata["acl_whitelisted"] == true {
		return nil
	}
	s.stateMu.RLock()
	resolver := s.geo
	s.stateMu.RUnlock()
	if resolver == nil || s.geoChecker == nil {
		return nil
	}
	ip := canonicalIP(request.ClientIP)
	if ip == "" {
		return nil
	}
	countryCode, cached := resolver.CachedCountryCode(ip)
	if !cached {
		resolver.WarmCache(ip)
		return nil
	}
	if !s.geoChecker.IsBlocked(countryCode) {
		return nil
	}
	state.AddDetection(core.Detection{
		RuleID:     "GEO-BLOCK",
		Name:       "Geo-Location Blocked",
		Category:   "geo",
		Severity:   geoBlockSeverity,
		Confidence: 1,
		Message:    "client IP belongs to a blocked country (" + countryCode + ")",
		Source:     "local",
	})
	return nil
}

func (s *Service) rateStage(_ core.Context, request *core.RequestContext, state *core.PipelineState) error {
	if state.Metadata["acl_whitelisted"] == true {
		return nil
	}
	if s.limiter != nil && !s.limiter.Allow(canonicalIP(request.ClientIP)) {
		state.AddDetection(core.Detection{RuleID: "RATE-IP", Name: "IP Rate Limit", Category: "frequency", Severity: 70, Confidence: 1, Message: "per-IP request rate exceeded", Source: "local"})
	}
	return nil
}

func (s *Service) ruleStage(ctx core.Context, request *core.RequestContext, state *core.PipelineState) error {
	if state.Metadata["acl_whitelisted"] == true {
		return nil
	}
	s.stateMu.RLock()
	rules := s.rules
	s.stateMu.RUnlock()
	if rules == nil {
		return nil
	}
	for _, detection := range rules.DetectV2(contextFrom(ctx), request) {
		state.AddDetection(detection)
	}
	return nil
}

func (s *Service) behaviorStage(_ core.Context, request *core.RequestContext, state *core.PipelineState) error {
	if state.Metadata["acl_whitelisted"] == true {
		return nil
	}
	snapshot := s.behavior.Snapshot(context.Background(), request.ClientIP)
	for _, counts := range snapshot.Windows {
		if counts[behavior.EventAttack] >= 5 {
			state.AddDetection(core.Detection{RuleID: "BEHAVIOR-ATTACK", Name: "Repeated attack behavior", Category: "behavior", Severity: 65, Confidence: 0.9, Message: "repeated attack detections in a local time window", Source: "local"})
			break
		}
		if counts[behavior.EventRequest] >= 120 {
			state.AddDetection(core.Detection{RuleID: "BEHAVIOR-FREQUENCY", Name: "Abnormal request behavior", Category: "behavior", Severity: 45, Confidence: 0.8, Message: "abnormal request volume in a local time window", Source: "local"})
			break
		}
	}
	return nil
}

// aiStage adds optional deep-analysis evidence. Deep analysis costs provider
// quota and money, so it is the most restricted stage: it never runs for
// whitelisted or site-disabled requests, and it is skipped as soon as the local
// stages produced evidence. That mirrors the legacy ordering, where AI only ran
// after the rule engine found nothing, and keeps the provider bill tied to
// otherwise-unexplained traffic.
func (s *Service) aiStage(ctx core.Context, request *core.RequestContext, state *core.PipelineState) error {
	if state.Metadata["acl_whitelisted"] == true {
		return nil
	}
	// The per-site switch travels as request metadata because it describes the
	// routing decision for this request, like the normalizer's derived fields.
	if request.Metadata["ai_disabled"] == true {
		return nil
	}
	if len(state.Detections) > 0 {
		return nil
	}
	s.stateMu.RLock()
	analyzer := s.analyzer
	s.stateMu.RUnlock()
	if analyzer == nil {
		return nil
	}
	parsed := parsedRequestForAnalyzer(request)
	if parsed == nil {
		return nil
	}

	select {
	case result := <-analyzer.AnalyzeAsync(contextFrom(ctx), parsed):
		if result == nil || !result.Blocked {
			return nil
		}
		ruleID := result.RuleID
		if ruleID == "" {
			ruleID = "AI-DETECTED"
		}
		name := result.RuleName
		if name == "" {
			name = "AI Detection"
		}
		state.AddDetection(core.Detection{
			RuleID:     ruleID,
			Name:       name,
			Category:   "ai",
			Severity:   aiVerdictSeverity,
			Confidence: 1,
			Message:    result.Message,
			Source:     "ai",
		})
		return nil
	case <-ctx.Done():
		// The request is already over. Fail open like every other local
		// degradation instead of turning a deadline into a block; the analyzer
		// owns its own timeout and cost limits, and its result channel is
		// buffered and always closed, so abandoning it here leaks nothing.
		return nil
	}
}

// parsedRequestForAnalyzer projects the V2 envelope back onto the provider
// payload shape. The analyzer only reads it and is awaited synchronously, so the
// shared maps are not copied; it returns nil when there is no usable client IP
// to key the analyzer cache and per-IP limiter with.
func parsedRequestForAnalyzer(request *core.RequestContext) *model.ParsedRequest {
	if request == nil || request.ClientIP == nil {
		return nil
	}
	preview := string(request.Body)
	if len(preview) > analyzerBodyPreviewBytes {
		preview = preview[:analyzerBodyPreviewBytes]
	}
	return &model.ParsedRequest{
		ID:          request.RequestID,
		Timestamp:   request.StartTime,
		ClientIP:    request.ClientIP.String(),
		Method:      request.Method,
		Path:        request.Path,
		QueryParams: request.Query,
		Headers:     request.Header,
		Body:        request.Body,
		BodyPreview: preview,
	}
}

func requestContext(request *model.ParsedRequest) (*core.RequestContext, error) {
	if request == nil {
		return nil, fmt.Errorf("request is required")
	}
	ip := net.ParseIP(strings.TrimSpace(request.ClientIP))
	if ip == nil {
		return nil, fmt.Errorf("invalid client IP")
	}
	query := make(url.Values, len(request.QueryParams))
	for key, values := range request.QueryParams {
		query[key] = append([]string(nil), values...)
	}
	headers := make(http.Header, len(request.Headers))
	for key, values := range request.Headers {
		headers[key] = append([]string(nil), values...)
	}
	return &core.RequestContext{
		RequestID: request.ID,
		ClientIP:  ip,
		Method:    request.Method,
		Host:      request.Domain,
		Path:      request.Path,
		Query:     query,
		Header:    headers,
		Body:      append([]byte(nil), request.Body...),
		StartTime: request.Timestamp,
		// ai_disabled carries the per-site "AI deep analysis" switch from the
		// routing layer into the AI stage. Metadata is the designed extension
		// point, so the V2 envelope needs no proxy-specific field.
		Metadata: map[string]any{"ai_disabled": request.SkipAI},
	}, nil
}

func normalizeList(input map[string]bool) map[string]bool {
	out := make(map[string]bool, len(input))
	for raw, enabled := range input {
		if !enabled {
			continue
		}
		if ip := net.ParseIP(strings.TrimSpace(raw)); ip != nil {
			out[canonicalIP(ip)] = true
		}
	}
	return out
}

func canonicalIP(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	if v6 := ip.To16(); v6 != nil {
		return v6.String()
	}
	return ""
}

type backgroundContext struct{ core.Context }

func (backgroundContext) Deadline() (time.Time, bool) { return time.Time{}, false }
func (backgroundContext) Value(any) any               { return nil }

func contextFrom(ctx core.Context) context.Context {
	if std, ok := ctx.(context.Context); ok {
		return std
	}
	return backgroundContext{Context: ctx}
}
