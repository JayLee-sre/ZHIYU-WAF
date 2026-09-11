package engine

import (
	"context"
	"strings"

	"zhiyuwaf/internal/core"
)

// DetectV2 evaluates every matching rule and returns evidence for the V2 risk
// engine. Unlike the legacy Inspect path, it never decides Allow or Block, and
// the evidence it emits is phrased accordingly.
//
// It consumes the V2 core.RequestContext directly so the hot path never has to
// re-project a request back onto the legacy model.ParsedRequest shape.
func (rs *RuleSet) DetectV2(ctx context.Context, req *core.RequestContext) []core.Detection {
	if rs == nil || req == nil {
		return nil
	}
	out := make([]core.Detection, 0)
	for location, rules := range rs.RulesByLocation() {
		if ctx.Err() != nil {
			return out
		}
		variants := ExtractLocationVariantsFromContext(location, req)
		for _, rule := range rules {
			result, evidence, ok := matchRuleWithEvidence(rule, variants)
			if !ok {
				continue
			}
			out = append(out, core.Detection{
				RuleID:     result.RuleID,
				Name:       result.RuleName,
				Category:   categoryForRule(result.RuleID),
				Severity:   severityScore(result.Severity),
				Confidence: confidenceForRuleMatch(evidence),
				Message:    ruleMatchMessage(result.RuleName, location),
				Source:     "rule",
			})
		}
	}
	return out
}

// ruleMatchMessage describes a rule hit for the evidence trail. It deliberately
// avoids two things the legacy Inspect path does: claiming an enforcement action
// (V2 detectors never choose one) and echoing the matched fragment. The legacy
// "blocked: <fragment>" message is stored in RiskResult.Reasons and persisted to
// the blocklist reason, so echoing the fragment would write attacker-controlled
// payload text into stored audit records.
func ruleMatchMessage(ruleName, location string) string {
	name := strings.TrimSpace(ruleName)
	if name == "" {
		name = "rule"
	}
	location = strings.TrimSpace(location)
	if location == "" {
		return name + " matched"
	}
	return name + " matched in " + location
}

// confidenceForRuleMatch weighs a single rule match.
//
// A regex hit is strong evidence that the pattern is present, so the base
// confidence is high. The one signal that reliably weakens it is decoding: text
// that only reveals the pattern after URL or HTML decoding is more likely to be
// a legitimately encoded value than an attack. Matches against the raw payload
// therefore keep full confidence, and each decoding step reduces it slightly.
//
// These values never exceed the previous hard-coded 1.0, so enabling this
// signal cannot make the engine block more aggressively than before.
func confidenceForRuleMatch(evidence matchEvidence) float64 {
	switch {
	case evidence.Rank <= 0:
		return 1.0
	case evidence.Rank == 1:
		return 0.95
	default:
		return 0.9
	}
}

func severityScore(value string) int {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "critical":
		return 95
	case "high":
		return 75
	case "medium":
		return 50
	case "low":
		return 25
	default:
		return 40
	}
}

func categoryForRule(id string) string {
	prefix := strings.ToUpper(strings.SplitN(id, "-", 2)[0])
	switch prefix {
	case "SQLI", "NOSQL":
		return "sqli"
	case "XSS":
		return "xss"
	case "CMDI", "CMD":
		return "command_injection"
	case "TRAVERSAL", "LFI":
		return "path_traversal"
	case "SSRF":
		return "ssrf"
	case "SENSITIVE":
		return "sensitive_file"
	case "SCAN", "SCANNER":
		return "scanner"
	default:
		return "rule"
	}
}
