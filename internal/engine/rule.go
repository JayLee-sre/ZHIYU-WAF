package engine

import (
	"context"
	"html"
	"net/url"
	"regexp"
	"strings"

	"zhiyuwaf/internal/core"
	"zhiyuwaf/internal/model"
)

type Rule interface {
	ID() string
	Name() string
	Severity() string
	Locations() []string
	Match(ctx context.Context, req *model.ParsedRequest) *DetectionResult
}

type BaseRule struct {
	RuleID           string
	RuleName         string
	RuleSeverity     string
	CompiledPatterns []*regexp.Regexp
	MatchLocations   []string
}

func (r *BaseRule) ID() string                 { return r.RuleID }
func (r *BaseRule) Name() string               { return r.RuleName }
func (r *BaseRule) Severity() string           { return r.RuleSeverity }
func (r *BaseRule) Locations() []string        { return r.MatchLocations }
func (r *BaseRule) Patterns() []*regexp.Regexp { return r.CompiledPatterns }

func (r *BaseRule) CheckMatch(ctx context.Context, req *model.ParsedRequest) (string, bool) {
	for _, loc := range r.MatchLocations {
		texts := make([]string, 0, 4)
		switch loc {
		case "url":
			texts = append(texts, req.URL)
		case "path":
			texts = append(texts, req.Path)
		case "query":
			var b strings.Builder
			for _, vals := range req.QueryParams {
				for _, v := range vals {
					b.WriteString(v)
					b.WriteByte(' ')
				}
			}
			for k, vals := range req.QueryParams {
				b.WriteString(k)
				b.WriteByte('=')
				for _, v := range vals {
					b.WriteString(v)
					b.WriteByte(' ')
				}
			}
			texts = append(texts, b.String())
		case "body":
			texts = append(texts, string(req.Body))
		case "headers":
			var b strings.Builder
			for k, vals := range req.Headers {
				b.WriteString(k)
				b.WriteString(": ")
				for _, v := range vals {
					b.WriteString(v)
					b.WriteByte(' ')
				}
			}
			texts = append(texts, b.String())
		case "user_agent":
			texts = append(texts, req.UserAgent)
		default:
			continue
		}

		for _, text := range normalizedTextVariants(texts...) {
			for _, re := range r.CompiledPatterns {
				if match := re.FindString(text); match != "" {
					return match, true
				}
			}
		}
	}
	return "", false
}

// textVariant is a normalized view of a request fragment. Rank records how many
// transformations were required to produce the text: 0 is the original value,
// 1 means it was revealed by a single URL (or HTML) decode, and so on. Matching
// itself ignores Rank; it exists so detectors can express that a pattern only
// visible after decoding is weaker evidence than a literal one.
type textVariant struct {
	Text string
	Rank int
}

// ExtractLocationText extracts and normalizes text for a given match location.
func ExtractLocationText(loc string, req *model.ParsedRequest) []string {
	return variantTexts(ExtractLocationVariants(loc, req))
}

// ExtractLocationVariants is the rank-aware form of ExtractLocationText. It
// produces exactly the same texts in the same order, so callers that only need
// the text should keep using ExtractLocationText.
func ExtractLocationVariants(loc string, req *model.ParsedRequest) []textVariant {
	if req == nil {
		return nil
	}
	return variantize(locationTexts(loc, req)...)
}

// ExtractLocationVariantsFromContext is the V2 counterpart of
// ExtractLocationVariants. The V2 pipeline already carries a core.RequestContext,
// so reading it directly avoids re-projecting the request back onto
// model.ParsedRequest (and the full deep copy that implies) on every request.
func ExtractLocationVariantsFromContext(loc string, req *core.RequestContext) []textVariant {
	if req == nil {
		return nil
	}
	return variantize(locationTextsFromContext(loc, req)...)
}

// locationInputs is the minimal slice of a request that rule matching needs.
// Both model.ParsedRequest and core.RequestContext project onto it, so the
// extraction logic below exists exactly once.
type locationInputs struct {
	url       string
	path      string
	query     map[string][]string
	body      []byte
	headers   map[string][]string
	userAgent string
}

func locationTexts(loc string, req *model.ParsedRequest) []string {
	return locationTextsFor(loc, locationInputs{
		url:       req.URL,
		path:      req.Path,
		query:     req.QueryParams,
		body:      req.Body,
		headers:   req.Headers,
		userAgent: req.UserAgent,
	})
}

func locationTextsFromContext(loc string, req *core.RequestContext) []string {
	// core.RequestContext has no separate URL field; the previous projection set
	// URL to Path, so reading Path keeps the "url" location behaviour identical.
	return locationTextsFor(loc, locationInputs{
		url:       req.Path,
		path:      req.Path,
		query:     req.Query,
		body:      req.Body,
		headers:   req.Header,
		userAgent: req.Header.Get("User-Agent"),
	})
}

func locationTextsFor(loc string, in locationInputs) []string {
	switch loc {
	case "url":
		return []string{in.url}
	case "path":
		return []string{in.path}
	case "query":
		var b strings.Builder
		for _, vals := range in.query {
			for _, v := range vals {
				b.WriteString(v)
				b.WriteByte(' ')
			}
		}
		for k, vals := range in.query {
			b.WriteString(k)
			b.WriteByte('=')
			for _, v := range vals {
				b.WriteString(v)
				b.WriteByte(' ')
			}
		}
		return []string{b.String()}
	case "body":
		return []string{string(in.body)}
	case "headers":
		var b strings.Builder
		for k, vals := range in.headers {
			b.WriteString(k)
			b.WriteString(": ")
			for _, v := range vals {
				b.WriteString(v)
				b.WriteByte(' ')
			}
		}
		return []string{b.String()}
	case "user_agent":
		return []string{in.userAgent}
	default:
		return nil
	}
}

func normalizedTextVariants(inputs ...string) []string {
	return variantTexts(variantize(inputs...))
}

func variantTexts(variants []textVariant) []string {
	if len(variants) == 0 {
		return nil
	}
	texts := make([]string, 0, len(variants))
	for _, variant := range variants {
		texts = append(texts, variant.Text)
	}
	return texts
}

// variantize expands each input into its original form plus any text revealed
// by up to two rounds of URL decoding and one round of HTML unescaping. Inputs
// are processed in order and duplicates are dropped, so the resulting text
// sequence is stable.
func variantize(inputs ...string) []textVariant {
	var variants []textVariant
	seen := make(map[string]struct{}, len(inputs)*4)

	add := func(s string, rank int) {
		if s == "" {
			return
		}
		if _, ok := seen[s]; ok {
			return
		}
		seen[s] = struct{}{}
		variants = append(variants, textVariant{Text: s, Rank: rank})
	}

	for _, input := range inputs {
		add(input, 0)
		current := input
		depth := 0
		for i := 0; i < 2; i++ {
			decoded, err := url.QueryUnescape(current)
			if err != nil || decoded == current {
				break
			}
			depth++
			add(decoded, depth)
			current = decoded
		}
		add(html.UnescapeString(current), depth+1)
	}

	return variants
}
