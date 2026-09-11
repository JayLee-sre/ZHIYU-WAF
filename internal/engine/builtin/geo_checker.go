package builtin

import (
	"strings"
	"sync"
)

// GeoChecker answers whether a country is on the operator's block list. It only
// classifies a country code that the caller already resolved; it never performs
// the geo lookup itself, so it is safe to consult on the request path.
type GeoChecker struct {
	mu      sync.RWMutex
	blocked map[string]bool // upper-case ISO 3166-1 alpha-2 code -> true
}

func NewGeoChecker() *GeoChecker {
	return &GeoChecker{
		blocked: make(map[string]bool),
	}
}

// Update replaces the blocked country codes. Codes are normalized to upper case
// so a rule stored as "us" cannot silently miss a resolver answer of "US"; empty
// entries are dropped.
func (g *GeoChecker) Update(blockedCodes []string) {
	if g == nil {
		return
	}
	m := make(map[string]bool, len(blockedCodes))
	for _, code := range blockedCodes {
		if normalized := strings.ToUpper(strings.TrimSpace(code)); normalized != "" {
			m[normalized] = true
		}
	}
	g.mu.Lock()
	g.blocked = m
	g.mu.Unlock()
}

// IsBlocked reports whether a country code is blocked. An empty code means the
// country is unknown and is never treated as blocked.
func (g *GeoChecker) IsBlocked(countryCode string) bool {
	if g == nil {
		return false
	}
	code := strings.ToUpper(strings.TrimSpace(countryCode))
	if code == "" {
		return false
	}
	g.mu.RLock()
	defer g.mu.RUnlock()
	return g.blocked[code]
}
