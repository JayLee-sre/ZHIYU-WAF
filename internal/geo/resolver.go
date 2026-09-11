package geo

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"sync"
	"time"
)

type GeoInfo struct {
	Country     string `json:"country"`      // Chinese display name
	CountryCode string `json:"country_code"` // ISO 3166-1 alpha-2
	Region      string `json:"region"`
	City        string `json:"city"`
	IP          string `json:"ip"`
}

type cacheEntry struct {
	info   *GeoInfo
	expiry time.Time
}

type Resolver struct {
	mu       sync.RWMutex
	cache    map[string]*cacheEntry
	ttl      time.Duration
	client   *http.Client
	done     chan struct{}
	stopOnce sync.Once

	warmMu  sync.Mutex
	warming map[string]bool // IP -> background lookup in flight
}

func NewResolver() *Resolver {
	r := &Resolver{
		cache:   make(map[string]*cacheEntry),
		ttl:     24 * time.Hour,
		client:  &http.Client{Timeout: 3 * time.Second},
		done:    make(chan struct{}),
		warming: make(map[string]bool),
	}
	go r.cleanup()
	return r
}

// Stop shuts down the background cleanup goroutine. It is safe to call more
// than once so callers do not need to coordinate teardown paths.
func (r *Resolver) Stop() {
	r.stopOnce.Do(func() { close(r.done) })
}

func (r *Resolver) Resolve(ip string) *GeoInfo {
	// Skip private/local IPs
	if isPrivate(ip) {
		return &GeoInfo{Country: "局域网", Region: "内网", City: "", IP: ip}
	}

	// Check cache
	r.mu.RLock()
	if entry, ok := r.cache[ip]; ok && time.Now().Before(entry.expiry) {
		r.mu.RUnlock()
		return entry.info
	}
	r.mu.RUnlock()

	// Query ip-api.com (free, no key needed)
	info := r.query(ip)

	// Cache result — use shorter TTL for failed lookups (empty CountryCode)
	cacheTTL := r.ttl
	if info.CountryCode == "" {
		cacheTTL = 5 * time.Minute
	}
	r.mu.Lock()
	r.cache[ip] = &cacheEntry{info: info, expiry: time.Now().Add(cacheTTL)}
	r.mu.Unlock()

	return info
}

func (r *Resolver) query(ip string) *GeoInfo {
	// Use lang=en for consistent English country names, then map to code
	url := fmt.Sprintf("http://ip-api.com/json/%s?lang=en&fields=status,country,regionName,city,query,countryCode", ip)
	resp, err := r.client.Get(url)
	if err != nil {
		log.Printf("geo lookup error for %s: %v", ip, err)
		return &GeoInfo{IP: ip}
	}
	defer resp.Body.Close()

	var result struct {
		Status      string `json:"status"`
		Country     string `json:"country"`
		CountryCode string `json:"countryCode"`
		RegionName  string `json:"regionName"`
		City        string `json:"city"`
		Query       string `json:"query"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return &GeoInfo{IP: ip}
	}

	if result.Status != "success" {
		return &GeoInfo{IP: ip}
	}

	code := result.CountryCode
	if code == "" {
		code = EnglishNameToCode[result.Country]
	}
	// Get Chinese name for display
	cnName := CodeToChinese[code]
	if cnName == "" {
		cnName = result.Country // fallback to English
	}

	return &GeoInfo{
		Country:     cnName,
		CountryCode: code,
		Region:      result.RegionName,
		City:        result.City,
		IP:          result.Query,
	}
}

// FormatRegion returns a compact region string like "美国 弗吉尼亚"
func (r *Resolver) FormatRegion(ip string) string {
	info := r.Resolve(ip)
	if info.Country == "" {
		return ""
	}
	s := info.Country
	if info.Region != "" && info.Region != info.Country {
		s += " " + info.Region
	}
	return s
}

// GetCountry returns just the country name for an IP (Chinese for display).
func (r *Resolver) GetCountry(ip string) string {
	return r.Resolve(ip).Country
}

// GetCountryCode returns the ISO country code for an IP.
func (r *Resolver) GetCountryCode(ip string) string {
	return r.Resolve(ip).CountryCode
}

// CachedCountryCode reports the country code already known for an IP and never
// performs network I/O. ok is false when the answer is not cached yet, which is
// the caller's signal to warm the cache in the background instead of waiting for
// the external provider. An address that is known to have no country (private
// space, or a cached failed lookup) reports ok=true with an empty code so
// callers do not keep trying to resolve it.
func (r *Resolver) CachedCountryCode(ip string) (string, bool) {
	if isPrivate(ip) {
		return "", true
	}
	r.mu.RLock()
	entry, ok := r.cache[ip]
	if !ok || time.Now().After(entry.expiry) {
		r.mu.RUnlock()
		return "", false
	}
	info := entry.info
	r.mu.RUnlock()
	if info == nil {
		return "", true
	}
	return info.CountryCode, true
}

// WarmCache resolves an IP in the background when it is not cached yet, so a
// later request from the same address can be decided without an external call.
// Lookups for one address are coalesced: a burst of new requests triggers a
// single outbound call, and private addresses are skipped entirely.
func (r *Resolver) WarmCache(ip string) {
	if isPrivate(ip) {
		return
	}
	if _, ok := r.CachedCountryCode(ip); ok {
		return
	}

	r.warmMu.Lock()
	if r.warming[ip] {
		r.warmMu.Unlock()
		return
	}
	r.warming[ip] = true
	r.warmMu.Unlock()

	go func() {
		defer func() {
			r.warmMu.Lock()
			delete(r.warming, ip)
			r.warmMu.Unlock()
		}()
		r.Resolve(ip)
	}()
}

func isPrivate(ip string) bool {
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	return parsed.IsPrivate() || parsed.IsLoopback() || parsed.IsUnspecified()
}

func (r *Resolver) cleanup() {
	ticker := time.NewTicker(1 * time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-r.done:
			return
		case <-ticker.C:
			r.mu.Lock()
			now := time.Now()
			for k, v := range r.cache {
				if now.After(v.expiry) {
					delete(r.cache, k)
				}
			}
			r.mu.Unlock()
		}
	}
}
