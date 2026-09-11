package geo

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func stubResponse(status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Status:     http.StatusText(status),
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

// newStubResolver builds a resolver whose HTTP client is fully stubbed so no
// test ever reaches ip-api.com.
func newStubResolver(t *testing.T, rt roundTripFunc) *Resolver {
	t.Helper()
	r := NewResolver()
	r.client = &http.Client{Transport: rt}
	t.Cleanup(r.Stop)
	return r
}

func TestIsPrivateClassifiesAddresses(t *testing.T) {
	cases := map[string]bool{
		"10.0.0.1":    true,
		"172.16.0.1":  true,
		"192.168.1.1": true,
		"127.0.0.1":   true,
		"::1":         true,
		"0.0.0.0":     true,
		"8.8.8.8":     false,
		"1.1.1.1":     false,
		"not-an-ip":   false,
	}
	for ip, want := range cases {
		if got := isPrivate(ip); got != want {
			t.Errorf("isPrivate(%q) = %v, want %v", ip, got, want)
		}
	}
}

func TestResolvePrivateAddressSkipsNetwork(t *testing.T) {
	r := newStubResolver(t, func(*http.Request) (*http.Response, error) {
		t.Error("network must not be used for private addresses")
		return nil, errors.New("unexpected request")
	})
	info := r.Resolve("192.168.10.10")
	if info == nil {
		t.Fatal("expected geo info")
	}
	if info.Country != "局域网" || info.IP != "192.168.10.10" {
		t.Fatalf("unexpected info: %+v", info)
	}
}

func TestResolvePublicAddressMapsCountryAndCaches(t *testing.T) {
	var hits int
	r := newStubResolver(t, func(req *http.Request) (*http.Response, error) {
		hits++
		if !strings.Contains(req.URL.Path, "/8.8.8.8") {
			t.Errorf("unexpected request path %q", req.URL.Path)
		}
		return stubResponse(http.StatusOK, `{"status":"success","country":"United States","countryCode":"US","regionName":"Virginia","city":"Ashburn","query":"8.8.8.8"}`), nil
	})

	info := r.Resolve("8.8.8.8")
	if info.Country != "美国" || info.CountryCode != "US" || info.Region != "Virginia" || info.IP != "8.8.8.8" {
		t.Fatalf("unexpected info: %+v", info)
	}
	if got := r.FormatRegion("8.8.8.8"); got != "美国 Virginia" {
		t.Fatalf("FormatRegion = %q, want %q", got, "美国 Virginia")
	}
	if got := r.GetCountry("8.8.8.8"); got != "美国" {
		t.Fatalf("GetCountry = %q", got)
	}
	if got := r.GetCountryCode("8.8.8.8"); got != "US" {
		t.Fatalf("GetCountryCode = %q", got)
	}
	if hits != 1 {
		t.Fatalf("expected a single lookup due to caching, got %d", hits)
	}
}

func TestResolveFallsBackToEnglishCountryName(t *testing.T) {
	r := newStubResolver(t, func(*http.Request) (*http.Response, error) {
		return stubResponse(http.StatusOK, `{"status":"success","country":"Germany","countryCode":"","regionName":"Hesse","city":"Frankfurt","query":"9.9.9.9"}`), nil
	})
	info := r.Resolve("9.9.9.9")
	if info.CountryCode != "DE" {
		t.Fatalf("CountryCode = %q, want DE", info.CountryCode)
	}
	if info.Country != "德国" {
		t.Fatalf("Country = %q, want 德国", info.Country)
	}
}

func TestResolveUnknownCountryFallsBackToEnglishDisplayName(t *testing.T) {
	r := newStubResolver(t, func(*http.Request) (*http.Response, error) {
		return stubResponse(http.StatusOK, `{"status":"success","country":"Atlantis","countryCode":"ZZ","query":"9.9.9.10"}`), nil
	})
	info := r.Resolve("9.9.9.10")
	if info.Country != "Atlantis" {
		t.Fatalf("Country = %q, want fallback to the English name", info.Country)
	}
}

func TestResolveCachesFailuresWithShortTTL(t *testing.T) {
	var hits int
	r := newStubResolver(t, func(*http.Request) (*http.Response, error) {
		hits++
		return stubResponse(http.StatusOK, `{"status":"fail"}`), nil
	})

	if info := r.Resolve("8.8.4.4"); info.CountryCode != "" {
		t.Fatalf("failed lookup should have an empty code: %+v", info)
	}
	r.Resolve("8.8.4.4")
	if hits != 1 {
		t.Fatalf("failed lookup should still be cached, hits=%d", hits)
	}

	r.mu.RLock()
	entry := r.cache["8.8.4.4"]
	r.mu.RUnlock()
	if entry == nil {
		t.Fatal("expected a cache entry for the failed lookup")
	}
	remaining := time.Until(entry.expiry)
	if remaining > 5*time.Minute+time.Second || remaining < 4*time.Minute {
		t.Fatalf("failed lookup TTL = %v, want about 5m", remaining)
	}
}

func TestQueryHandlesNetworkError(t *testing.T) {
	r := newStubResolver(t, func(*http.Request) (*http.Response, error) {
		return nil, errors.New("boom")
	})
	info := r.Resolve("8.8.8.8")
	if info == nil || info.IP != "8.8.8.8" || info.CountryCode != "" {
		t.Fatalf("unexpected info: %+v", info)
	}
}

func TestQueryHandlesInvalidJSON(t *testing.T) {
	r := newStubResolver(t, func(*http.Request) (*http.Response, error) {
		return stubResponse(http.StatusOK, "not json"), nil
	})
	info := r.Resolve("8.8.8.9")
	if info == nil || info.IP != "8.8.8.9" || info.CountryCode != "" {
		t.Fatalf("unexpected info: %+v", info)
	}
}

func TestFormatRegionWithoutCountryIsEmpty(t *testing.T) {
	r := NewResolver()
	t.Cleanup(r.Stop)
	r.mu.Lock()
	r.cache["1.2.3.4"] = &cacheEntry{info: &GeoInfo{IP: "1.2.3.4"}, expiry: time.Now().Add(time.Hour)}
	r.mu.Unlock()

	if got := r.FormatRegion("1.2.3.4"); got != "" {
		t.Fatalf("FormatRegion = %q, want empty", got)
	}
}

func TestStopIsIdempotent(t *testing.T) {
	r := NewResolver()
	r.Stop()
	r.Stop()
}
