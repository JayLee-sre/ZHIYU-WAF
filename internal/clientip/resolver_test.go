package clientip

import (
	"net"
	"net/http"
	"testing"
)

func forwardedHeaders(xff, xri string) http.Header {
	h := http.Header{}
	if xff != "" {
		h.Set("X-Forwarded-For", xff)
	}
	if xri != "" {
		h.Set("X-Real-IP", xri)
	}
	return h
}

func TestResolveIgnoresHeadersFromUntrustedPeer(t *testing.T) {
	r, err := New([]string{"127.0.0.1/32"})
	if err != nil {
		t.Fatal(err)
	}
	req := &http.Request{
		RemoteAddr: "203.0.113.10:1234",
		Header:     forwardedHeaders("8.8.8.8", "9.9.9.9"),
	}

	if got := r.Resolve(req); got == nil || got.String() != "203.0.113.10" {
		t.Fatalf("expected direct peer 203.0.113.10, got %v", got)
	}
}

func TestResolveTrustsHeadersFromTrustedPeer(t *testing.T) {
	r, _ := New([]string{"127.0.0.1/32"})
	req := &http.Request{
		RemoteAddr: "127.0.0.1:1234",
		Header:     forwardedHeaders("203.0.113.10", ""),
	}

	if got := r.Resolve(req); got == nil || got.String() != "203.0.113.10" {
		t.Fatalf("expected forwarded client 203.0.113.10, got %v", got)
	}
}

// The regression that mattered: a client that prepends its own address must not
// be able to displace the address the trusted proxy appended.
func TestResolveIgnoresClientPrependedChainEntry(t *testing.T) {
	r, _ := New([]string{"127.0.0.1/32"})
	req := &http.Request{
		RemoteAddr: "127.0.0.1:1234",
		Header:     forwardedHeaders("1.1.1.1, 203.0.113.10", ""),
	}

	if got := r.Resolve(req); got == nil || got.String() != "203.0.113.10" {
		t.Fatalf("client-supplied left-most entry won: got %v", got)
	}
}

func TestResolveSkipsTrustedHopsInChain(t *testing.T) {
	r, _ := New([]string{"127.0.0.1/32", "10.0.0.0/8"})
	req := &http.Request{
		RemoteAddr: "127.0.0.1:1234",
		Header:     forwardedHeaders("203.0.113.10, 10.0.0.5", ""),
	}

	if got := r.Resolve(req); got == nil || got.String() != "203.0.113.10" {
		t.Fatalf("expected first untrusted hop 203.0.113.10, got %v", got)
	}
}

func TestResolveStopsAtMalformedHop(t *testing.T) {
	r, _ := New([]string{"127.0.0.1/32"})
	req := &http.Request{
		RemoteAddr: "127.0.0.1:1234",
		Header:     forwardedHeaders("203.0.113.10, not-an-ip", ""),
	}

	if got := r.Resolve(req); got == nil || got.String() != "127.0.0.1" {
		t.Fatalf("malformed hop should fall back to peer, got %v", got)
	}
}

func TestResolveFallsBackToXRealIP(t *testing.T) {
	r, _ := New([]string{"127.0.0.1/32"})
	req := &http.Request{
		RemoteAddr: "127.0.0.1:1234",
		Header:     forwardedHeaders("", "203.0.113.10"),
	}

	if got := r.Resolve(req); got == nil || got.String() != "203.0.113.10" {
		t.Fatalf("expected X-Real-IP fallback, got %v", got)
	}
}

func TestResolveIgnoresTrustedAddressInXRealIP(t *testing.T) {
	r, _ := New([]string{"127.0.0.1/32"})
	req := &http.Request{
		RemoteAddr: "127.0.0.1:1234",
		Header:     forwardedHeaders("", "127.0.0.1"),
	}

	if got := r.Resolve(req); got == nil || got.String() != "127.0.0.1" {
		t.Fatalf("expected peer fallback, got %v", got)
	}
}

func TestResolveNilRequest(t *testing.T) {
	r, _ := New(nil)
	if got := r.Resolve(nil); got != nil {
		t.Fatalf("expected nil for nil request, got %v", got)
	}
}

func TestNewRejectsInvalidCIDR(t *testing.T) {
	if _, err := New([]string{"not-a-cidr"}); err == nil {
		t.Fatal("expected an error for an invalid CIDR")
	}
}

func TestNewAcceptsBareIPAndEmptyEntries(t *testing.T) {
	r, err := New([]string{" 127.0.0.1 ", ""})
	if err != nil {
		t.Fatal(err)
	}
	if !r.isTrusted(net.ParseIP("127.0.0.1")) {
		t.Fatal("a bare IP should be trusted")
	}
}
