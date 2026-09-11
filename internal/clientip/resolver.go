// Package clientip resolves client addresses with an explicit trusted-proxy
// boundary. Forwarded headers are ignored unless the direct peer is trusted.
package clientip

import (
	"net"
	"net/http"
	"strings"
)

// Resolver provides deterministic client IP extraction for the V2 Pipeline.
type Resolver struct {
	trusted []*net.IPNet
}

// New parses exact IPs and CIDRs. Invalid items are rejected instead of being
// silently ignored, making proxy trust configuration auditable.
func New(trusted []string) (*Resolver, error) {
	resolver := &Resolver{trusted: make([]*net.IPNet, 0, len(trusted))}
	for _, raw := range trusted {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if ip := net.ParseIP(raw); ip != nil {
			bits := 128
			if ip.To4() != nil {
				bits = 32
				ip = ip.To4()
			}
			resolver.trusted = append(resolver.trusted, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			continue
		}
		_, network, err := net.ParseCIDR(raw)
		if err != nil {
			return nil, err
		}
		resolver.trusted = append(resolver.trusted, network)
	}
	return resolver, nil
}

// Resolve returns the direct peer unless that peer is configured as trusted.
// Forwarding headers are consulted only for a trusted peer, so a public client
// can never choose the address the WAF attributes its traffic to.
func (r *Resolver) Resolve(request *http.Request) net.IP {
	if request == nil {
		return nil
	}
	peer := parseRemoteAddr(request.RemoteAddr)
	if peer == nil || !r.isTrusted(peer) {
		return peer
	}
	return FromForwardedHeaders(request.Header, peer, r.isTrusted)
}

// FromForwardedHeaders selects the client address from the forwarding headers of
// a request whose direct peer is already known to be trusted.
//
// The X-Forwarded-For chain is walked from the right-most entry leftwards. Every
// hop appends the address it observed — nginx's $proxy_add_x_forwarded_for does
// exactly this — so the right-most entries are the ones written by
// infrastructure we trust, and the first address we do not trust is the closest
// client we can actually vouch for.
//
// Reading the left-most entry instead would let any client prepend an arbitrary
// address and thereby pick its own identity in the WAF's eyes, which defeats IP
// blocking, rate limiting and audit attribution.
//
// peer is returned when no forwarded address can be attributed to a client.
func FromForwardedHeaders(header http.Header, peer net.IP, isTrusted func(net.IP) bool) net.IP {
	entries := strings.Split(header.Get("X-Forwarded-For"), ",")
	for i := len(entries) - 1; i >= 0; i-- {
		raw := strings.TrimSpace(entries[i])
		if raw == "" {
			continue
		}
		ip := net.ParseIP(raw)
		if ip == nil {
			// A malformed hop means everything further left was written by
			// something we cannot identify, so stop rather than trust it.
			return peer
		}
		if isTrusted(ip) {
			continue
		}
		return ip
	}

	// X-Real-IP is a single-value fallback for proxies that do not emit
	// X-Forwarded-For at all. It is only reached when the chain above yielded
	// nothing, and is ignored when it names a trusted hop.
	if ip := net.ParseIP(strings.TrimSpace(header.Get("X-Real-IP"))); ip != nil && !isTrusted(ip) {
		return ip
	}
	return peer
}

func (r *Resolver) isTrusted(ip net.IP) bool {
	for _, network := range r.trusted {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func parseRemoteAddr(raw string) net.IP {
	host, _, err := net.SplitHostPort(strings.TrimSpace(raw))
	if err != nil {
		host = raw
	}
	return net.ParseIP(strings.TrimSpace(host))
}
