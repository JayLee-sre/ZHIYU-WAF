//go:build linux

package nftables

import (
	"net"
	"testing"
	"time"

	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
)

func TestNormalizedIPSupportsBothFamilies(t *testing.T) {
	v4, family, err := normalizedIP(net.ParseIP("203.0.113.9"))
	if err != nil || family != 4 || len(v4) != 4 {
		t.Fatalf("unexpected IPv4 result bytes=%v family=%d err=%v", v4, family, err)
	}
	v6, family, err := normalizedIP(net.ParseIP("2001:db8::9"))
	if err != nil || family != 6 || len(v6) != 16 {
		t.Fatalf("unexpected IPv6 result bytes=%v family=%d err=%v", v6, family, err)
	}
}

func TestNormalizedIPRejectsNil(t *testing.T) {
	if _, _, err := normalizedIP(nil); err == nil {
		t.Fatal("expected nil IP to be rejected")
	}
}

func TestNewStartsDegradedUntilSync(t *testing.T) {
	manager := New()
	status := manager.Status(nil)
	if !status.Degraded || status.Available {
		t.Fatalf("unexpected initial status: %#v", status)
	}
}

// TestHasDropRule covers the verification that decides whether an existing
// table still enforces drops. A false positive would leave the host silently
// unprotected, so the lookup/verdict pairing and the identifier fallback are
// both pinned here.
func TestHasDropRule(t *testing.T) {
	ipv4 := &nft.Set{Name: setIPv4, ID: 7}
	ipv6 := &nft.Set{Name: setIPv6, ID: 8}

	ruleFor := func(set *nft.Set, verdict expr.VerdictKind) *nft.Rule {
		return &nft.Rule{Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
			&expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID},
			&expr.Verdict{Kind: verdict},
		}}
	}

	cases := []struct {
		name  string
		rules []*nft.Rule
		set   *nft.Set
		want  bool
	}{
		{"drop rule for the ipv4 set", []*nft.Rule{ruleFor(ipv4, expr.VerdictDrop)}, ipv4, true},
		{"drop rule for a different set", []*nft.Rule{ruleFor(ipv6, expr.VerdictDrop)}, ipv4, false},
		{"lookup without a drop verdict", []*nft.Rule{ruleFor(ipv4, expr.VerdictAccept)}, ipv4, false},
		{"identifier-only lookup still matches", []*nft.Rule{{Exprs: []expr.Any{
			&expr.Lookup{SourceRegister: 1, SetID: 7},
			&expr.Verdict{Kind: expr.VerdictDrop},
		}}}, ipv4, true},
		{"no rules at all", nil, ipv4, false},
		{"nil set", []*nft.Rule{ruleFor(ipv4, expr.VerdictDrop)}, nil, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := hasDropRule(tc.rules, tc.set); got != tc.want {
				t.Fatalf("hasDropRule = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestPruneLockedDropsOnlyExpiredEntries keeps the local cache bounded without
// forgetting operator-defined persistent blocks.
func TestPruneLockedDropsOnlyExpiredEntries(t *testing.T) {
	manager := New()
	now := time.Now()
	manager.blocked["203.0.113.1"] = now.Add(-time.Minute)
	manager.blocked["203.0.113.2"] = now.Add(time.Hour)
	manager.blocked["203.0.113.3"] = time.Time{}

	manager.pruneLocked(now)

	if _, ok := manager.blocked["203.0.113.1"]; ok {
		t.Fatal("expired temporary entry was not pruned")
	}
	if _, ok := manager.blocked["203.0.113.2"]; !ok {
		t.Fatal("active temporary entry must be retained")
	}
	if _, ok := manager.blocked["203.0.113.3"]; !ok {
		t.Fatal("persistent entry must be retained")
	}
}
