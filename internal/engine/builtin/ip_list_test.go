package builtin

import (
	"context"
	"testing"

	"zhiyuwaf/internal/model"
)

func TestIPListCheckerMatchesExactAndCIDREntries(t *testing.T) {
	checker := NewIPListChecker()
	checker.UpdateLists(
		map[string]bool{"198.51.100.10": true, "192.168.0.0/16": true},
		map[string]bool{"203.0.113.5": true, "10.0.0.0/8": true},
	)

	if !checker.IsWhitelisted("198.51.100.10") {
		t.Fatal("exact whitelist entry not recognized")
	}
	if !checker.IsWhitelisted("192.168.4.4") {
		t.Fatal("CIDR whitelist entry not recognized")
	}
	if checker.IsWhitelisted("8.8.8.8") {
		t.Fatal("unrelated IP must not be whitelisted")
	}
	if checker.IsWhitelisted("not-an-ip") {
		t.Fatal("invalid IP must not be whitelisted")
	}

	ctx := context.Background()
	res := checker.Check(ctx, &model.ParsedRequest{ClientIP: "203.0.113.5"})
	if res == nil {
		t.Fatal("exact blacklist entry not enforced")
	}
	if !res.Blocked || res.RuleID != "IP-BLACK" || res.Severity != "high" {
		t.Fatalf("unexpected detection: %+v", res)
	}
	if checker.Check(ctx, &model.ParsedRequest{ClientIP: "10.20.30.40"}) == nil {
		t.Fatal("CIDR blacklist entry not enforced")
	}
	if got := checker.Check(ctx, &model.ParsedRequest{ClientIP: "8.8.8.8"}); got != nil {
		t.Fatalf("unrelated IP must not be blocked: %+v", got)
	}
	if got := checker.Check(ctx, &model.ParsedRequest{ClientIP: "not-an-ip"}); got != nil {
		t.Fatalf("invalid IP must not be blocked: %+v", got)
	}
}

func TestIPListCheckerIgnoresDisabledEntries(t *testing.T) {
	checker := NewIPListChecker()
	checker.UpdateLists(
		map[string]bool{"198.51.100.11": false},
		map[string]bool{"203.0.113.6": false},
	)

	if checker.IsWhitelisted("198.51.100.11") {
		t.Fatal("disabled whitelist entry must be ignored")
	}
	if res := checker.Check(context.Background(), &model.ParsedRequest{ClientIP: "203.0.113.6"}); res != nil {
		t.Fatalf("disabled blacklist entry must be ignored: %+v", res)
	}
}

func TestIPListCheckerUpdateReplacesPreviousLists(t *testing.T) {
	checker := NewIPListChecker()
	ctx := context.Background()

	checker.UpdateLists(nil, map[string]bool{"203.0.113.6": true})
	if checker.Check(ctx, &model.ParsedRequest{ClientIP: "203.0.113.6"}) == nil {
		t.Fatal("first update should block the IP")
	}

	checker.UpdateLists(nil, map[string]bool{"203.0.113.7": true})
	if res := checker.Check(ctx, &model.ParsedRequest{ClientIP: "203.0.113.6"}); res != nil {
		t.Fatalf("previous blacklist must be replaced: %+v", res)
	}
	if checker.Check(ctx, &model.ParsedRequest{ClientIP: "203.0.113.7"}) == nil {
		t.Fatal("second update should block the new IP")
	}
}

func TestParseCIDR(t *testing.T) {
	if _, err := parseCIDR("10.0.0.0/8"); err != nil {
		t.Fatalf("valid CIDR rejected: %v", err)
	}
	if _, err := parseCIDR("10.0.0.1"); err == nil {
		t.Fatal("bare IP must not be treated as CIDR")
	}
}
