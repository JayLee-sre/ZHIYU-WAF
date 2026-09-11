package builtin

import (
	"context"
	"testing"

	"zhiyuwaf/internal/model"
)

func TestGeoCheckerBlocksConfiguredCountry(t *testing.T) {
	checker := NewGeoChecker()
	checker.Update([]string{"KP", "IR", "", "RU"})
	req := &model.ParsedRequest{ClientIP: "203.0.113.1"}
	ctx := context.Background()

	if res := checker.Check(ctx, req, ""); res != nil {
		t.Fatalf("empty country code must not block: %+v", res)
	}

	res := checker.Check(ctx, req, "KP")
	if res == nil {
		t.Fatal("expected blocked result for KP")
	}
	if !res.Blocked || res.RuleID != "GEO-BLOCK" || res.Severity != "medium" {
		t.Fatalf("unexpected detection: %+v", res)
	}
	if res.Message != "blocked country: KP" {
		t.Fatalf("message = %q", res.Message)
	}
	if got := checker.Check(ctx, req, "US"); got != nil {
		t.Fatalf("US must not be blocked: %+v", got)
	}
}

func TestGeoCheckerUpdateReplacesPreviousSet(t *testing.T) {
	checker := NewGeoChecker()
	checker.Update([]string{"KP"})
	if checker.Check(context.Background(), nil, "KP") == nil {
		t.Fatal("KP should be blocked after the first update")
	}

	checker.Update([]string{"IR"})
	if got := checker.Check(context.Background(), nil, "KP"); got != nil {
		t.Fatalf("KP should no longer be blocked: %+v", got)
	}
	if checker.Check(context.Background(), nil, "IR") == nil {
		t.Fatal("IR should be blocked after the second update")
	}
}
