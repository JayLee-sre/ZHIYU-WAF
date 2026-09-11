package builtin

import "testing"

func TestGeoCheckerBlocksConfiguredCountry(t *testing.T) {
	checker := NewGeoChecker()
	checker.Update([]string{"KP", "IR", "", "RU"})

	if checker.IsBlocked("") {
		t.Fatal("an unknown country code must not be blocked")
	}
	if !checker.IsBlocked("KP") {
		t.Fatal("KP should be blocked")
	}
	if checker.IsBlocked("US") {
		t.Fatal("US must not be blocked")
	}
}

func TestGeoCheckerNormalizesCodes(t *testing.T) {
	checker := NewGeoChecker()
	checker.Update([]string{" kp ", "ir"})

	if !checker.IsBlocked("kp") || !checker.IsBlocked(" IR ") {
		t.Fatalf("codes must match case-insensitively: %v", checker)
	}
}

func TestGeoCheckerUpdateReplacesPreviousSet(t *testing.T) {
	checker := NewGeoChecker()
	checker.Update([]string{"KP"})
	if !checker.IsBlocked("KP") {
		t.Fatal("KP should be blocked after the first update")
	}

	checker.Update([]string{"IR"})
	if checker.IsBlocked("KP") {
		t.Fatal("KP should no longer be blocked")
	}
	if !checker.IsBlocked("IR") {
		t.Fatal("IR should be blocked after the second update")
	}
}

func TestGeoCheckerNilSafety(t *testing.T) {
	var checker *GeoChecker
	if checker.IsBlocked("KP") {
		t.Fatal("a nil checker must not block anything")
	}
	checker.Update([]string{"KP"}) // must not panic
}
