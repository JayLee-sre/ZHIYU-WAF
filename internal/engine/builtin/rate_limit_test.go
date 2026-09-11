package builtin

import "testing"

func TestRateLimiterDisabledWhenRPMNonPositive(t *testing.T) {
	rl := NewRateLimiter(0, 0)
	defer rl.Stop()

	for i := 0; i < 50; i++ {
		if !rl.Allow("198.51.100.1") {
			t.Fatalf("request %d denied while the limiter is disabled", i)
		}
	}
}

func TestRateLimiterEnforcesBurstPerIP(t *testing.T) {
	// 60 rpm => 1 request/second replenishment, with a burst of 2 initial tokens.
	rl := NewRateLimiter(60, 2)
	defer rl.Stop()

	if !rl.Allow("a") || !rl.Allow("a") {
		t.Fatal("requests within the burst must be allowed")
	}
	if rl.Allow("a") {
		t.Fatal("request beyond the burst must be denied")
	}
	if !rl.Allow("b") {
		t.Fatal("the limiter must be scoped per IP")
	}
}

func TestRateLimiterStopIsIdempotent(t *testing.T) {
	rl := NewRateLimiter(60, 1)
	rl.Stop()
	rl.Stop()
}
