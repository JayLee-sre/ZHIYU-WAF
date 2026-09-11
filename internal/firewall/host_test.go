package firewall

import (
	"runtime"
	"testing"
)

// TestHostRunsOnEveryPlatform pins the contract that makes the host firewall
// genuinely optional: the binary must start on any platform, with kernel
// enforcement degrading rather than the build failing. Before the platform
// split, the Linux-only netlink dependency was pulled in unconditionally, so
// `go build` failed on macOS and Windows even though the runtime already knew
// how to run without a kernel firewall.
func TestHostRunsOnEveryPlatform(t *testing.T) {
	fw := Host()
	if fw == nil {
		t.Fatal("Host() must never return nil")
	}

	status := fw.Status(nil)
	if status.Available && status.Degraded {
		t.Fatalf("a firewall cannot be both available and degraded: %#v", status)
	}

	if runtime.GOOS == "linux" {
		// Constructability is the whole contract here; the manager legitimately
		// reports degraded when the process lacks NET_ADMIN.
		return
	}

	if !status.Degraded {
		t.Fatalf("expected a degraded host firewall on %s, got %#v", runtime.GOOS, status)
	}
	if status.Message == "" {
		t.Fatalf("degraded status on %s must explain why", runtime.GOOS)
	}
	if err := fw.Sync(nil); err == nil {
		t.Fatalf("Sync on %s must report the platform limitation", runtime.GOOS)
	}
}
