//go:build !linux

package firewall

import "zhiyuwaf/internal/core"

// Host returns the kernel-level firewall for this platform. Non-Linux builds
// have no netfilter to program, so this reports a degraded firewall rather than
// failing to compile. Application-layer blocking is unaffected, which is what
// makes the host firewall genuinely optional.
func Host() core.Firewall {
	return NewNoop("host firewall requires Linux; application-layer blocking remains active")
}
