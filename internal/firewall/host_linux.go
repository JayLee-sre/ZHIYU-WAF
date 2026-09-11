//go:build linux

package firewall

import (
	"zhiyuwaf/internal/core"
	"zhiyuwaf/internal/firewall/nftables"
)

// Host returns the kernel-level firewall for this platform. On Linux it
// programs the nftables table over netlink.
func Host() core.Firewall {
	return nftables.New()
}
