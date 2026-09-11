//go:build !linux

// Package nftables implements the V2 Firewall interface through Netlink.
//
// On non-Linux platforms this package deliberately carries no implementation:
// github.com/google/nftables needs Linux netlink constants to compile. The file
// exists so the package is still buildable here instead of failing with
// "build constraints exclude all Go files", and so that the platform
// requirement is stated in one obvious place. Use firewall.Host() rather than
// this package directly.
package nftables

// Supported reports whether a netlink firewall can be constructed on this
// platform. It is false everywhere except Linux.
const Supported = false
