//go:build linux

// Package nftables implements the V2 Firewall interface through Netlink.
// It never invokes the nft command or changes tables outside table inet zhiyu.
//
// Linux-only: github.com/google/nftables relies on netlink constants that
// golang.org/x/sys/unix defines for Linux alone. Callers go through
// firewall.Host(), which substitutes firewall.Noop on other platforms so the
// binary still builds and reports a degraded host firewall.
package nftables

import (
	"bytes"
	"fmt"
	"net"
	"sync"
	"time"

	nft "github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"zhiyuwaf/internal/core"
)

const (
	tableName = "zhiyu"
	chainName = "input"
	setIPv4   = "blocked_ipv4"
	setIPv6   = "blocked_ipv6"
)

// Supported reports whether a netlink firewall can be constructed on this
// platform. It is true on Linux and false elsewhere.
const Supported = true

// Manager owns only ZHIYU's nftables table. It never flushes the ruleset,
// firewalld tables, Docker rules, or user-managed tables.
type Manager struct {
	mu      sync.Mutex
	factory func() (*nft.Conn, error)
	conn    *nft.Conn
	table   *nft.Table
	ipv4    *nft.Set
	ipv6    *nft.Set
	chain   *nft.Chain
	blocked map[string]time.Time
	status  core.FirewallStatus
}

// New returns a lazy manager. Netlink is opened only when a firewall operation
// is requested, allowing the WAF's application-level protection to work on
// hosts where nftables is unavailable or the process lacks CAP_NET_ADMIN.
func New() *Manager {
	return &Manager{
		// A lasting connection is reused across operations instead of opening
		// a fresh Netlink socket for every block and unblock.
		factory: func() (*nft.Conn, error) { return nft.New(nft.AsLasting()) },
		blocked: make(map[string]time.Time),
		status: core.FirewallStatus{
			Available: false,
			Degraded:  true,
			Message:   "nftables not initialized",
		},
	}
}

// connLocked returns the cached Netlink connection, opening one on demand.
// Callers must hold m.mu.
func (m *Manager) connLocked() (*nft.Conn, error) {
	if m.conn != nil {
		return m.conn, nil
	}
	conn, err := m.factory()
	if err != nil {
		return nil, m.degradeLocked(fmt.Errorf("open nftables connection: %w", err))
	}
	m.conn = conn
	return conn, nil
}

// resetConnLocked discards the cached connection after a failure. Flush clears
// queued messages but a serialization error is sticky, so reconnecting is the
// only way back to a known-good socket. CloseLasting is safe to call when no
// lasting socket was opened.
func (m *Manager) resetConnLocked() {
	if m.conn == nil {
		return
	}
	_ = m.conn.CloseLasting()
	m.conn = nil
}

// pruneLocked drops expired temporary entries so the cache does not retain one
// entry per IP the site has ever blocked. Persistent entries (zero TTL) are
// intentionally retained: they represent operator intent rather than traffic.
func (m *Manager) pruneLocked(now time.Time) {
	for ip, until := range m.blocked {
		if !until.IsZero() && now.After(until) {
			delete(m.blocked, ip)
		}
	}
}

// BlockIP adds a validated IPv4 or IPv6 address to a timeout-capable set.
// A zero ttl represents a persistent set element.
func (m *Manager) BlockIP(ctx core.Context, ip net.IP, ttl time.Duration, _ string) error {
	if err := contextErr(ctx); err != nil {
		return err
	}
	key, family, err := normalizedIP(ip)
	if err != nil {
		return err
	}
	if ttl < 0 {
		return fmt.Errorf("block ttl must not be negative")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	m.pruneLocked(now)
	if err := m.ensureLocked(); err != nil {
		return err
	}
	set := m.ipv6
	if family == 4 {
		set = m.ipv4
	}
	conn, err := m.connLocked()
	if err != nil {
		return err
	}
	element := nft.SetElement{Key: []byte(key), Timeout: ttl}
	if err := conn.SetAddElements(set, []nft.SetElement{element}); err != nil {
		m.resetConnLocked()
		return m.degradeLocked(fmt.Errorf("queue nftables block: %w", err))
	}
	if err := conn.Flush(); err != nil {
		m.resetConnLocked()
		return m.degradeLocked(fmt.Errorf("apply nftables block: %w", err))
	}
	expires := time.Time{}
	if ttl > 0 {
		expires = now.Add(ttl)
	}
	m.blocked[ip.String()] = expires
	m.status = core.FirewallStatus{Available: true, Message: "nftables active"}
	return nil
}

// UnblockIP removes one address from ZHIYU's own set. It does not alter any
// unrelated rule or set.
func (m *Manager) UnblockIP(ctx core.Context, ip net.IP) error {
	if err := contextErr(ctx); err != nil {
		return err
	}
	key, family, err := normalizedIP(ip)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(time.Now())
	if err := m.ensureLocked(); err != nil {
		return err
	}
	set := m.ipv6
	if family == 4 {
		set = m.ipv4
	}
	conn, err := m.connLocked()
	if err != nil {
		return err
	}
	if err := conn.SetDeleteElements(set, []nft.SetElement{{Key: []byte(key)}}); err != nil {
		m.resetConnLocked()
		return m.degradeLocked(fmt.Errorf("queue nftables unblock: %w", err))
	}
	if err := conn.Flush(); err != nil {
		m.resetConnLocked()
		return m.degradeLocked(fmt.Errorf("apply nftables unblock: %w", err))
	}
	delete(m.blocked, ip.String())
	m.status = core.FirewallStatus{Available: true, Message: "nftables active"}
	return nil
}

// IsBlocked reports whether an address is currently blocked. The local cache is
// the fast path; a cache miss is confirmed against the kernel, which is the
// enforcement source of truth. A kernel hit also refreshes the cache, so the
// local view converges with reality even for elements added outside this
// process.
func (m *Manager) IsBlocked(ctx core.Context, ip net.IP) (bool, error) {
	if err := contextErr(ctx); err != nil {
		return false, err
	}
	key, family, err := normalizedIP(ip)
	if err != nil {
		return false, err
	}
	now := time.Now()
	cacheKey := ip.String()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneLocked(now)
	if until, ok := m.blocked[cacheKey]; ok && (until.IsZero() || now.Before(until)) {
		return true, nil
	}
	if err := m.ensureLocked(); err != nil {
		// The kernel is unreachable; the degraded status already reports it and
		// the local cache is the best answer available.
		return false, nil
	}
	return m.kernelBlockedLocked(key, family, cacheKey)
}

// Sync reconciles local state with the kernel. It verifies that the table, both
// sets, and the drop rules still exist, then rebuilds the local cache from the
// remaining element lifetimes reported by the kernel. Persistent blocklist
// replay is intentionally owned by the storage/blocklist service so this
// Firewall remains independent of SQLite.
func (m *Manager) Sync(ctx core.Context) error {
	if err := contextErr(ctx); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.ensureLocked(); err != nil {
		return err
	}
	return m.reconcileLocked()
}

// reconcileLocked rebuilds the block cache from kernel state. The cache is only
// replaced after both sets have been read successfully, so a transient Netlink
// failure cannot silently erase the local view.
func (m *Manager) reconcileLocked() error {
	// ensureLocked short-circuits once the objects are cached, so the
	// connection must be re-acquired here: it is dropped after any failure.
	conn, err := m.connLocked()
	if err != nil {
		return err
	}
	now := time.Now()
	rebuilt := make(map[string]time.Time, len(m.blocked))
	for _, target := range []struct {
		set    *nft.Set
		family int
	}{{m.ipv4, 4}, {m.ipv6, 6}} {
		elements, err := conn.GetSetElements(target.set)
		if err != nil {
			m.resetConnLocked()
			return m.degradeLocked(fmt.Errorf("read %s blocklist: %w", target.set.Name, err))
		}
		for _, element := range elements {
			if target.family == 4 && len(element.Key) != net.IPv4len {
				continue
			}
			ip := net.IP(element.Key).String()
			if _, ok := rebuilt[ip]; ok {
				continue
			}
			expires := time.Time{}
			if element.Expires > 0 {
				expires = now.Add(element.Expires)
			}
			rebuilt[ip] = expires
		}
	}
	m.blocked = rebuilt
	m.status = core.FirewallStatus{Available: true, Message: "nftables active"}
	return nil
}

// kernelBlockedLocked answers an IsBlocked query from kernel state and keeps the
// local cache in sync with the answer. Callers must hold m.mu.
func (m *Manager) kernelBlockedLocked(key []byte, family int, cacheKey string) (bool, error) {
	set := m.ipv6
	if family == 4 {
		set = m.ipv4
	}
	conn, err := m.connLocked()
	if err != nil {
		return false, err
	}
	elements, err := conn.GetSetElements(set)
	if err != nil {
		m.resetConnLocked()
		return false, m.degradeLocked(fmt.Errorf("read %s blocklist: %w", set.Name, err))
	}
	now := time.Now()
	for _, element := range elements {
		if !bytes.Equal(element.Key, key) {
			continue
		}
		expires := time.Time{}
		if element.Expires > 0 {
			expires = now.Add(element.Expires)
		}
		m.blocked[cacheKey] = expires
		return true, nil
	}
	delete(m.blocked, cacheKey)
	return false, nil
}

func (m *Manager) Status(_ core.Context) core.FirewallStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status
}

// ensureLocked makes the table, both sets, the chain, and the drop rules ready.
// An existing table is verified rather than trusted: external tooling can delete
// our chain, sets, or drop rules while leaving the table in place, which would
// silently disable kernel enforcement while the status still reported healthy.
func (m *Manager) ensureLocked() error {
	if m.table != nil && m.ipv4 != nil && m.ipv6 != nil && m.chain != nil {
		return nil
	}
	conn, err := m.connLocked()
	if err != nil {
		return err
	}
	table, err := conn.ListTableOfFamily(tableName, nft.TableFamilyINet)
	if err == nil && table != nil {
		ipv4, err4 := conn.GetSetByName(table, setIPv4)
		ipv6, err6 := conn.GetSetByName(table, setIPv6)
		if err4 != nil || err6 != nil {
			return m.degradeLocked(fmt.Errorf("zhiyu nftables table exists but required sets are missing"))
		}
		chain, errChain := conn.ListChain(table, chainName)
		if errChain != nil {
			return m.degradeLocked(fmt.Errorf("zhiyu nftables chain %s is missing: %w", chainName, errChain))
		}
		if err := m.restoreMissingRulesLocked(conn, table, chain, ipv4, ipv6); err != nil {
			return err
		}
		m.table, m.ipv4, m.ipv6, m.chain = table, ipv4, ipv6, chain
		m.status = core.FirewallStatus{Available: true, Message: "nftables active"}
		return nil
	}

	table = conn.AddTable(&nft.Table{Family: nft.TableFamilyINet, Name: tableName})
	chain := conn.AddChain(&nft.Chain{
		Name:     chainName,
		Table:    table,
		Type:     nft.ChainTypeFilter,
		Hooknum:  nft.ChainHookInput,
		Priority: nft.ChainPriorityFilter,
	})
	ipv4 := &nft.Set{Table: table, Name: setIPv4, KeyType: nft.TypeIPAddr, HasTimeout: true, Comment: "ZHIYU-WAF IPv4 blocklist"}
	ipv6 := &nft.Set{Table: table, Name: setIPv6, KeyType: nft.TypeIP6Addr, HasTimeout: true, Comment: "ZHIYU-WAF IPv6 blocklist"}
	if err := conn.AddSet(ipv4, nil); err != nil {
		m.resetConnLocked()
		return m.degradeLocked(fmt.Errorf("create IPv4 blocklist set: %w", err))
	}
	if err := conn.AddSet(ipv6, nil); err != nil {
		m.resetConnLocked()
		return m.degradeLocked(fmt.Errorf("create IPv6 blocklist set: %w", err))
	}
	conn.AddRule(&nft.Rule{Table: table, Chain: chain, Exprs: ipv4DropExpressions(ipv4)})
	conn.AddRule(&nft.Rule{Table: table, Chain: chain, Exprs: ipv6DropExpressions(ipv6)})
	if err := conn.Flush(); err != nil {
		m.resetConnLocked()
		return m.degradeLocked(fmt.Errorf("initialize zhiyu nftables table: %w", err))
	}
	m.table, m.ipv4, m.ipv6, m.chain = table, ipv4, ipv6, chain
	m.status = core.FirewallStatus{Available: true, Message: "nftables active"}
	return nil
}

// restoreMissingRulesLocked re-adds only the drop rules that are no longer
// present, so an intact rule is never duplicated.
func (m *Manager) restoreMissingRulesLocked(conn *nft.Conn, table *nft.Table, chain *nft.Chain, ipv4, ipv6 *nft.Set) error {
	rules, err := conn.GetRules(table, chain)
	if err != nil {
		m.resetConnLocked()
		return m.degradeLocked(fmt.Errorf("read zhiyu nftables rules: %w", err))
	}
	missingIPv4 := !hasDropRule(rules, ipv4)
	missingIPv6 := !hasDropRule(rules, ipv6)
	if !missingIPv4 && !missingIPv6 {
		return nil
	}
	if missingIPv4 {
		conn.AddRule(&nft.Rule{Table: table, Chain: chain, Exprs: ipv4DropExpressions(ipv4)})
	}
	if missingIPv6 {
		conn.AddRule(&nft.Rule{Table: table, Chain: chain, Exprs: ipv6DropExpressions(ipv6)})
	}
	if err := conn.Flush(); err != nil {
		m.resetConnLocked()
		return m.degradeLocked(fmt.Errorf("restore zhiyu nftables drop rules: %w", err))
	}
	return nil
}

// hasDropRule reports whether the chain still contains a drop verdict that
// consults the given set. The kernel echoes the set name in NFTA_LOOKUP_SET, so
// the name is the primary signal; the identifier is checked as a fallback.
func hasDropRule(rules []*nft.Rule, set *nft.Set) bool {
	if set == nil {
		return false
	}
	for _, rule := range rules {
		var looksUpSet, drops bool
		for _, item := range rule.Exprs {
			switch typed := item.(type) {
			case *expr.Lookup:
				if typed.SetName == set.Name || (set.ID != 0 && typed.SetID == set.ID) {
					looksUpSet = true
				}
			case *expr.Verdict:
				if typed.Kind == expr.VerdictDrop {
					drops = true
				}
			}
		}
		if looksUpSet && drops {
			return true
		}
	}
	return false
}

func ipv4DropExpressions(set *nft.Set) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV4}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 12, Len: 4},
		&expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID},
		&expr.Verdict{Kind: expr.VerdictDrop},
	}
}

func ipv6DropExpressions(set *nft.Set) []expr.Any {
	return []expr.Any{
		&expr.Meta{Key: expr.MetaKeyNFPROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.NFPROTO_IPV6}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseNetworkHeader, Offset: 8, Len: 16},
		&expr.Lookup{SourceRegister: 1, SetName: set.Name, SetID: set.ID},
		&expr.Verdict{Kind: expr.VerdictDrop},
	}
}

func (m *Manager) degradeLocked(err error) error {
	m.status = core.FirewallStatus{Degraded: true, Message: err.Error()}
	return err
}

func normalizedIP(ip net.IP) ([]byte, int, error) {
	if v4 := ip.To4(); v4 != nil {
		return append([]byte(nil), v4...), 4, nil
	}
	if v6 := ip.To16(); v6 != nil {
		return append([]byte(nil), v6...), 6, nil
	}
	return nil, 0, fmt.Errorf("invalid IP address")
}

func contextErr(ctx core.Context) error {
	if ctx == nil {
		return nil
	}
	return ctx.Err()
}
