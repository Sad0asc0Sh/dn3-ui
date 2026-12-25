package engine

import (
	"bufio"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"time"
)

// L4 isolation modes.
const (
	L4ModeStrict = "strict" // default for new isolated groups: never overwrite active/valid leases
	L4ModeLegacy = "legacy" // backward-compatible 1-IP per-group overwrite mode (rollback)
)

// L4 overflow actions when all routable pool slots for a client are actively occupied in strict mode.
const (
	L4OverflowFail   = "fail"   // return explicit conflict (SERVFAIL); never silently overwrite
	L4OverflowDirect = "direct" // return real IP directly so overflow domain bypasses L4
)

// ErrL4IsolationConflict is returned in strict mode when every routable pool IP for a client
// is still bound to an active connection or valid DNS TTL and cannot be safely reassigned.
var ErrL4IsolationConflict = errors.New("l4 isolation conflict: all routable pool IPs for this client are bound to active destinations")

// L4Lease is the authoritative mapping result returned by the node to the DNS server.
type L4Lease struct {
	PoolIP   netip.Addr `json:"pool"`
	RealIP   netip.Addr `json:"real"`
	TTL      uint32     `json:"ttl"`
	Reused   bool       `json:"reused,omitempty"`
	Isolated bool       `json:"isolated,omitempty"`
	Overflow string     `json:"overflow,omitempty"` // "", "direct"
}

type leaseSlotKey struct {
	client netip.Addr
	pool   netip.Addr
}

type leaseEntry struct {
	groupID       int64
	client        netip.Addr
	pool          netip.Addr
	real          netip.Addr
	qname         string
	dnsValidUntil time.Time // previous DNS response TTL protection boundary
	expiresAt     time.Time // nftables timeout boundary
}

// L4Allocator manages per-(client, pool_ip) leases across isolated L4 groups so multiple
// game destinations for the same client (or behind shared CGNAT) never silently collide.
type L4Allocator struct {
	mu             sync.Mutex
	slots          map[leaseSlotKey]*leaseEntry
	now            func() time.Time
	conntrackCheck func(client, pool netip.Addr) bool
	routableFn     func() map[netip.Addr]bool
	conflicts      int64
	overwrites     int64
}

func newL4Allocator() *L4Allocator {
	return &L4Allocator{
		slots:          map[leaseSlotKey]*leaseEntry{},
		now:            time.Now,
		conntrackCheck: hasActiveConntrack,
		routableFn:     routablePublicIPv4Set,
	}
}

func routablePublicIPv4Set() map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	for _, a := range LocalAddrs() {
		a = a.Unmap()
		if a.Is4() && a.IsGlobalUnicast() && !a.IsPrivate() {
			out[a] = true
		}
	}
	return out
}

// hasActiveConntrack performs a lightweight read-only scan of Linux /proc/net/nf_conntrack
// to verify whether an active TCP/UDP flow still uses (client -> pool).
func hasActiveConntrack(client, pool netip.Addr) bool {
	f, err := os.Open("/proc/net/nf_conntrack")
	if err != nil {
		return false
	}
	defer f.Close()
	srcTok := "src=" + client.String()
	dstTok := "dst=" + pool.String()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := sc.Text()
		if strings.Contains(line, srcTok) && strings.Contains(line, dstTok) {
			return true
		}
	}
	return false
}

// RoutablePools filters candidate pool IPs to only genuinely assigned/routable public IPv4s.
func (a *L4Allocator) RoutablePools(candidates []netip.Addr) []netip.Addr {
	routable := a.routableFn()
	seen := map[netip.Addr]bool{}
	out := make([]netip.Addr, 0, len(candidates))
	for _, ip := range candidates {
		ip = ip.Unmap()
		if !ip.Is4() || seen[ip] || !routable[ip] {
			continue
		}
		seen[ip] = true
		out = append(out, ip)
	}
	return out
}

// Allocate selects or reuses an isolated (client, pool_ip) -> real_ip lease in strict mode.
// Guarantees:
//   - Only genuinely routable pool IPs are allocated.
//   - Sticky pinning: if (client, group, qname) already holds a valid lease whose real IP is
//     still present in resolvedIPs, that exact slot is reused (round-robin stability).
//   - Same-destination reuse: if (client, group) already holds a slot for resolvedIPs[0], reuse it.
//   - Strict protection: an existing slot is NEVER reassigned to another destination while its
//     DNS TTL, active conntrack flow, or lease window is still valid.
func (a *L4Allocator) Allocate(groupID int64, client netip.Addr, qname string, resolvedIPs []netip.Addr, eligiblePools []netip.Addr, leaseTTL, dnsTTL time.Duration, overflowAction string) (lease L4Lease, prevReal netip.Addr, changed bool, err error) {
	if !client.Is4() {
		return L4Lease{}, netip.Addr{}, false, fmt.Errorf("Layer 4 isolation requires IPv4 client (got %s)", client)
	}
	if len(resolvedIPs) == 0 {
		return L4Lease{}, netip.Addr{}, false, errors.New("no resolved IPv4 destination")
	}
	pools := a.RoutablePools(eligiblePools)
	if len(pools) == 0 {
		return L4Lease{}, netip.Addr{}, false, errors.New("no routable IPv4 pool addresses available on this server")
	}
	if leaseTTL <= 0 {
		leaseTTL = mapTTL
	}
	if dnsTTL <= 0 {
		dnsTTL = 30 * time.Second
	}
	qname = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(qname)), ".")
	now := a.now()
	resolvedSet := make(map[netip.Addr]bool, len(resolvedIPs))
	for _, ip := range resolvedIPs {
		resolvedSet[ip.Unmap()] = true
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	// Helper: is slot actively protected (valid DNS TTL, unexpired lease, or live conntrack)?
	isProtected := func(e *leaseEntry) bool {
		if e == nil {
			return false
		}
		if e.dnsValidUntil.After(now) || e.expiresAt.After(now) {
			return true
		}
		if a.conntrackCheck != nil && a.conntrackCheck(e.client, e.pool) {
			return true
		}
		return false
	}

	// 1. Sticky reuse for exact (client, group, qname) when its pinned real IP is still valid.
	for _, p := range pools {
		sk := leaseSlotKey{client: client, pool: p}
		cur := a.slots[sk]
		if cur != nil && cur.groupID == groupID && cur.qname == qname && resolvedSet[cur.real] {
			cur.dnsValidUntil = now.Add(dnsTTL)
			cur.expiresAt = now.Add(leaseTTL)
			return L4Lease{PoolIP: p, RealIP: cur.real, TTL: uint32(dnsTTL.Seconds()), Reused: true, Isolated: true}, cur.real, false, nil
		}
	}

	// 2. Same-destination reuse: another name in the same group resolving to an already-leased real IP.
	primaryReal := resolvedIPs[0].Unmap()
	for _, p := range pools {
		sk := leaseSlotKey{client: client, pool: p}
		cur := a.slots[sk]
		if cur != nil && cur.groupID == groupID && cur.real == primaryReal {
			cur.dnsValidUntil = now.Add(dnsTTL)
			cur.expiresAt = now.Add(leaseTTL)
			return L4Lease{PoolIP: p, RealIP: primaryReal, TTL: uint32(dnsTTL.Seconds()), Reused: true, Isolated: true}, primaryReal, false, nil
		}
	}

	// 3. Allocate a free (unoccupied or fully expired + no conntrack) routable pool slot.
	for _, p := range pools {
		sk := leaseSlotKey{client: client, pool: p}
		cur := a.slots[sk]
		if cur == nil || !isProtected(cur) {
			var prev netip.Addr
			if cur != nil {
				prev = cur.real
			}
			a.slots[sk] = &leaseEntry{
				groupID:       groupID,
				client:        client,
				pool:          p,
				real:          primaryReal,
				qname:         qname,
				dnsValidUntil: now.Add(dnsTTL),
				expiresAt:     now.Add(leaseTTL),
			}
			return L4Lease{PoolIP: p, RealIP: primaryReal, TTL: uint32(dnsTTL.Seconds()), Reused: false, Isolated: true}, prev, true, nil
		}
	}

	// 4. All routable pool slots for this client are actively protected!
	// Strict rule: NEVER silently overwrite an active game destination.
	a.conflicts++
	if overflowAction == L4OverflowDirect {
		return L4Lease{PoolIP: primaryReal, RealIP: primaryReal, TTL: uint32(dnsTTL.Seconds()), Isolated: true, Overflow: L4OverflowDirect}, netip.Addr{}, false, nil
	}
	return L4Lease{}, netip.Addr{}, false, ErrL4IsolationConflict
}

// ActiveEntries returns all non-expired isolated leases for groups in activeGroups where allowed(client, gid) is true.
func (a *L4Allocator) ActiveEntries(activeGroups map[int64]bool, allowed func(netip.Addr, int64) bool) []leaseEntry {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []leaseEntry
	for k, e := range a.slots {
		if !activeGroups[e.groupID] || !e.expiresAt.After(now) || (allowed != nil && !allowed(e.client, e.groupID)) {
			delete(a.slots, k)
			continue
		}
		out = append(out, *e)
	}
	return out
}

func (a *L4Allocator) Count() int {
	now := a.now()
	a.mu.Lock()
	defer a.mu.Unlock()
	n := 0
	for k, e := range a.slots {
		if !e.expiresAt.After(now) {
			delete(a.slots, k)
			continue
		}
		n++
	}
	return n
}

func (a *L4Allocator) DrainMetrics() (conflicts, overwrites int64) {
	a.mu.Lock()
	conflicts, overwrites = a.conflicts, a.overwrites
	a.conflicts, a.overwrites = 0, 0
	a.mu.Unlock()
	return conflicts, overwrites
}

func (a *L4Allocator) recordOverwrite() {
	a.mu.Lock()
	a.overwrites++
	a.mu.Unlock()
}
