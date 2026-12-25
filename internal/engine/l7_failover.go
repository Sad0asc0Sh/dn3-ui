package engine

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// L7FailoverConfig controls pre-send (dial-only) multi-IP failover for Layer 7 forwarding.
// By design (v1 safety rule): retries occur ONLY before any ClientHello or HTTP byte is
// written to a destination. No post-write replay or TLS modification is ever performed.
type L7FailoverConfig struct {
	Enabled       bool `json:"enabled"`         // true by default; false restores single-IP legacy dial
	MaxAttempts   int  `json:"max_attempts"`    // default 3 (1..5)
	DialTimeoutMS int  `json:"dial_timeout_ms"` // per-attempt TCP dial timeout (default 2000ms)
	TotalBudgetMS int  `json:"total_budget_ms"` // overall dial budget across attempts (default 6000ms)
	CooldownSec   int  `json:"cooldown_sec"`    // base penalty duration on dial failure (default 30s, max 120s)
}

func DefaultL7FailoverConfig() L7FailoverConfig {
	return L7FailoverConfig{
		Enabled:       true,
		MaxAttempts:   3,
		DialTimeoutMS: 2000,
		TotalBudgetMS: 6000,
		CooldownSec:   30,
	}
}

func (c L7FailoverConfig) Normalize() L7FailoverConfig {
	if c.MaxAttempts <= 0 {
		c.MaxAttempts = 3
	}
	if c.MaxAttempts > 5 {
		c.MaxAttempts = 5
	}
	if c.DialTimeoutMS <= 0 {
		c.DialTimeoutMS = 2000
	}
	if c.DialTimeoutMS > 8000 {
		c.DialTimeoutMS = 8000
	}
	if c.TotalBudgetMS <= 0 {
		c.TotalBudgetMS = 6000
	}
	if c.TotalBudgetMS < c.DialTimeoutMS {
		c.TotalBudgetMS = c.DialTimeoutMS
	}
	if c.TotalBudgetMS > 15000 {
		c.TotalBudgetMS = 15000
	}
	if c.CooldownSec <= 0 {
		c.CooldownSec = 30
	}
	if c.CooldownSec > 120 {
		c.CooldownSec = 120
	}
	return c
}

// L7HealthKey strictly scopes destination health by (hostname, port, egressPath, destIP).
// This prevents a failure for one host/port/egress from globally blacklisting a shared CDN IP.
type L7HealthKey struct {
	Host       string
	Port       int
	EgressPath string
	DestIP     netip.Addr
}

type l7Penalty struct {
	fails      int
	until      time.Time
	lastReason string
	updated    time.Time
}

const maxL7HealthEntries = 8192

type l7HealthTable struct {
	mu      sync.Mutex
	entries map[L7HealthKey]*l7Penalty
	now     func() time.Time
}

func newL7HealthTable() *l7HealthTable {
	return &l7HealthTable{
		entries: map[L7HealthKey]*l7Penalty{},
		now:     time.Now,
	}
}

func (h *l7HealthTable) key(host string, port int, egress string, ip netip.Addr) L7HealthKey {
	return L7HealthKey{
		Host:       strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), "."),
		Port:       port,
		EgressPath: egress,
		DestIP:     ip.Unmap(),
	}
}

func (h *l7HealthTable) recordFail(host string, port int, egress string, ip netip.Addr, baseCooldown time.Duration, reason string) {
	k := h.key(host, port, egress, ip)
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.entries) >= maxL7HealthEntries && h.entries[k] == nil {
		for ek, ev := range h.entries {
			if !ev.until.After(now) {
				delete(h.entries, ek)
			}
		}
		if len(h.entries) >= maxL7HealthEntries {
			// Drop oldest entries to keep memory strictly bounded.
			var oldestKey L7HealthKey
			var oldestTime time.Time
			first := true
			for ek, ev := range h.entries {
				if first || ev.updated.Before(oldestTime) {
					oldestKey, oldestTime, first = ek, ev.updated, false
				}
			}
			if !first {
				delete(h.entries, oldestKey)
			}
		}
	}
	p := h.entries[k]
	if p == nil || !p.until.After(now) {
		p = &l7Penalty{}
		h.entries[k] = p
	}
	p.fails++
	mult := 1 << min(p.fails-1, 2) // 1x -> 2x -> 4x (capped at 120s)
	cd := baseCooldown * time.Duration(mult)
	if cd > 120*time.Second {
		cd = 120 * time.Second
	}
	p.until = now.Add(cd)
	p.lastReason = reason
	p.updated = now
}

func (h *l7HealthTable) recordSuccess(host string, port int, egress string, ip netip.Addr) {
	k := h.key(host, port, egress, ip)
	h.mu.Lock()
	delete(h.entries, k)
	h.mu.Unlock()
}

// orderCandidates puts healthy (non-penalized) IPs first in original order, followed by
// penalized IPs sorted by earliest cooldown expiry so even when every IP has a penalty,
// the least-recently-failed candidate is tried first.
func (h *l7HealthTable) orderCandidates(host string, port int, egress string, ips []netip.Addr) []netip.Addr {
	now := h.now()
	h.mu.Lock()
	defer h.mu.Unlock()

	type penCand struct {
		ip    netip.Addr
		until time.Time
	}
	healthy := make([]netip.Addr, 0, len(ips))
	penalized := make([]penCand, 0)
	for _, ip := range ips {
		k := h.key(host, port, egress, ip)
		p := h.entries[k]
		if p != nil && p.until.After(now) {
			penalized = append(penalized, penCand{ip: ip, until: p.until})
			continue
		}
		if p != nil {
			delete(h.entries, k)
		}
		healthy = append(healthy, ip)
	}
	sort.SliceStable(penalized, func(i, j int) bool {
		return penalized[i].until.Before(penalized[j].until)
	})
	for _, pc := range penalized {
		healthy = append(healthy, pc.ip)
	}
	return healthy
}

func (h *l7HealthTable) reset() {
	h.mu.Lock()
	h.entries = map[L7HealthKey]*l7Penalty{}
	h.mu.Unlock()
}

type dialResult struct {
	conn     net.Conn
	destIP   netip.Addr
	attempts int
	reason   string
}

func classifyDialErr(err error) string {
	if err == nil {
		return ""
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "dial_timeout"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "dial_timeout"
	}
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "refused"):
		return "dial_refused"
	case strings.Contains(s, "unreachable"):
		return "dial_unreachable"
	case strings.Contains(s, "reset"):
		return "dial_reset"
	default:
		return "dial_net_err"
	}
}

// dialL7Candidates attempts TCP connections ONLY before any application/TLS byte is sent.
// It filters through allowedDest, orders by scoped (host, port, egress, ip) health, and
// stops on the first successful TCP connect (no post-write replay is ever performed).
func (e *Engine) dialL7Candidates(ctx context.Context, ips []netip.Addr, host string, port int, egress string, fcfg L7FailoverConfig) (dialResult, error) {
	fcfg = fcfg.Normalize()
	allowed := make([]netip.Addr, 0, len(ips))
	seen := make(map[netip.Addr]bool, len(ips))
	for _, ip := range ips {
		ip = ip.Unmap()
		if !seen[ip] && e.allowedDest(ip) {
			seen[ip] = true
			allowed = append(allowed, ip)
		}
	}
	if len(allowed) == 0 {
		return dialResult{reason: "no_allowed_dest"}, errors.New("no allowed destination IP")
	}

	// Legacy rollback mode (Enabled == false): try only the first allowed IP once with 8s timeout.
	if !fcfg.Enabled {
		dctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		addr := netip.AddrPortFrom(allowed[0], uint16(port)).String()
		conn, err := e.dialTCP(dctx, addr)
		if err != nil {
			reason := classifyDialErr(err)
			e.counters.l7dialFails.Add(1)
			return dialResult{destIP: allowed[0], attempts: 1, reason: reason}, err
		}
		return dialResult{conn: conn, destIP: allowed[0], attempts: 1}, nil
	}

	ordered := e.l7Health.orderCandidates(host, port, egress, allowed)
	maxTries := fcfg.MaxAttempts
	if maxTries > len(ordered) {
		maxTries = len(ordered)
	}
	perAttempt := time.Duration(fcfg.DialTimeoutMS) * time.Millisecond
	totalBudget := time.Duration(fcfg.TotalBudgetMS) * time.Millisecond
	cooldown := time.Duration(fcfg.CooldownSec) * time.Second

	bctx, bcancel := context.WithTimeout(ctx, totalBudget)
	defer bcancel()

	var lastErr error
	var lastReason string
	var lastIP netip.Addr
	attempts := 0
	for i := 0; i < maxTries; i++ {
		if bctx.Err() != nil {
			if lastErr == nil {
				lastErr = bctx.Err()
				lastReason = "dial_budget_exceeded"
			}
			break
		}
		ip := ordered[i]
		lastIP = ip
		attempts++
		actx, acancel := context.WithTimeout(bctx, perAttempt)
		addr := netip.AddrPortFrom(ip, uint16(port)).String()
		conn, err := e.dialTCP(actx, addr)
		acancel()
		if err != nil {
			lastErr = err
			lastReason = classifyDialErr(err)
			e.counters.l7dialFails.Add(1)
			e.l7Health.recordFail(host, port, egress, ip, cooldown, lastReason)
			continue
		}
		e.l7Health.recordSuccess(host, port, egress, ip)
		if attempts > 1 {
			e.counters.l7failovers.Add(1)
		}
		return dialResult{conn: conn, destIP: ip, attempts: attempts}, nil
	}
	return dialResult{destIP: lastIP, attempts: attempts, reason: lastReason}, lastErr
}

func (e *Engine) dialTCP(ctx context.Context, addr string) (net.Conn, error) {
	if e.dialFn != nil {
		return e.dialFn(ctx, "tcp", addr)
	}
	var d net.Dialer
	return d.DialContext(ctx, "tcp", addr)
}
