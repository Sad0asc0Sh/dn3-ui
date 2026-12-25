package engine

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/store"
)

func TestL4StrictIsolationMultiPoolAndSingleIPConflict(t *testing.T) {
	a := newL4Allocator()
	now := time.Now()
	a.now = func() time.Time { return now }
	activeConn := map[leaseSlotKey]bool{}
	a.conntrackCheck = func(c, p netip.Addr) bool { return activeConn[leaseSlotKey{c, p}] }

	p1 := netip.MustParseAddr("144.31.139.228")
	p2 := netip.MustParseAddr("144.31.139.229")
	pUnroutable := netip.MustParseAddr("198.51.100.250")
	a.routableFn = func() map[netip.Addr]bool {
		return map[netip.Addr]bool{p1: true, p2: true}
	}

	c1 := netip.MustParseAddr("203.0.113.10")
	c2 := netip.MustParseAddr("203.0.113.20")
	rRoyale := netip.MustParseAddr("34.210.1.1")
	rClash := netip.MustParseAddr("34.210.2.2")
	rBrawl := netip.MustParseAddr("34.210.3.3")

	// 1. Unroutable pool IP is rejected cleanly.
	if _, _, _, err := a.Allocate(5, c1, "game.clashroyaleapp.com", []netip.Addr{rRoyale}, []netip.Addr{pUnroutable}, 30*time.Minute, 30*time.Second, L4OverflowFail); err == nil {
		t.Fatal("expected unroutable pool IP to be rejected")
	}

	// 2. Two simultaneous games for SAME client (or behind shared CGNAT) get two distinct pool IPs!
	l1, _, _, err := a.Allocate(5, c1, "game.clashroyaleapp.com", []netip.Addr{rRoyale}, []netip.Addr{p1, p2}, 30*time.Minute, 30*time.Second, L4OverflowFail)
	if err != nil || l1.PoolIP != p1 || l1.RealIP != rRoyale {
		t.Fatalf("first alloc failed: %+v err=%v", l1, err)
	}
	l2, _, _, err := a.Allocate(5, c1, "gamea.clashofclans.com", []netip.Addr{rClash}, []netip.Addr{p1, p2}, 30*time.Minute, 30*time.Second, L4OverflowFail)
	if err != nil || l2.PoolIP != p2 || l2.RealIP != rClash || l2.PoolIP == l1.PoolIP {
		t.Fatalf("second simultaneous game should get isolated pool IP: l1=%+v l2=%+v err=%v", l1, l2, err)
	}

	// 3. A DIFFERENT client (c2) can safely share p1 for its own game destination!
	lc2, _, _, err := a.Allocate(5, c2, "game.brawlstarsgame.com", []netip.Addr{rBrawl}, []netip.Addr{p1, p2}, 30*time.Minute, 30*time.Second, L4OverflowFail)
	if err != nil || lc2.PoolIP != p1 || lc2.RealIP != rBrawl {
		t.Fatalf("second client should safely reuse p1: %+v err=%v", lc2, err)
	}

	// 4. Sticky round-robin pinning: querying clashroyaleapp.com again with rotated [rBrawl, rRoyale]
	// keeps rRoyale pinned to p1!
	l1Again, _, changed, err := a.Allocate(5, c1, "game.clashroyaleapp.com", []netip.Addr{rBrawl, rRoyale}, []netip.Addr{p1, p2}, 30*time.Minute, 30*time.Second, L4OverflowFail)
	if err != nil || !l1Again.Reused || changed || l1Again.PoolIP != p1 || l1Again.RealIP != rRoyale {
		t.Fatalf("sticky pinning failed: %+v changed=%v err=%v", l1Again, changed, err)
	}

	// 5. Strict overflow protection: 3rd simultaneous game for c1 on 2-IP pool MUST NOT overwrite p1 or p2!
	_, _, _, err = a.Allocate(5, c1, "game.brawlstarsgame.com", []netip.Addr{rBrawl}, []netip.Addr{p1, p2}, 30*time.Minute, 30*time.Second, L4OverflowFail)
	if !errors.Is(err, ErrL4IsolationConflict) {
		t.Fatalf("strict mode MUST return ErrL4IsolationConflict instead of silent overwrite, got %v", err)
	}

	// 6. Active conntrack protection: even after lease & DNS TTL expire, an active flow in conntrack
	// STILL blocks reassignment of p1!
	activeConn[leaseSlotKey{c1, p1}] = true
	now = now.Add(35 * time.Minute)
	l3, _, _, err := a.Allocate(5, c1, "game.brawlstarsgame.com", []netip.Addr{rBrawl}, []netip.Addr{p1, p2}, 30*time.Minute, 30*time.Second, L4OverflowFail)
	if err != nil || l3.PoolIP != p2 {
		t.Fatalf("p1 has active conntrack so expired p2 should be chosen instead: l3=%+v err=%v", l3, err)
	}
	// Attempting to take p1 while activeConn[c1,p1]=true MUST STILL fail!
	_, _, _, err = a.Allocate(5, c1, "gamea.clashofclans.com", []netip.Addr{rClash}, []netip.Addr{p1}, 30*time.Minute, 30*time.Second, L4OverflowFail)
	if !errors.Is(err, ErrL4IsolationConflict) {
		t.Fatalf("active conntrack should protect p1 from reassignment, got %v", err)
	}
}

func TestL4RulesetStrict2DAndLegacy1D(t *testing.T) {
	cfg := Config{
		L4: true,
		Groups: []GroupConf{
			{
				ID:            5,
				Name:          "Supercell Strict",
				Layer:         "L4",
				Pool:          "144.31.139.228",
				Pools:         []string{"144.31.139.228", "144.31.139.229"},
				IsolationMode: L4ModeStrict,
				Ports:         []store.Port{{Proto: "tcp", From: 9339}},
			},
			{
				ID:            2,
				Name:          "Legacy Game",
				Layer:         "L4",
				Pool:          "144.31.139.228",
				IsolationMode: L4ModeLegacy,
				Ports:         []store.Port{{Proto: "both", From: 2080}},
			},
		},
	}
	script, modes := ruleset(cfg)
	if modes[5] != L4ModeStrict || modes[2] != L4ModeLegacy {
		t.Fatalf("unexpected modes: %+v", modes)
	}
	for _, want := range []string{
		"set g5_k { type ipv4_addr . ipv4_addr; size 262144; flags timeout;",
		"map g5_m { type ipv4_addr . ipv4_addr : ipv4_addr; size 262144; flags timeout;",
		"ip daddr { 144.31.139.228, 144.31.139.229 } tcp dport { 9339 } ip saddr . ip daddr @g5_k ct mark set 0x0d5e0005 dnat ip to ip saddr . ip daddr map @g5_m",
		"map g2 { type ipv4_addr : ipv4_addr;",
		"ip daddr 144.31.139.228 tcp dport { 2080 } ct mark set 0x0d5e0002 dnat ip to ip saddr map @g2",
	} {
		if !strings.Contains(script, want) {
			t.Fatalf("ruleset missing expected clause %q:\n%s", want, script)
		}
	}
}
