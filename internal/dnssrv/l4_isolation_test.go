package dnssrv

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/logs"
)

type mockL4Mapper struct {
	mu    sync.Mutex
	calls atomic.Int32
	fn    func(nodeID, groupID int64, pool, client netip.Addr, name string) (L4Lease, error)
}

func (m *mockL4Mapper) MapL4(ctx context.Context, nodeID, groupID int64, pool, client netip.Addr, name string) (L4Lease, error) {
	m.calls.Add(1)
	return m.fn(nodeID, groupID, pool, client, name)
}

func TestDNSL4StrictIsolationPerDomainRecentAndPolicyRebuildPreservation(t *testing.T) {
	p1 := netip.MustParseAddr("144.31.139.228")
	p2 := netip.MustParseAddr("144.31.139.229")
	client := netip.MustParseAddr("203.0.113.50")

	mp := &mockL4Mapper{
		fn: func(nodeID, groupID int64, pool, cl netip.Addr, name string) (L4Lease, error) {
			switch name {
			case "game.clashroyaleapp.com":
				return L4Lease{PoolIP: p1, RealIP: netip.MustParseAddr("34.210.1.1"), TTL: 30, Isolated: true}, nil
			case "gamea.clashofclans.com":
				return L4Lease{PoolIP: p2, RealIP: netip.MustParseAddr("34.210.2.2"), TTL: 30, Isolated: true}, nil
			default:
				return L4Lease{}, errors.New("l4 isolation conflict: pool full")
			}
		},
	}

	s := New(nil, nil, nil, mp, nil)
	pol := NewPolicy()
	pol.Targets[1] = &Target{NodeID: 1, Addr4: p1}
	pol.Groups[5] = &GroupRule{
		ID:          5,
		Name:        "Supercell Strict",
		Layer:       logs.L4,
		NodeID:      1,
		Pool:        p1,
		PoolIPs:     []netip.Addr{p1, p2},
		L4Isolation: "strict",
	}
	s.SetPolicy(pol)

	ask := func(name string) (*dns.Msg, logs.Query) {
		r := new(dns.Msg)
		r.SetQuestion(dns.Fqdn(name), dns.TypeA)
		var e logs.Query
		m, handled := s.group(context.Background(), r, s.Policy(), s.Policy().Groups[5], client, &e)
		if !handled {
			t.Fatalf("expected handled for %s", name)
		}
		return m, e
	}

	// Two different game domains in same strict group get two distinct pool IPs and cache independently!
	m1, _ := ask("game.clashroyaleapp.com")
	m2, _ := ask("gamea.clashofclans.com")
	if m1.Answer[0].(*dns.A).A.String() != p1.String() || m2.Answer[0].(*dns.A).A.String() != p2.String() {
		t.Fatalf("expected isolated pool IPs %s and %s, got %v and %v", p1, p2, m1.Answer, m2.Answer)
	}
	if mp.calls.Load() != 2 {
		t.Fatalf("expected 2 mapper calls, got %d", mp.calls.Load())
	}

	// Re-querying both domains hits recent cache (0 new mapper RPCs) with their distinct pool IPs!
	m1b, _ := ask("game.clashroyaleapp.com")
	m2b, _ := ask("gamea.clashofclans.com")
	if mp.calls.Load() != 2 || m1b.Answer[0].(*dns.A).A.String() != p1.String() || m2b.Answer[0].(*dns.A).A.String() != p2.String() {
		t.Fatalf("recent cache failed to isolate per domain: calls=%d", mp.calls.Load())
	}

	// Unrelated L7 policy rebuild MUST preserve L4 recent entries (zero cold remap!).
	pol2 := NewPolicy()
	pol2.Targets[1] = &Target{NodeID: 1, Addr4: p1}
	pol2.Groups[5] = &GroupRule{ID: 5, Name: "Supercell Strict", Layer: logs.L4, NodeID: 1, Pool: p1, PoolIPs: []netip.Addr{p1, p2}, L4Isolation: "strict"}
	pol2.Groups[8] = &GroupRule{ID: 8, Name: "X via Iran", Layer: logs.L7, NodeID: 1}
	s.SetPolicy(pol2)
	_, _ = ask("game.clashroyaleapp.com")
	if mp.calls.Load() != 2 {
		t.Fatalf("unrelated policy rebuild cleared L4 recent cache! calls=%d", mp.calls.Load())
	}

	// Third domain hitting isolation conflict returns explicit SERVFAIL (never silent overwrite).
	m3, e3 := ask("game.brawlstarsgame.com")
	if m3.Rcode != dns.RcodeServerFailure || e3.Answer != "l4 isolation conflict" {
		t.Fatalf("expected SERVFAIL with 'l4 isolation conflict', got rcode=%d answer=%q", m3.Rcode, e3.Answer)
	}
}
