package dnssrv

import (
	"context"
	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/miekg/dns"
	"net/netip"
	"testing"
)

func TestL7IngressAnswers(t *testing.T) {
	p := NewPolicy()
	p.Targets[1] = &Target{NodeID: 1, Addr4: netip.MustParseAddr("203.0.113.10"), Addr6: netip.MustParseAddr("2001:db8::10")}
	g := &GroupRule{ID: 3, Layer: logs.L7, NodeID: 1, L7IngressIPv4: netip.MustParseAddr("198.51.100.20")}
	client := netip.MustParseAddr("203.0.113.2")
	s := &Server{}
	query := func(qtype uint16) *dns.Msg {
		r := new(dns.Msg)
		r.SetQuestion("example.com.", qtype)
		m, handled := s.group(context.Background(), r, p, g, client, &logs.Query{})
		if !handled {
			t.Fatal("not handled")
		}
		return m
	}
	m := query(dns.TypeA)
	if len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "198.51.100.20" {
		t.Fatalf("unexpected ingress A: %v", m.Answer)
	}
	for _, qt := range []uint16{dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB} {
		if m := query(qt); len(m.Answer) != 0 {
			t.Fatalf("unexpected records for %d: %v", qt, m.Answer)
		}
	}
	g.L7IngressIPv4 = netip.Addr{}
	if m := query(dns.TypeA); len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != "203.0.113.10" {
		t.Fatal("direct A lost")
	}
	if m := query(dns.TypeAAAA); len(m.Answer) != 1 {
		t.Fatal("direct AAAA lost")
	}
}
