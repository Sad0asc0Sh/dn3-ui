package cdn

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/resolver"
)

func makeReply(q *dns.Msg, ips []string, ttl uint32, cnameTarget string, signed bool) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(q)
	owner := q.Question[0].Name
	if cnameTarget != "" {
		m.Answer = append(m.Answer, &dns.CNAME{
			Hdr:    dns.RR_Header{Name: owner, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: ttl},
			Target: cnameTarget,
		})
		owner = cnameTarget
	}
	for _, s := range ips {
		m.Answer = append(m.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
			A:   net.ParseIP(s).To4(),
		})
	}
	if signed {
		m.AuthenticatedData = true
		m.Answer = append(m.Answer, &dns.RRSIG{
			Hdr:         dns.RR_Header{Name: owner, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: ttl},
			TypeCovered: dns.TypeA,
			Algorithm:   13,
			Labels:      3,
			OrigTtl:     ttl,
			Expiration:  uint32(time.Now().Add(time.Hour).Unix()),
			Inception:   uint32(time.Now().Add(-time.Hour).Unix()),
			KeyTag:      42,
			SignerName:  "xboxlive.com.",
			Signature:   "BBBB",
		})
	}
	return m
}

func startMockDNS(t *testing.T, handler func(w dns.ResponseWriter, r *dns.Msg)) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(handler)}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go srv.ActivateAndServe()
	<-started
	t.Cleanup(func() { srv.Shutdown() })
	return pc.LocalAddr().String()
}

func TestXboxPilotAvoidsBadIPUsesOnlyLegitimateRRsetAndRespectsShadow(t *testing.T) {
	// Simulate the real Xbox incident from README-CACHE-CDN-AUDIT-FA.md:
	// Upstream #1 returns failing IP 92.223.97.79 (with CNAME chain), while Upstream #2
	// returns legitimate healthy edge 20.112.52.29 (TTL=25s).
	up1 := startMockDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		w.WriteMsg(makeReply(r, []string{"92.223.97.79"}, 25, "assets1.xboxlive.com.edgesuite.net.", false))
	})
	up2 := startMockDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		w.WriteMsg(makeReply(r, []string{"20.112.52.29"}, 25, "assets1.xboxlive.com.edgesuite.net.", false))
	})

	res, err := resolver.NewWithPolicy([]string{"udp://" + up1, "udp://" + up2}, resolver.DefaultCachePolicy(1000), "panel-upstreams")
	if err != nil {
		t.Fatal(err)
	}

	cfg := DefaultConfig()
	prof := cfg.Profiles["xbox-pilot"]
	prof.RolloutMode = RolloutShadow
	prof.MaxTTL = 60 // higher than upstream TTL (25s): real TTL 25s MUST NOT be inflated!
	cfg.Profiles["xbox-pilot"] = prof
	sel := NewSelector(cfg)

	// Foreign/Germany vantage MUST be rejected!
	if _, err := sel.IngestProbe(ProbeSample{
		NetworkProfile: "pilot-ir",
		Vantage:        "germany",
		Domain:         "assets1.xboxlive.com",
		IP:             "92.223.97.79",
		Port:           80,
		Proto:          "http",
		ConnectOK:      true,
		ConnectMS:      5,
	}); err == nil {
		t.Fatal("expected Germany vantage to be rejected for Direct CDN")
	}

	// Client-network probes: 92.223.97.79 times out; 20.112.52.29 achieves 58.5 Mbps, 0% stall.
	// Also inject a healthy sample for an UNRELATED IP (198.51.100.99) NOT in the domain RRset:
	// strict provenance MUST NEVER select 198.51.100.99!
	for _, s := range []ProbeSample{
		{NetworkProfile: "pilot-ir", Vantage: "client-ir-isp", Domain: "assets1.xboxlive.com", IP: "92.223.97.79", Port: 80, Proto: "http", ConnectOK: false, StallPct: 100, ErrReason: "timeout"},
		{NetworkProfile: "pilot-ir", Vantage: "client-ir-isp", Domain: "assets1.xboxlive.com", IP: "20.112.52.29", Port: 80, Proto: "http", ConnectOK: true, ConnectMS: 104, ThroughputMbps: 58.5, StallPct: 0, SampleBytes: 524288, HTTPStatus: 206, RangeVerified: true, RequestedBytes: 524288, TransferMS: 100},
		{NetworkProfile: "pilot-ir", Vantage: "client-ir-isp", Domain: "assets1.xboxlive.com", IP: "198.51.100.99", Port: 80, Proto: "http", ConnectOK: true, ConnectMS: 10, ThroughputMbps: 500.0, StallPct: 0, SampleBytes: 524288, HTTPStatus: 206, RangeVerified: true, RequestedBytes: 524288, TransferMS: 100},
	} {
		if _, err := sel.IngestProbe(s); err != nil {
			t.Fatalf("ingest %s: %v", s.IP, err)
		}
	}

	// 1. Shadow mode: returns unmodified upstream IP (92.223.97.79) while logging that it WOULD select 20.112.52.29!
	q := new(dns.Msg)
	q.SetQuestion("assets1.xboxlive.com.", dns.TypeA)
	reply, handled, _, dec := sel.Resolve(context.Background(), res, "xbox-pilot", q)
	if !handled || reply == nil {
		t.Fatal("shadow mode should handle and return upstream reply")
	}
	ips, _, _, _ := extractAnswerIPs(reply, dns.TypeA)
	if len(ips) != 1 || ips[0].String() != "92.223.97.79" {
		t.Fatalf("shadow mode altered client response: got %v want 92.223.97.79", ips)
	}
	if len(dec.SelectedIPs) != 1 || dec.SelectedIPs[0] != "20.112.52.29" {
		t.Fatalf("shadow decision should select legitimate healthy 20.112.52.29 (not 198.51.100.99), got %+v", dec)
	}

	// 2. Switch to Active mode: serves legitimate healthy 20.112.52.29, preserves CNAME chain, and NEVER inflates TTL above 25s!
	prof.RolloutMode = RolloutActive
	cfg.Profiles["xbox-pilot"] = prof
	sel.UpdateConfig(cfg)

	reply, handled, _, dec = sel.Resolve(context.Background(), res, "xbox-pilot", q)
	if !handled || reply == nil {
		t.Fatal("active mode did not handle")
	}
	ips, ttl, _, cnames := extractAnswerIPs(reply, dns.TypeA)
	if len(ips) != 1 || ips[0].String() != "20.112.52.29" {
		t.Fatalf("active mode returned %v, want 20.112.52.29", ips)
	}
	if len(cnames) != 1 {
		t.Fatalf("expected CNAME chain preserved, got %d CNAMEs", len(cnames))
	}
	if ttl > 25 || ttl == 0 {
		t.Fatalf("TTL violated upstream cap (25s): got %d", ttl)
	}

	// 3. AAAA and HTTPS/SVCB MUST NOT be stripped by default (handled=false -> normal direct DNS).
	for _, qt := range []uint16{dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB} {
		qo := new(dns.Msg)
		qo.SetQuestion("assets1.xboxlive.com.", qt)
		if _, h, _, _ := sel.Resolve(context.Background(), res, "xbox-pilot", qo); h {
			t.Fatalf("qtype %d should NOT be stripped by default", qt)
		}
	}
}

func TestDNSSECSignedAnswerNeverMutatedAndEvidenceExpiryFallback(t *testing.T) {
	up1 := startMockDNS(t, func(w dns.ResponseWriter, r *dns.Msg) {
		switch r.Question[0].Name {
		case "signed.xboxlive.com.":
			w.WriteMsg(makeReply(r, []string{"92.223.97.79"}, 30, "", true))
		default:
			w.WriteMsg(makeReply(r, []string{"92.223.97.79"}, 30, "", false))
		}
	})
	res, err := resolver.NewWithPolicy([]string{"udp://" + up1}, resolver.DefaultCachePolicy(1000), "panel-upstreams")
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	prof := cfg.Profiles["xbox-pilot"]
	prof.RolloutMode = RolloutActive
	prof.EvidenceTTL = 60
	cfg.Profiles["xbox-pilot"] = prof
	sel := NewSelector(cfg)

	now := time.Now()
	sel.now = func() time.Time { return now }
	sel.reg.now = func() time.Time { return now }

	// Seed RRset and health evidence for signed.xboxlive.com.
	sel.reg.ObserveRRset("signed.xboxlive.com", dns.TypeA, []netip.Addr{netip.MustParseAddr("20.112.52.29")}, 60)
	_, _ = sel.IngestProbe(ProbeSample{NetworkProfile: "pilot-ir", Vantage: "client-ir", Domain: "signed.xboxlive.com", IP: "92.223.97.79", Port: 80, Proto: "http", ConnectOK: false})
	_, _ = sel.IngestProbe(ProbeSample{NetworkProfile: "pilot-ir", Vantage: "client-ir", Domain: "signed.xboxlive.com", IP: "20.112.52.29", Port: 80, Proto: "http", ConnectOK: true, ThroughputMbps: 60, SampleBytes: 500000, HTTPStatus: 206, RangeVerified: true, RequestedBytes: 500000, TransferMS: 100})

	// DNSSEC-signed answer MUST pass through completely intact.
	qSigned := new(dns.Msg)
	qSigned.SetQuestion("signed.xboxlive.com.", dns.TypeA)
	qSigned.SetEdns0(1232, true)
	reply, handled, _, dec := sel.Resolve(context.Background(), res, "xbox-pilot", qSigned)
	if !handled || !dec.DNSSECPassthrough || !reply.AuthenticatedData {
		t.Fatalf("DNSSEC signed answer must pass through untouched: dec=%+v AD=%v", dec, reply.AuthenticatedData)
	}

	// Evidence expiry: after EvidenceTTL (60s), negative evidence expires and selector falls back to normal direct DNS.
	_, _ = sel.IngestProbe(ProbeSample{NetworkProfile: "pilot-ir", Vantage: "client-ir", Domain: "tlu.dl.delivery.mp.microsoft.com", IP: "92.223.97.79", Port: 80, Proto: "http", ConnectOK: false})
	now = now.Add(65 * time.Second)
	qExp := new(dns.Msg)
	qExp.SetQuestion("tlu.dl.delivery.mp.microsoft.com.", dns.TypeA)
	_, _, _, dec2 := sel.Resolve(context.Background(), res, "xbox-pilot", qExp)
	if !dec2.FallbackDirect || dec2.Reason != "no_client_evidence_fallback_direct" {
		t.Fatalf("expected clean fallback to normal direct DNS after evidence expiry, got %+v", dec2)
	}
}
