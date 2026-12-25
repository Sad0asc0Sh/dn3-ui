package resolver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func makeAReply(q *dns.Msg, ip string, ttl uint32) *dns.Msg {
	m := new(dns.Msg)
	m.SetReply(q)
	m.Answer = []dns.RR{&dns.A{
		Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
		A:   net.ParseIP(ip).To4(),
	}}
	return m
}

func makeSOA(zone string, hdrTTL, minTTL uint32) *dns.SOA {
	return &dns.SOA{
		Hdr:     dns.RR_Header{Name: zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: hdrTTL},
		Ns:      "ns1." + zone,
		Mbox:    "hostmaster." + zone,
		Serial:  1,
		Refresh: 3600,
		Retry:   600,
		Expire:  86400,
		Minttl:  minTTL,
	}
}

func TestNoForcedTTLInflationAndZeroTTLNotCached(t *testing.T) {
	r, err := NewWithPolicy([]string{"1.1.1.1"}, DefaultCachePolicy(1000), "panel-upstreams")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	r.safe.now = func() time.Time { return now }

	var calls atomic.Int32
	r.exchangeFn = func(_ context.Context, _ *Upstream, q *dns.Msg) (*dns.Msg, error) {
		calls.Add(1)
		switch q.Question[0].Name {
		case "short.example.":
			return makeAReply(q, "198.51.100.1", 3), nil
		case "zero.example.":
			return makeAReply(q, "198.51.100.2", 0), nil
		default:
			return makeAReply(q, "198.51.100.3", 7200), nil
		}
	}

	// 1. Short real TTL (3s) MUST NOT be inflated; expires after 4s.
	qShort := new(dns.Msg)
	qShort.SetQuestion("short.example.", dns.TypeA)
	res, err := r.ExchangeScoped(context.Background(), qShort, ExchangeOptions{Partition: PartDirect})
	if err != nil || res.State != StateMiss || res.UpstreamTTL != 3 {
		t.Fatalf("short miss: res=%+v err=%v", res, err)
	}
	if gotTTL := res.Msg.Answer[0].Header().Ttl; gotTTL != 3 {
		t.Fatalf("short TTL inflated: got %d want 3", gotTTL)
	}
	now = now.Add(2 * time.Second)
	res, err = r.ExchangeScoped(context.Background(), qShort, ExchangeOptions{Partition: PartDirect})
	if err != nil || res.State != StateHit || res.Msg.Answer[0].Header().Ttl != 1 {
		t.Fatalf("short hit countdown: state=%s ttl=%d err=%v", res.State, res.Msg.Answer[0].Header().Ttl, err)
	}
	now = now.Add(2 * time.Second) // 4s elapsed > 3s TTL
	res, err = r.ExchangeScoped(context.Background(), qShort, ExchangeOptions{Partition: PartDirect})
	if err != nil || res.State != StateMiss {
		t.Fatalf("short entry should have expired at 4s, got state=%s", res.State)
	}

	// 2. TTL=0 MUST NOT be cached.
	qZero := new(dns.Msg)
	qZero.SetQuestion("zero.example.", dns.TypeA)
	before := calls.Load()
	_, _ = r.ExchangeScoped(context.Background(), qZero, ExchangeOptions{Partition: PartDirect})
	_, _ = r.ExchangeScoped(context.Background(), qZero, ExchangeOptions{Partition: PartDirect})
	if calls.Load()-before != 2 {
		t.Fatalf("TTL=0 was cached: calls=%d want 2", calls.Load()-before)
	}

	// 3. Very large TTL (7200s) is clamped DOWN only to MaxTTLOverride (60s).
	qLong := new(dns.Msg)
	qLong.SetQuestion("long.example.", dns.TypeA)
	res, err = r.ExchangeScoped(context.Background(), qLong, ExchangeOptions{Partition: PartDirect, MaxTTLOverride: 60})
	if err != nil || res.UpstreamTTL != 60 {
		t.Fatalf("expected downward clamp to 60, got %d err=%v", res.UpstreamTTL, err)
	}
}

func TestRFC2308NegativeCacheAndFloodIsolation(t *testing.T) {
	p := DefaultCachePolicy(400)
	p.NegMaxTTL = 60
	r, err := NewWithPolicy([]string{"1.1.1.1"}, p, "panel-upstreams")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	r.safe.now = func() time.Time { return now }

	var calls atomic.Int32
	r.exchangeFn = func(_ context.Context, _ *Upstream, q *dns.Msg) (*dns.Msg, error) {
		calls.Add(1)
		m := new(dns.Msg)
		m.SetReply(q)
		switch q.Question[0].Name {
		case "hot.example.":
			return makeAReply(q, "203.0.113.10", 300), nil
		case "nx-nosoa.example.":
			m.Rcode = dns.RcodeNameError
			return m, nil
		default:
			m.Rcode = dns.RcodeNameError
			m.Ns = []dns.RR{makeSOA("example.", 120, 25)}
			return m, nil
		}
	}

	// Seed hot positive entry in PartDirect.
	qHot := new(dns.Msg)
	qHot.SetQuestion("hot.example.", dns.TypeA)
	if _, err := r.ExchangeScoped(context.Background(), qHot, ExchangeOptions{Partition: PartDirect}); err != nil {
		t.Fatal(err)
	}

	// NXDOMAIN without SOA MUST NOT be cached (fixes legacy 30s invention).
	qNoSOA := new(dns.Msg)
	qNoSOA.SetQuestion("nx-nosoa.example.", dns.TypeA)
	before := calls.Load()
	_, _ = r.ExchangeScoped(context.Background(), qNoSOA, ExchangeOptions{Partition: PartDirect})
	_, _ = r.ExchangeScoped(context.Background(), qNoSOA, ExchangeOptions{Partition: PartDirect})
	if calls.Load()-before != 2 {
		t.Fatalf("NXDOMAIN without SOA should not be cached, calls=%d", calls.Load()-before)
	}

	// NXDOMAIN with SOA (hdr=120, minttl=25) caches for exact 25s in PartNegative.
	qSOA := new(dns.Msg)
	qSOA.SetQuestion("nx-soa.example.", dns.TypeA)
	res1, _ := r.ExchangeScoped(context.Background(), qSOA, ExchangeOptions{Partition: PartDirect})
	res2, _ := r.ExchangeScoped(context.Background(), qSOA, ExchangeOptions{Partition: PartDirect})
	if res1.State != StateMiss || res2.State != StateNegHit {
		t.Fatalf("expected miss then neg_hit, got %s -> %s", res1.State, res2.State)
	}
	now = now.Add(26 * time.Second)
	res3, _ := r.ExchangeScoped(context.Background(), qSOA, ExchangeOptions{Partition: PartDirect})
	if res3.State != StateMiss {
		t.Fatalf("SOA negative entry should expire after 25s, got %s", res3.State)
	}

	// Flood PartNegative with 300 random NXDOMAINs: hot PartDirect entry MUST survive!
	for i := 0; i < 300; i++ {
		qf := new(dns.Msg)
		qf.SetQuestion(fmt.Sprintf("rand-%d.example.", i), dns.TypeA)
		_, _ = r.ExchangeScoped(context.Background(), qf, ExchangeOptions{Partition: PartDirect})
	}
	hotRes, err := r.ExchangeScoped(context.Background(), qHot, ExchangeOptions{Partition: PartDirect})
	if err != nil || hotRes.State != StateHit {
		t.Fatalf("PartNegative flood evicted hot PartDirect entry! state=%s err=%v", hotRes.State, err)
	}
}

func TestDNSSECPreservationAndECSPrivacy(t *testing.T) {
	r, err := NewWithPolicy([]string{"1.1.1.1"}, DefaultCachePolicy(1000), "panel-upstreams")
	if err != nil {
		t.Fatal(err)
	}
	var sawECS atomic.Bool
	r.exchangeFn = func(_ context.Context, _ *Upstream, q *dns.Msg) (*dns.Msg, error) {
		if o := q.IsEdns0(); o != nil {
			for _, opt := range o.Option {
				if _, ok := opt.(*dns.EDNS0_SUBNET); ok {
					sawECS.Store(true)
				}
			}
		}
		m := makeAReply(q, "203.0.113.55", 120)
		m.AuthenticatedData = true
		if o := q.IsEdns0(); o != nil && o.Do() {
			m.Answer = append(m.Answer, &dns.RRSIG{
				Hdr:        dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeRRSIG, Class: dns.ClassINET, Ttl: 120},
				TypeCovered: dns.TypeA,
				Algorithm:  13,
				Labels:     2,
				OrigTtl:    120,
				Expiration: uint32(time.Now().Add(time.Hour).Unix()),
				Inception:  uint32(time.Now().Add(-time.Hour).Unix()),
				KeyTag:     12345,
				SignerName: "example.",
				Signature:  "AAAA",
			})
		}
		return m, nil
	}

	// Incoming query with DO=1 and an ECS option: ECS MUST be stripped before external upstream (ECSEnabled=false),
	// while DNSSEC AD+RRSIG MUST be preserved intact in cache.
	q := new(dns.Msg)
	q.SetQuestion("signed.example.", dns.TypeA)
	q.SetEdns0(1232, true)
	q.IsEdns0().Option = append(q.IsEdns0().Option, &dns.EDNS0_SUBNET{
		Code:          dns.EDNS0SUBNET,
		Family:        1,
		SourceNetmask: 24,
		Address:       net.ParseIP("198.51.100.0").To4(),
	})

	res1, err := r.ExchangeScoped(context.Background(), q, ExchangeOptions{Partition: PartDirect})
	if err != nil {
		t.Fatal(err)
	}
	if sawECS.Load() {
		t.Fatal("privacy violation: ECS option was leaked to external upstream when ECSEnabled=false")
	}
	res2, err := r.ExchangeScoped(context.Background(), q, ExchangeOptions{Partition: PartDirect})
	if err != nil || res2.State != StateHit {
		t.Fatalf("expected DNSSEC hit, got state=%s err=%v", res2.State, err)
	}
	if !res2.Msg.AuthenticatedData || len(res2.Msg.Answer) != 2 {
		t.Fatalf("DNSSEC AD/RRSIG mutated in cache: AD=%v answers=%d", res2.Msg.AuthenticatedData, len(res2.Msg.Answer))
	}
	if _, ok := res2.Msg.Answer[1].(*dns.RRSIG); !ok {
		t.Fatalf("RRSIG record missing from cached answer: %+v", res2.Msg.Answer)
	}
	if res1.Msg.Answer[1].Header().Rrtype != dns.TypeRRSIG {
		t.Fatal("initial RRSIG missing")
	}
}

func TestUpstreamFailoverAndRFC9520ErrorCache(t *testing.T) {
	p := DefaultCachePolicy(1000)
	p.ErrorTTL = 5
	r, err := NewWithPolicy([]string{"1.1.1.1", "8.8.8.8"}, p, "panel-upstreams")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	r.safe.now = func() time.Time { return now }

	var up1Calls, up2Calls atomic.Int32
	mode := "failover"
	r.exchangeFn = func(_ context.Context, u *Upstream, q *dns.Msg) (*dns.Msg, error) {
		if u.Raw == "1.1.1.1" {
			up1Calls.Add(1)
		} else {
			up2Calls.Add(1)
		}
		m := new(dns.Msg)
		m.SetReply(q)
		switch mode {
		case "failover":
			if u.Raw == "1.1.1.1" {
				m.Rcode = dns.RcodeServerFailure // temporary SERVFAIL must failover to 8.8.8.8
				return m, nil
			}
			return makeAReply(q, "203.0.113.22", 60), nil
		case "nxdomain":
			m.Rcode = dns.RcodeNameError // valid NXDOMAIN must NOT failover to 8.8.8.8
			m.Ns = []dns.RR{makeSOA("example.", 60, 30)}
			return m, nil
		default: // all_fail
			return nil, errors.New("upstream unreachable")
		}
	}

	// 1. SERVFAIL on upstream 1 fails over cleanly to upstream 2.
	q1 := new(dns.Msg)
	q1.SetQuestion("recover.example.", dns.TypeA)
	res, err := r.ExchangeScoped(context.Background(), q1, ExchangeOptions{Partition: PartDirect})
	if err != nil || res.Upstream != "8.8.8.8" || res.Msg.Answer[0].(*dns.A).A.String() != "203.0.113.22" {
		t.Fatalf("SERVFAIL failover failed: res=%+v err=%v", res, err)
	}

	// 2. Valid NXDOMAIN on upstream 1 MUST NOT query upstream 2.
	mode = "nxdomain"
	up2Before := up2Calls.Load()
	q2 := new(dns.Msg)
	q2.SetQuestion("nonexistent.example.", dns.TypeA)
	res, err = r.ExchangeScoped(context.Background(), q2, ExchangeOptions{Partition: PartDirect})
	if err != nil || res.Msg.Rcode != dns.RcodeNameError || up2Calls.Load() != up2Before {
		t.Fatalf("valid NXDOMAIN should not failover: rcode=%d up2Delta=%d err=%v", res.Msg.Rcode, up2Calls.Load()-up2Before, err)
	}

	// 3. All upstreams fail -> RFC 9520 short-lived PartError hit for 5s, then recovers!
	mode = "all_fail"
	q3 := new(dns.Msg)
	q3.SetQuestion("broken.example.", dns.TypeA)
	if _, err := r.ExchangeScoped(context.Background(), q3, ExchangeOptions{Partition: PartDirect}); err == nil {
		t.Fatal("expected error when all upstreams fail")
	}
	c1, c2 := up1Calls.Load(), up2Calls.Load()
	resErrHit, err := r.ExchangeScoped(context.Background(), q3, ExchangeOptions{Partition: PartDirect})
	if err == nil || resErrHit.State != StateErrHit || up1Calls.Load() != c1 || up2Calls.Load() != c2 {
		t.Fatalf("expected RFC 9520 err_hit without upstream calls: state=%s err=%v", resErrHit.State, err)
	}
	// After ErrorTTL (5s) expires, retry succeeds when upstream recovers.
	now = now.Add(6 * time.Second)
	mode = "failover"
	resRec, err := r.ExchangeScoped(context.Background(), q3, ExchangeOptions{Partition: PartDirect})
	if err != nil || resRec.Msg.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected recovery after ErrorTTL: res=%+v err=%v", resRec, err)
	}
}

func TestStaleForbiddenForCDNAndDefaultOff(t *testing.T) {
	p := DefaultCachePolicy(1000)
	p.StaleEnabled = true // even if opted in globally, PartDirectCDN and DisallowStale MUST forbid stale!
	p.StaleMaxAge = 120
	p.ErrorTTL = 0
	r, err := NewWithPolicy([]string{"1.1.1.1"}, p, "panel-upstreams")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	r.safe.now = func() time.Time { return now }

	fail := false
	r.exchangeFn = func(_ context.Context, _ *Upstream, q *dns.Msg) (*dns.Msg, error) {
		if fail {
			return nil, errors.New("upstream down")
		}
		return makeAReply(q, "92.223.97.79", 10), nil
	}

	q := new(dns.Msg)
	q.SetQuestion("assets1.xboxlive.com.", dns.TypeA)
	if _, err := r.ExchangeScoped(context.Background(), q, ExchangeOptions{Partition: PartDirectCDN, NetworkProfile: "pilot-xbox"}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(15 * time.Second)
	fail = true
	res, err := r.ExchangeScoped(context.Background(), q, ExchangeOptions{Partition: PartDirectCDN, NetworkProfile: "pilot-xbox"})
	if err == nil || res.State == StateStaleHit {
		t.Fatalf("PartDirectCDN MUST NEVER serve stale bad IP! res=%+v err=%v", res, err)
	}
}

func TestSingleflightCoalescingAndRebuildCachePreservation(t *testing.T) {
	r, err := NewWithPolicy([]string{"1.1.1.1"}, DefaultCachePolicy(1000), "panel-upstreams")
	if err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	gate := make(chan struct{})
	r.exchangeFn = func(_ context.Context, _ *Upstream, q *dns.Msg) (*dns.Msg, error) {
		calls.Add(1)
		<-gate
		return makeAReply(q, "203.0.113.77", 120), nil
	}

	const N = 40
	var wg sync.WaitGroup
	errs := make(chan error, N)
	for i := 0; i < N; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			q := new(dns.Msg)
			q.SetQuestion("stampede.example.", dns.TypeA)
			ctx := context.Background()
			if idx == 0 {
				var cancel context.CancelFunc
				ctx, cancel = context.WithTimeout(ctx, 15*time.Millisecond)
				defer cancel()
			}
			res, e := r.ExchangeScoped(ctx, q, ExchangeOptions{Partition: PartDirect})
			if idx > 0 && (e != nil || res.Msg == nil) {
				errs <- fmt.Errorf("caller %d failed: %v", idx, e)
			}
		}(i)
	}
	time.Sleep(40 * time.Millisecond)
	close(gate)
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Fatal(e)
	}
	if calls.Load() != 1 {
		t.Fatalf("singleflight failed: upstream called %d times, want 1", calls.Load())
	}

	// Rebuild/Reconfigure with SAME upstreams MUST preserve hot cache!
	if err := r.Reconfigure([]string{"1.1.1.1"}, DefaultCachePolicy(1000), "panel-upstreams"); err != nil {
		t.Fatal(err)
	}
	q := new(dns.Msg)
	q.SetQuestion("stampede.example.", dns.TypeA)
	res, err := r.ExchangeScoped(context.Background(), q, ExchangeOptions{Partition: PartDirect})
	if err != nil || res.State != StateHit || calls.Load() != 1 {
		t.Fatalf("cache lost across Reconfigure! state=%s calls=%d err=%v", res.State, calls.Load(), err)
	}

	// Selective partition flush & instant ModeOff rollback.
	if err := r.FlushCache("direct_cdn"); err != nil {
		t.Fatal(err)
	}
	res, err = r.ExchangeScoped(context.Background(), q, ExchangeOptions{Partition: PartDirect})
	if err != nil || res.State != StateHit {
		t.Fatalf("flushing direct_cdn should not wipe direct! state=%s", res.State)
	}
	off := DefaultCachePolicy(1000)
	off.Mode = ModeOff
	_ = r.Reconfigure([]string{"1.1.1.1"}, off, "panel-upstreams")
	res, err = r.ExchangeScoped(context.Background(), q, ExchangeOptions{Partition: PartDirect})
	if err != nil || res.State != StateBypass || calls.Load() != 2 {
		t.Fatalf("ModeOff rollback failed: state=%s calls=%d err=%v", res.State, calls.Load(), err)
	}
}

func BenchmarkSafeCacheParallelHit(b *testing.B) {
	sc := NewSafeCache(DefaultCachePolicy(50000))
	q := new(dns.Msg)
	q.SetQuestion("bench.example.", dns.TypeA)
	k := CacheKey{
		Partition:       PartDirect,
		NetworkProfile:  "default",
		EgressPath:      "panel-upstreams",
		UpstreamSetHash: 1,
		QName:           "bench.example.",
		QType:           dns.TypeA,
		QClass:          dns.ClassINET,
	}
	sc.PutPositive(k, makeAReply(q, "203.0.113.10", 300), 0, false)
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			m, st, _ := sc.GetPositive(k, false)
			if st != StateHit || m == nil {
				b.Fatal("expected cache hit")
			}
		}
	})
}

