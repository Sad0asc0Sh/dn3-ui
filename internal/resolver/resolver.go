// Package resolver sends DNS queries to upstream servers (plain, TLS or HTTPS) with failover
// and a partitioned Safe Cache Core (RFC 2308 negative caching, RFC 9520 error caching,
// singleflight coalescing, and controlled rollback).
package resolver

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// Upstream is one parsed upstream server.
type Upstream struct {
	Raw   string
	kind  string // udp, tcp, tls, https
	addr  string // host:port for udp/tcp/tls
	url   string // for https
	fails atomic.Int32
	last  atomic.Int64 // unix nanoseconds of the last failure
}

// down: failed 3 times in a row, the last time less than 30 seconds ago. After that the
// upstream gets one more chance at its place in the order, so a recovered server is used again.
func (u *Upstream) down() bool {
	return u.fails.Load() >= 3 && time.Since(time.Unix(0, u.last.Load())) < 30*time.Second
}

func (u *Upstream) markFail() {
	u.last.Store(time.Now().UnixNano())
	if u.fails.Add(1) > 50 {
		u.fails.Store(3)
	}
}

// ParseUpstream accepts 9.9.9.9, 9.9.9.9:53, udp://, tcp://, tls://host[:853], https://host/path.
func ParseUpstream(s string) (*Upstream, error) {
	s = strings.TrimSpace(s)
	u := &Upstream{Raw: s}
	switch {
	case strings.HasPrefix(s, "https://"):
		if _, err := url.Parse(s); err != nil {
			return nil, err
		}
		u.kind, u.url = "https", s
		return u, nil
	case strings.HasPrefix(s, "tls://"):
		u.kind, u.addr = "tls", withPort(strings.TrimPrefix(s, "tls://"), "853")
	case strings.HasPrefix(s, "tcp://"):
		u.kind, u.addr = "tcp", withPort(strings.TrimPrefix(s, "tcp://"), "53")
	case strings.HasPrefix(s, "udp://"):
		u.kind, u.addr = "udp", withPort(strings.TrimPrefix(s, "udp://"), "53")
	default:
		u.kind, u.addr = "udp", withPort(s, "53")
	}
	host, _, err := net.SplitHostPort(u.addr)
	if err != nil || host == "" {
		return nil, fmt.Errorf("bad upstream %q", s)
	}
	return u, nil
}

func withPort(h, port string) string {
	if _, _, err := net.SplitHostPort(h); err == nil {
		return h
	}
	if strings.Count(h, ":") > 1 && !strings.HasPrefix(h, "[") {
		return "[" + h + "]:" + port
	}
	return h + ":" + port
}

func hashUpstreams(ups []*Upstream) uint64 {
	h := fnv.New64a()
	for _, u := range ups {
		h.Write([]byte(u.Raw))
		h.Write([]byte{'\n'})
	}
	return h.Sum64()
}

// ExchangeOptions scopes a single resolution request across partition, network profile,
// egress path, policy generation, and optional stricter TTL ceiling.
type ExchangeOptions struct {
	Partition      Partition // default PartDirect
	NetworkProfile string    // default "default"
	EgressPath     string    // defaults to resolver's configured egressPath
	PolicyEpoch    uint64    // caller-controlled epoch
	MaxTTLOverride uint32    // optional stricter ceiling only (never inflates upstream TTL)
	DisallowStale  bool      // forbid stale serving (always enforced for direct_cdn/negative/error)
	BypassCache    bool      // skip cache reads (still uses configured upstreams)
}

// ExchangeResult carries the DNS reply along with cache classification and upstream metadata.
type ExchangeResult struct {
	Msg         *dns.Msg
	State       CacheState
	Coalesced   bool
	Upstream    string
	UpstreamTTL uint32
}

type resolverState struct {
	ups        []*Upstream
	upHash     uint64
	policy     CachePolicy
	egressPath string
}

type flightResult struct {
	msg         *dns.Msg
	state       CacheState
	upstream    string
	upstreamTTL uint32
}

// Resolver queries upstreams in order with failover, singleflight coalescing, and SafeCache.
type Resolver struct {
	state       atomic.Pointer[resolverState]
	safe        *SafeCache
	legacy      *Cache
	flights     flightGroup[flightResult]
	http        *http.Client
	dialer      *net.Dialer
	exchangeFn  func(context.Context, *Upstream, *dns.Msg) (*dns.Msg, error) // test hook
}

// New builds a resolver with Safe Cache Core enabled by default (cacheSize 0 disables cache).
func New(upstreams []string, cacheSize int) (*Resolver, error) {
	p := DefaultCachePolicy(cacheSize)
	if cacheSize <= 0 {
		p.Mode = ModeOff
		p.MaxEntries = 0
	}
	return NewWithPolicy(upstreams, p, "default")
}

// NewWithPolicy builds a resolver with an explicit CachePolicy and egress path identifier.
func NewWithPolicy(upstreams []string, policy CachePolicy, egressPath string) (*Resolver, error) {
	policy = policy.Normalize()
	if egressPath == "" {
		egressPath = "default"
	}
	ups, err := parseUpstreams(upstreams, nil)
	if err != nil {
		return nil, err
	}
	r := &Resolver{
		dialer: &net.Dialer{Timeout: 3 * time.Second},
		safe:   NewSafeCache(policy),
	}
	legacyCap := policy.MaxEntries
	if legacyCap <= 0 {
		legacyCap = 50000
	}
	r.legacy = NewCache(legacyCap)
	r.http = &http.Client{
		Timeout: 4 * time.Second,
		Transport: &http.Transport{
			ForceAttemptHTTP2:   true,
			MaxIdleConnsPerHost: 8,
			IdleConnTimeout:     90 * time.Second,
			TLSHandshakeTimeout: 3 * time.Second,
			DialContext:         r.dialer.DialContext,
		},
	}
	r.state.Store(&resolverState{
		ups:        ups,
		upHash:     hashUpstreams(ups),
		policy:     policy,
		egressPath: egressPath,
	})
	return r, nil
}

func parseUpstreams(raws []string, prev []*Upstream) ([]*Upstream, error) {
	existing := make(map[string]*Upstream, len(prev))
	for _, u := range prev {
		existing[u.Raw] = u
	}
	var ups []*Upstream
	for _, s := range raws {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		if old, ok := existing[s]; ok {
			ups = append(ups, old) // preserve healthy/down state for unchanged upstreams
			continue
		}
		u, err := ParseUpstream(s)
		if err != nil {
			return nil, err
		}
		ups = append(ups, u)
	}
	if len(ups) == 0 {
		if old, ok := existing["1.1.1.1"]; ok {
			ups = append(ups, old)
		} else {
			u, _ := ParseUpstream("1.1.1.1")
			ups = append(ups, u)
		}
	}
	return ups, nil
}

// Reconfigure updates upstreams, CachePolicy and egressPath live while preserving healthy
// cached entries and upstream health counters across unrelated panel rebuilds.
func (r *Resolver) Reconfigure(upstreams []string, policy CachePolicy, egressPath string) error {
	policy = policy.Normalize()
	cur := r.state.Load()
	if egressPath == "" && cur != nil {
		egressPath = cur.egressPath
	}
	if egressPath == "" {
		egressPath = "default"
	}
	var prevUps []*Upstream
	if cur != nil {
		prevUps = cur.ups
	}
	ups, err := parseUpstreams(upstreams, prevUps)
	if err != nil {
		return err
	}
	if r.safe != nil {
		r.safe.UpdatePolicy(policy)
	}
	r.state.Store(&resolverState{
		ups:        ups,
		upHash:     hashUpstreams(ups),
		policy:     policy,
		egressPath: egressPath,
	})
	return nil
}

// Upstreams returns the configured upstreams.
func (r *Resolver) Upstreams() []string {
	st := r.state.Load()
	out := make([]string, len(st.ups))
	for i, u := range st.ups {
		out[i] = u.Raw
	}
	return out
}

// SafeCache exposes the partitioned cache for Direct CDN / admin flush / telemetry.
func (r *Resolver) SafeCache() *SafeCache { return r.safe }

// CacheLen is the number of cached answers in the active cache mode.
func (r *Resolver) CacheLen() int {
	st := r.state.Load()
	switch st.policy.Mode {
	case ModeOff:
		return 0
	case ModeLegacy:
		if r.legacy == nil {
			return 0
		}
		return r.legacy.Len()
	default:
		if r.safe == nil {
			return 0
		}
		return r.safe.Len()
	}
}

// Stats returns privacy-safe cache counters.
func (r *Resolver) Stats() CacheStats {
	st := r.state.Load()
	if r.safe == nil {
		return CacheStats{Mode: st.policy.Mode}
	}
	cs := r.safe.Stats()
	cs.Mode = st.policy.Mode
	if st.policy.Mode == ModeLegacy && r.legacy != nil {
		cs.Total = r.legacy.Len()
	}
	return cs
}

// FlushCache clears either a single partition ("direct", "direct_cdn", "engine", "negative",
// "error") or all partitions when partition is "" or "all".
func (r *Resolver) FlushCache(partition string) error {
	p := strings.ToLower(strings.TrimSpace(partition))
	if p == "" || p == "all" {
		if r.safe != nil {
			r.safe.FlushAll()
		}
		if r.legacy != nil {
			r.legacy.Flush()
		}
		return nil
	}
	for _, known := range allPartitions {
		if string(known) == p {
			if r.safe != nil {
				r.safe.FlushPartition(known)
			}
			return nil
		}
	}
	return fmt.Errorf("unknown cache partition %q", partition)
}

// Exchange answers q using default PartDirect options. cached reports a cache hit.
func (r *Resolver) Exchange(ctx context.Context, q *dns.Msg) (resp *dns.Msg, cached bool, err error) {
	res, err := r.ExchangeScoped(ctx, q, ExchangeOptions{Partition: PartDirect})
	if err != nil {
		return nil, res.State == StateErrHit, err
	}
	isHit := res.State == StateHit || res.State == StateNegHit || res.State == StateStaleHit
	return res.Msg, isHit, nil
}

// ExchangeScoped answers q using the partitioned Safe Cache Core (or legacy/off fallback mode).
func (r *Resolver) ExchangeScoped(ctx context.Context, q *dns.Msg, opts ExchangeOptions) (ExchangeResult, error) {
	if q == nil || len(q.Question) != 1 {
		return ExchangeResult{State: StateBypass}, errors.New("one question expected")
	}
	st := r.state.Load()
	if opts.Partition == "" {
		opts.Partition = PartDirect
	}
	if opts.NetworkProfile == "" {
		opts.NetworkProfile = "default"
	}
	if opts.EgressPath == "" {
		opts.EgressPath = st.egressPath
	}

	// Controlled rollback modes: "off" and "legacy".
	if opts.BypassCache || st.policy.Mode == ModeOff {
		m, up, err := r.queryUpstreams(ctx, st, q)
		if err != nil {
			return ExchangeResult{State: StateBypass}, err
		}
		m.Id = q.Id
		ttl, _ := PositiveTTL(m, 0)
		return ExchangeResult{Msg: m, State: StateBypass, Upstream: up, UpstreamTTL: ttl}, nil
	}
	if st.policy.Mode == ModeLegacy {
		return r.exchangeLegacy(ctx, st, q)
	}

	qq := q.Question[0]
	do := false
	if o := q.IsEdns0(); o != nil {
		do = o.Do()
	}
	// Privacy rule: ECS is OFF by default; if the incoming query already carries an ECS
	// option, include its normalized prefix in the cache key so subnet responses never leak.
	ecsScope := extractECSScope(q)

	ck := CacheKey{
		Partition:        opts.Partition,
		NetworkProfile:   opts.NetworkProfile,
		EgressPath:       opts.EgressPath,
		UpstreamSetHash:  st.upHash,
		PolicyEpoch:      opts.PolicyEpoch,
		ECSScope:         ecsScope,
		QName:            qq.Name,
		QType:            qq.Qtype,
		QClass:           qq.Qclass,
		DNSSECDO:         do,
		CheckingDisabled: q.CheckingDisabled,
	}

	// 1. Positive cache lookup in target partition.
	if m, state, upTTL := r.safe.GetPositive(ck, opts.DisallowStale); state == StateHit && m != nil {
		m.Id = q.Id
		r.safe.recordRcode(m.Rcode)
		return ExchangeResult{Msg: m, State: StateHit, UpstreamTTL: upTTL}, nil
	}
	// 2. Negative cache lookup (RFC 2308) in dedicated PartNegative.
	if m, ok := r.safe.GetNegative(ck); ok && m != nil {
		m.Id = q.Id
		r.safe.recordRcode(m.Rcode)
		return ExchangeResult{Msg: m, State: StateNegHit}, nil
	}
	// 3. Short-lived failure cache lookup (RFC 9520) in dedicated PartError.
	if errMsg, rc, ok := r.safe.GetError(ck); ok {
		r.safe.recordRcode(rc)
		return ExchangeResult{State: StateErrHit}, errors.New(errMsg)
	}

	// 4. Singleflight upstream resolution (prevents cache stampede).
	flightKey := ck.String()
	val, coalesced, err := r.flights.Do(ctx, flightKey, func(fctx context.Context) (flightResult, error) {
		start := time.Now()
		m, up, qerr := r.queryUpstreams(fctx, st, q)
		r.safe.recordLookupMS(time.Since(start).Milliseconds())
		if qerr != nil {
			// Controlled fallback: optional Serve-Stale (OFF by default, ALWAYS forbidden for CDN/sensitive).
			if staleMsg, ok := r.safe.GetStale(ck, opts.DisallowStale); ok {
				return flightResult{msg: staleMsg, state: StateStaleHit}, nil
			}
			// Record short-lived error cache (RFC 9520) ONLY after all permitted upstreams failed.
			r.safe.PutError(ck, qerr.Error(), dns.RcodeServerFailure)
			r.safe.recordRcode(dns.RcodeServerFailure)
			return flightResult{state: StateMiss}, qerr
		}
		r.safe.recordRcode(m.Rcode)
		// Store in appropriate isolated partition without inflating real TTL or mutating DNSSEC.
		var storedTTL uint32
		if responseMatchesQuestion(q, m) && !m.Truncated {
			switch {
			case m.Rcode == dns.RcodeSuccess && len(m.Answer) > 0:
				storedTTL, _ = r.safe.PutPositive(ck, m, opts.MaxTTLOverride, opts.DisallowStale)
			case m.Rcode == dns.RcodeNameError || (m.Rcode == dns.RcodeSuccess && len(m.Answer) == 0):
				storedTTL, _ = r.safe.PutNegative(ck, m)
			}
		}
		return flightResult{msg: m, state: StateMiss, upstream: up, upstreamTTL: storedTTL}, nil
	})
	if coalesced {
		r.safe.coalesced.Add(1)
	}
	if err != nil {
		return ExchangeResult{State: val.state, Coalesced: coalesced}, err
	}
	out := val.msg.Copy()
	out.Id = q.Id
	return ExchangeResult{
		Msg:         out,
		State:       val.state,
		Coalesced:   coalesced,
		Upstream:    val.upstream,
		UpstreamTTL: val.upstreamTTL,
	}, nil
}

func (r *Resolver) exchangeLegacy(ctx context.Context, st *resolverState, q *dns.Msg) (ExchangeResult, error) {
	key := cacheKey(q)
	if r.legacy != nil {
		if m := r.legacy.Get(key); m != nil {
			m.Id = q.Id
			return ExchangeResult{Msg: m, State: StateHit}, nil
		}
	}
	m, up, err := r.queryUpstreams(ctx, st, q)
	if err != nil {
		return ExchangeResult{State: StateMiss}, err
	}
	m.Id = q.Id
	if r.legacy != nil && (m.Rcode == dns.RcodeSuccess || m.Rcode == dns.RcodeNameError) && !m.Truncated {
		r.legacy.Put(key, m)
	}
	ttl, _ := PositiveTTL(m, 0)
	return ExchangeResult{Msg: m, State: StateMiss, Upstream: up, UpstreamTTL: ttl}, nil
}

// isRetryableRcode reports server-side transient failure RCODEs that justify trying the next
// permitted upstream. Valid NXDOMAIN is NEVER treated as retryable.
func isRetryableRcode(rc int) bool {
	return rc == dns.RcodeServerFailure || rc == dns.RcodeRefused || rc == dns.RcodeFormatError
}

// queryUpstreams tries healthy upstreams in configured order, failing over on transport errors
// or transient SERVFAIL/REFUSED responses while preserving valid NXDOMAIN/NOERROR answers.
func (r *Resolver) queryUpstreams(ctx context.Context, st *resolverState, q *dns.Msg) (*dns.Msg, string, error) {
	out := q.Copy()
	out.Id = dns.Id()
	out.RecursionDesired = true
	if out.IsEdns0() == nil {
		out.SetEdns0(1232, false)
	}
	// Privacy guarantee: when ECSEnabled is false (default), strip any accidentally attached
	// ECS option before forwarding to external upstreams so client subnet data is not leaked.
	if !st.policy.ECSEnabled {
		stripECS(out)
	}

	order := make([]*Upstream, 0, len(st.ups))
	for _, u := range st.ups {
		if !u.down() {
			order = append(order, u)
		}
	}
	for _, u := range st.ups {
		if u.down() {
			order = append(order, u)
		}
	}

	var lastErr error
	var lastTransient *dns.Msg
	var lastTransientUp string
	for _, u := range order {
		m, err := r.callOne(ctx, u, out)
		if err != nil {
			lastErr = err
			u.markFail()
			continue
		}
		if isRetryableRcode(m.Rcode) {
			lastTransient = m
			lastTransientUp = u.Raw
			lastErr = fmt.Errorf("%s: %s", u.Raw, dns.RcodeToString[m.Rcode])
			u.markFail()
			continue
		}
		u.fails.Store(0)
		return m, u.Raw, nil
	}
	if lastErr == nil && lastTransient != nil {
		lastErr = fmt.Errorf("%s: %s", lastTransientUp, dns.RcodeToString[lastTransient.Rcode])
	}
	if lastErr == nil {
		lastErr = errors.New("no upstream")
	}
	return nil, "", lastErr
}

func stripECS(m *dns.Msg) {
	o := m.IsEdns0()
	if o == nil || len(o.Option) == 0 {
		return
	}
	kept := o.Option[:0]
	for _, opt := range o.Option {
		if _, isECS := opt.(*dns.EDNS0_SUBNET); !isECS {
			kept = append(kept, opt)
		}
	}
	o.Option = kept
}

// ProbeAlternateUpstreams queries configured healthy upstreams for additional legitimate RRset
// answers of the exact question q (without sending client subnet data when ECSEnabled=false).
// Used exclusively by Direct CDN when the primary upstream returned only known-unhealthy IPs.
func (r *Resolver) ProbeAlternateUpstreams(ctx context.Context, q *dns.Msg) []*dns.Msg {
	if q == nil || len(q.Question) != 1 {
		return nil
	}
	st := r.state.Load()
	if st == nil || len(st.ups) <= 1 {
		return nil
	}
	pctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	outQ := q.Copy()
	outQ.RecursionDesired = true
	if outQ.IsEdns0() == nil {
		outQ.SetEdns0(1232, false)
	}
	if !st.policy.ECSEnabled {
		stripECS(outQ)
	}

	var mu sync.Mutex
	var wg sync.WaitGroup
	var replies []*dns.Msg
	for _, u := range st.ups {
		if u.down() {
			continue
		}
		wg.Add(1)
		go func(up *Upstream) {
			defer wg.Done()
			cq := outQ.Copy()
			cq.Id = dns.Id()
			m, err := r.callOne(pctx, up, cq)
			if err != nil || m == nil || m.Truncated || m.Rcode != dns.RcodeSuccess || !responseMatchesQuestion(q, m) {
				return
			}
			mu.Lock()
			replies = append(replies, m)
			mu.Unlock()
		}(u)
	}
	wg.Wait()
	return replies
}

func (r *Resolver) callOne(ctx context.Context, u *Upstream, q *dns.Msg) (*dns.Msg, error) {
	if r.exchangeFn != nil {
		return r.exchangeFn(ctx, u, q)
	}
	return r.one(ctx, u, q)
}

func (r *Resolver) one(ctx context.Context, u *Upstream, q *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	switch u.kind {
	case "https":
		b, err := q.Pack()
		if err != nil {
			return nil, err
		}
		req, _ := http.NewRequestWithContext(ctx, http.MethodPost, u.url, bytes.NewReader(b))
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, err := r.http.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("%s: %s", u.url, resp.Status)
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 65535))
		if err != nil {
			return nil, err
		}
		m := new(dns.Msg)
		if err := m.Unpack(body); err != nil {
			return nil, err
		}
		return m, nil
	case "tls":
		host, _, _ := net.SplitHostPort(u.addr)
		c := &dns.Client{Net: "tcp-tls", Timeout: 3 * time.Second, TLSConfig: &tls.Config{ServerName: host}}
		m, _, err := c.ExchangeContext(ctx, q, u.addr)
		return m, err
	case "tcp":
		c := &dns.Client{Net: "tcp", Timeout: 3 * time.Second}
		m, _, err := c.ExchangeContext(ctx, q, u.addr)
		return m, err
	default:
		c := &dns.Client{Net: "udp", Timeout: 2 * time.Second, UDPSize: 1232}
		m, _, err := c.ExchangeContext(ctx, q, u.addr)
		if err == nil && m.Truncated {
			c = &dns.Client{Net: "tcp", Timeout: 3 * time.Second}
			m, _, err = c.ExchangeContext(ctx, q, u.addr)
		}
		return m, err
	}
}

// LookupIP returns the addresses of a name (A for v4, AAAA for v6) using default options.
func (r *Resolver) LookupIP(ctx context.Context, name string, v6 bool) ([]netip.Addr, error) {
	return r.LookupIPScoped(ctx, name, v6, ExchangeOptions{Partition: PartEngine, DisallowStale: true})
}

// LookupIPScoped returns the addresses of a name using explicit partition/scoping options.
func (r *Resolver) LookupIPScoped(ctx context.Context, name string, v6 bool, opts ExchangeOptions) ([]netip.Addr, error) {
	t := dns.TypeA
	if v6 {
		t = dns.TypeAAAA
	}
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(name), t)
	res, err := r.ExchangeScoped(ctx, q, opts)
	if err != nil {
		return nil, err
	}
	m := res.Msg
	if m.Rcode != dns.RcodeSuccess {
		return nil, fmt.Errorf("%s: %s", name, dns.RcodeToString[m.Rcode])
	}
	var out []netip.Addr
	for _, rr := range m.Answer {
		switch a := rr.(type) {
		case *dns.A:
			if ip, ok := netip.AddrFromSlice(a.A.To4()); ok {
				out = append(out, ip)
			}
		case *dns.AAAA:
			if ip, ok := netip.AddrFromSlice(a.AAAA); ok {
				out = append(out, ip)
			}
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no address", name)
	}
	return out, nil
}

// ---- legacy cache (retained solely for instant rollback when mode="legacy") ----

type entry struct {
	msg    *dns.Msg
	stored time.Time
	expire time.Time
}

// Cache is the legacy size-capped answer cache kept for instant rollback compatibility.
type Cache struct {
	mu   sync.Mutex
	max  int
	m    map[string]*entry
	hits atomic.Int64
	miss atomic.Int64
}

func NewCache(max int) *Cache { return &Cache{max: max, m: map[string]*entry{}} }

func cacheKey(q *dns.Msg) string {
	qq := q.Question[0]
	do := false
	if o := q.IsEdns0(); o != nil {
		do = o.Do()
	}
	return fmt.Sprintf("%s|%d|%d|%t|%t", strings.ToLower(qq.Name), qq.Qtype, qq.Qclass, do, q.CheckingDisabled)
}

func minTTL(m *dns.Msg) uint32 {
	ttl := uint32(3600)
	n := 0
	for _, sec := range [][]dns.RR{m.Answer, m.Ns} {
		for _, rr := range sec {
			if rr.Header().Rrtype == dns.TypeOPT {
				continue
			}
			n++
			t := rr.Header().Ttl
			if rr.Header().Rrtype == dns.TypeSOA {
				if soa, ok := rr.(*dns.SOA); ok && soa.Minttl < t {
					t = soa.Minttl
				}
			}
			if t < ttl {
				ttl = t
			}
		}
	}
	if n == 0 {
		return 30
	}
	return ttl
}

func (c *Cache) Put(key string, m *dns.Msg) {
	ttl := minTTL(m)
	if ttl == 0 {
		return
	}
	now := time.Now()
	c.mu.Lock()
	if len(c.m) >= c.max {
		n := 0
		for k, e := range c.m {
			if e.expire.Before(now) || rand.IntN(10) == 0 {
				delete(c.m, k)
				n++
			}
			if n > c.max/10 {
				break
			}
		}
	}
	c.m[key] = &entry{msg: m.Copy(), stored: now, expire: now.Add(time.Duration(ttl) * time.Second)}
	c.mu.Unlock()
}

func (c *Cache) Get(key string) *dns.Msg {
	c.mu.Lock()
	e := c.m[key]
	c.mu.Unlock()
	now := time.Now()
	if e == nil || e.expire.Before(now) {
		c.miss.Add(1)
		return nil
	}
	c.hits.Add(1)
	m := e.msg.Copy()
	age := uint32(now.Sub(e.stored).Seconds())
	for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range sec {
			h := rr.Header()
			if h.Rrtype == dns.TypeOPT {
				continue
			}
			if h.Ttl > age {
				h.Ttl -= age
			} else {
				h.Ttl = 1
			}
		}
	}
	return m
}

func (c *Cache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

// HitRate returns hits and misses since start.
func (c *Cache) HitRate() (int64, int64) { return c.hits.Load(), c.miss.Load() }

// Flush empties the cache.
func (c *Cache) Flush() {
	c.mu.Lock()
	c.m = map[string]*entry{}
	c.mu.Unlock()
}
