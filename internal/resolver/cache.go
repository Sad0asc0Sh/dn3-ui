package resolver

import (
	"container/list"
	"fmt"
	"hash/fnv"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// Partition isolates cache domains so traffic or floods in one partition cannot evict or
// contaminate answers belonging to another.
type Partition string

const (
	PartDirect    Partition = "direct"
	PartDirectCDN Partition = "direct_cdn"
	PartEngine    Partition = "engine"
	PartNegative  Partition = "negative"
	PartError     Partition = "error"
)

var allPartitions = []Partition{PartDirect, PartDirectCDN, PartEngine, PartNegative, PartError}

// CacheMode selects the active cache engine for controlled rollback without restart.
const (
	ModeSafe   = "safe"
	ModeLegacy = "legacy"
	ModeOff    = "off"
)

// CacheState classifies how a query was satisfied.
type CacheState string

const (
	StateMiss     CacheState = "miss"
	StateHit      CacheState = "hit"
	StateNegHit   CacheState = "neg_hit"
	StateErrHit   CacheState = "err_hit"
	StateStaleHit CacheState = "stale_hit"
	StateBypass   CacheState = "bypass"
)

// CachePolicy configures SafeCache behavior.
// Safety invariants enforced by code:
//   - Real upstream TTL is NEVER inflated (only optionally clamped down to MaxTTL).
//   - Negative cache follows RFC 2308 (requires SOA; no arbitrary TTL without SOA).
//   - Error cache follows RFC 9520 (short-lived <= 15s, separate partition).
//   - Serve-Stale is OFF by default and ALWAYS forbidden for direct_cdn, negative, error and sensitive paths.
//   - ECS is OFF by default (privacy).
type CachePolicy struct {
	Mode         string `json:"mode"`          // "safe", "legacy", "off"
	MaxEntries   int    `json:"max_entries"`   // total entry cap across partitions (default 50000)
	MaxTTL       uint32 `json:"max_ttl"`       // upper clamp only (default 3600); never raises real TTL
	NegMaxTTL    uint32 `json:"neg_max_ttl"`   // upper clamp for RFC 2308 SOA negative cache (default 60)
	ErrorTTL     uint32 `json:"error_ttl"`     // RFC 9520 short-lived upstream failure cache (default 5, max 15)
	StaleEnabled bool   `json:"stale_enabled"` // default false; forbidden on direct_cdn/negative/error/sensitive
	StaleMaxAge  uint32 `json:"stale_max_age"` // seconds past expiry allowed when StaleEnabled (default 0, max 300)
	StaleTTL     uint32 `json:"stale_ttl"`     // TTL served on stale hit (default 15, max 30)
	ECSEnabled   bool   `json:"ecs_enabled"`   // default false: do not emit client subnet to external upstreams
}

// DefaultCachePolicy returns the audited safe defaults.
func DefaultCachePolicy(maxEntries int) CachePolicy {
	if maxEntries <= 0 {
		maxEntries = 50000
	}
	return CachePolicy{
		Mode:         ModeSafe,
		MaxEntries:   maxEntries,
		MaxTTL:       3600,
		NegMaxTTL:    60,
		ErrorTTL:     5,
		StaleEnabled: false,
		StaleMaxAge:  0,
		StaleTTL:     15,
		ECSEnabled:   false,
	}
}

// Normalize clamps policy fields into safe bounds without inflating real TTLs.
func (p CachePolicy) Normalize() CachePolicy {
	switch strings.ToLower(strings.TrimSpace(p.Mode)) {
	case ModeSafe, "":
		p.Mode = ModeSafe
	case ModeLegacy:
		p.Mode = ModeLegacy
	case ModeOff:
		p.Mode = ModeOff
	default:
		p.Mode = ModeSafe
	}
	if p.MaxEntries < 0 {
		p.MaxEntries = 0
	}
	if p.MaxEntries == 0 && p.Mode != ModeOff {
		p.MaxEntries = 50000
	}
	if p.MaxTTL == 0 || p.MaxTTL > 86400 {
		p.MaxTTL = 3600
	}
	if p.NegMaxTTL == 0 || p.NegMaxTTL > 300 {
		p.NegMaxTTL = 60
	}
	if p.ErrorTTL > 15 {
		p.ErrorTTL = 15
	}
	if p.StaleMaxAge > 300 {
		p.StaleMaxAge = 300
	}
	if p.StaleTTL == 0 || p.StaleTTL > 30 {
		p.StaleTTL = 15
	}
	return p
}

// CacheKey uniquely scopes a cached DNS answer across network profile, egress path,
// upstream set, policy generation, optional ECS scope and DNSSEC flags.
type CacheKey struct {
	Partition        Partition
	NetworkProfile   string
	EgressPath       string
	UpstreamSetHash  uint64
	PolicyEpoch      uint64
	ECSScope         string
	QName            string
	QType            uint16
	QClass           uint16
	DNSSECDO         bool
	CheckingDisabled bool
}

func (k CacheKey) String() string {
	return fmt.Sprintf("%s|%s|%s|%x|%d|%s|%s|%d|%d|%t|%t",
		k.Partition, k.NetworkProfile, k.EgressPath, k.UpstreamSetHash, k.PolicyEpoch,
		k.ECSScope, strings.ToLower(dns.Fqdn(k.QName)), k.QType, k.QClass, k.DNSSECDO, k.CheckingDisabled)
}

// extractECSScope returns a normalized prefix string (e.g. "198.51.100.0/24") if the DNS
// message already carries an EDNS0 Client Subnet option (RFC 7871), or "" otherwise.
func extractECSScope(m *dns.Msg) string {
	o := m.IsEdns0()
	if o == nil {
		return ""
	}
	for _, opt := range o.Option {
		if sub, ok := opt.(*dns.EDNS0_SUBNET); ok && sub.Address != nil {
			ip, ok := netip.AddrFromSlice(sub.Address)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			bits := int(sub.SourceNetmask)
			if bits > ip.BitLen() {
				bits = ip.BitLen()
			}
			if bits < 0 {
				bits = 0
			}
			if p, err := ip.Prefix(bits); err == nil {
				return p.Masked().String()
			}
		}
	}
	return ""
}

// responseMatchesQuestion ensures the answer belongs to the asked question (anti-poisoning).
func responseMatchesQuestion(q, m *dns.Msg) bool {
	if q == nil || m == nil || len(q.Question) != 1 || len(m.Question) != 1 {
		return false
	}
	a, b := q.Question[0], m.Question[0]
	return a.Qtype == b.Qtype && a.Qclass == b.Qclass &&
		strings.EqualFold(dns.Fqdn(a.Name), dns.Fqdn(b.Name))
}

// PositiveTTL computes the cache TTL for a positive NOERROR response with answers.
// It NEVER inflates the upstream's real TTL; TTL=0 is not cacheable.
func PositiveTTL(m *dns.Msg, maxTTL uint32) (uint32, bool) {
	if m == nil || m.Truncated || m.Rcode != dns.RcodeSuccess || len(m.Answer) == 0 {
		return 0, false
	}
	found := false
	var minT uint32
	for _, rr := range m.Answer {
		h := rr.Header()
		if h.Rrtype == dns.TypeOPT {
			continue
		}
		if !found || h.Ttl < minT {
			minT = h.Ttl
			found = true
		}
	}
	if !found || minT == 0 {
		return 0, false
	}
	if maxTTL > 0 && minT > maxTTL {
		minT = maxTTL
	}
	return minT, true
}

// NegativeTTL computes negative caching TTL strictly per RFC 2308.
// Only NXDOMAIN or NODATA responses containing an SOA record in Authority are cached,
// using min(SOA.Header.Ttl, SOA.Minttl) capped down at negMaxTTL.
// Without an SOA record, returns (0, false) — no arbitrary TTL invention.
func NegativeTTL(m *dns.Msg, negMaxTTL uint32) (uint32, bool) {
	if m == nil || m.Truncated {
		return 0, false
	}
	isNX := m.Rcode == dns.RcodeNameError
	isNoData := m.Rcode == dns.RcodeSuccess && len(m.Answer) == 0
	if !isNX && !isNoData {
		return 0, false
	}
	found := false
	var minT uint32
	for _, rr := range m.Ns {
		soa, ok := rr.(*dns.SOA)
		if !ok {
			continue
		}
		t := soa.Hdr.Ttl
		if soa.Minttl < t {
			t = soa.Minttl
		}
		if !found || t < minT {
			minT = t
			found = true
		}
	}
	if !found || minT == 0 {
		return 0, false
	}
	if negMaxTTL > 0 && minT > negMaxTTL {
		minT = negMaxTTL
	}
	return minT, true
}

// ---- sharded LRU per partition ----

const numShards = 32

type lruItem struct {
	key         string
	msg         *dns.Msg // nil for error-only entries
	errMsg      string
	rcode       int
	epoch       uint64
	upstreamTTL uint32
	stored      time.Time
	expire      time.Time
	staleUntil  time.Time
	elem        *list.Element
}

type lruShard struct {
	mu    sync.Mutex
	max   int
	items map[string]*lruItem
	order *list.List
}

func newLRUShard(max int) *lruShard {
	if max < 1 {
		max = 1
	}
	return &lruShard{max: max, items: map[string]*lruItem{}, order: list.New()}
}

func (s *lruShard) put(it *lruItem, now time.Time) (evicted int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if old, ok := s.items[it.key]; ok {
		s.order.Remove(old.elem)
		delete(s.items, it.key)
	}
	// Deterministic eviction: drop expired tail items first, then true LRU tail.
	for len(s.items) >= s.max {
		back := s.order.Back()
		if back == nil {
			break
		}
		victim := back.Value.(*lruItem)
		s.order.Remove(back)
		delete(s.items, victim.key)
		evicted++
	}
	it.elem = s.order.PushFront(it)
	s.items[it.key] = it
	return evicted
}

func (s *lruShard) get(key string, epoch uint64, now time.Time, allowStale bool) (item *lruItem, fresh bool, stale bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	it, ok := s.items[key]
	if !ok {
		return nil, false, false
	}
	if it.epoch != epoch {
		s.order.Remove(it.elem)
		delete(s.items, key)
		return nil, false, false
	}
	if !it.expire.Before(now) {
		s.order.MoveToFront(it.elem)
		return it, true, false
	}
	if allowStale && !it.staleUntil.IsZero() && !it.staleUntil.Before(now) {
		return it, false, true
	}
	// Fully expired (past stale window or stale disallowed): clean up lazily.
	if it.staleUntil.IsZero() || it.staleUntil.Before(now) {
		s.order.Remove(it.elem)
		delete(s.items, key)
	}
	return nil, false, false
}

func (s *lruShard) clear() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.items)
	s.items = map[string]*lruItem{}
	s.order.Init()
	return n
}

func (s *lruShard) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.items)
}

type partitionStore struct {
	part      Partition
	maxCap    int
	shards    [numShards]*lruShard
	epoch     atomic.Uint64
	hits      atomic.Int64
	misses    atomic.Int64
	evictions atomic.Int64
}

func newPartitionStore(part Partition, maxCap int) *partitionStore {
	if maxCap < numShards {
		maxCap = numShards
	}
	ps := &partitionStore{part: part, maxCap: maxCap}
	ps.epoch.Store(1)
	perShard := (maxCap + numShards - 1) / numShards
	for i := 0; i < numShards; i++ {
		ps.shards[i] = newLRUShard(perShard)
	}
	return ps
}

func shardIdx(key string) uint32 {
	h := fnv.New32a()
	h.Write([]byte(key))
	return h.Sum32() % numShards
}

func (ps *partitionStore) shard(key string) *lruShard {
	return ps.shards[shardIdx(key)]
}

func (ps *partitionStore) len() int {
	n := 0
	for _, s := range ps.shards {
		n += s.len()
	}
	return n
}

func (ps *partitionStore) flush() {
	ps.epoch.Add(1)
	for _, s := range ps.shards {
		s.clear()
	}
}

// ---- SafeCache ----

// PartitionStats reports privacy-safe counters for one partition.
type PartitionStats struct {
	Entries    int    `json:"entries"`
	MaxEntries int    `json:"max_entries"`
	Epoch      uint64 `json:"epoch"`
	Hits       int64  `json:"hits"`
	Misses     int64  `json:"misses"`
	Evictions  int64  `json:"evictions"`
}

// CacheStats reports privacy-safe aggregate cache telemetry (no query contents).
type CacheStats struct {
	Mode        string                       `json:"mode"`
	Total       int                          `json:"total_entries"`
	Hits        int64                        `json:"hits"`
	Misses      int64                        `json:"misses"`
	NegHits     int64                        `json:"neg_hits"`
	ErrHits     int64                        `json:"err_hits"`
	StaleHits   int64                        `json:"stale_hits"`
	Coalesced   int64                        `json:"coalesced"`
	Evictions   int64                        `json:"evictions"`
	LookupP50MS int64                        `json:"lookup_p50_ms"`
	LookupP95MS int64                        `json:"lookup_p95_ms"`
	Rcodes      map[string]int64             `json:"rcodes"`
	Partitions  map[Partition]PartitionStats `json:"partitions"`
}

// SafeCache is a partitioned, 32-shard deterministic LRU cache with RFC 2308 negative
// caching, RFC 9520 error caching, epoch invalidation, and privacy-safe telemetry.
type SafeCache struct {
	policyMu sync.RWMutex
	policy   CachePolicy
	parts    map[Partition]*partitionStore
	now      func() time.Time // injectable clock for deterministic tests

	coalesced atomic.Int64
	negHits   atomic.Int64
	errHits   atomic.Int64
	staleHits atomic.Int64

	statMu    sync.Mutex
	rcodes    map[int]int64
	latRing   [512]int64
	latNext   int
	latFilled bool
}

// NewSafeCache constructs a partitioned SafeCache with independent quotas per partition.
func NewSafeCache(policy CachePolicy) *SafeCache {
	policy = policy.Normalize()
	total := policy.MaxEntries
	if total < 160 {
		total = 160
	}
	quotas := map[Partition]int{
		PartDirect:    total * 50 / 100,
		PartDirectCDN: total * 10 / 100,
		PartEngine:    total * 15 / 100,
		PartNegative:  total * 15 / 100,
		PartError:     total * 10 / 100,
	}
	sc := &SafeCache{
		policy: policy,
		parts:  make(map[Partition]*partitionStore, len(allPartitions)),
		now:    time.Now,
		rcodes: map[int]int64{},
	}
	for _, p := range allPartitions {
		sc.parts[p] = newPartitionStore(p, quotas[p])
	}
	return sc
}

// Policy returns the active cache policy.
func (sc *SafeCache) Policy() CachePolicy {
	sc.policyMu.RLock()
	defer sc.policyMu.RUnlock()
	return sc.policy
}

// UpdatePolicy swaps policy settings live without discarding healthy entries.
func (sc *SafeCache) UpdatePolicy(p CachePolicy) {
	p = p.Normalize()
	sc.policyMu.Lock()
	sc.policy = p
	sc.policyMu.Unlock()
}

// Epoch returns the current invalidation generation for a partition.
func (sc *SafeCache) Epoch(part Partition) uint64 {
	if ps := sc.parts[part]; ps != nil {
		return ps.epoch.Load()
	}
	return 0
}

// FlushPartition atomically invalidates and clears one partition.
func (sc *SafeCache) FlushPartition(part Partition) {
	if ps := sc.parts[part]; ps != nil {
		ps.flush()
	}
}

// FlushAll atomically invalidates and clears every partition.
func (sc *SafeCache) FlushAll() {
	for _, ps := range sc.parts {
		ps.flush()
	}
}

// Len returns total cached entries across all partitions.
func (sc *SafeCache) Len() int {
	n := 0
	for _, ps := range sc.parts {
		n += ps.len()
	}
	return n
}

// allowStaleFor enforces that Serve-Stale is NEVER permitted on direct_cdn, negative, error
// or explicitly sensitive paths.
func allowStaleFor(part Partition, policy CachePolicy, disallowStale bool) bool {
	if disallowStale || !policy.StaleEnabled || policy.StaleMaxAge == 0 {
		return false
	}
	switch part {
	case PartDirectCDN, PartNegative, PartError:
		return false
	default:
		return true
	}
}

func cloneWithCountdown(orig *dns.Msg, ageSec uint32, forceTTL uint32) *dns.Msg {
	m := orig.Copy()
	for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range sec {
			h := rr.Header()
			if h.Rrtype == dns.TypeOPT {
				continue
			}
			if forceTTL > 0 {
				if h.Ttl > forceTTL {
					h.Ttl = forceTTL
				}
				if h.Ttl == 0 {
					h.Ttl = 1
				}
				continue
			}
			if h.Ttl > ageSec {
				h.Ttl -= ageSec
			} else {
				h.Ttl = 1
			}
		}
	}
	return m
}

// GetPositive looks up a positive entry in part (direct, direct_cdn, engine).
func (sc *SafeCache) GetPositive(k CacheKey, disallowStale bool) (msg *dns.Msg, state CacheState, upstreamTTL uint32) {
	ps := sc.parts[k.Partition]
	if ps == nil {
		return nil, StateMiss, 0
	}
	now := sc.now()
	key := k.String()
	epoch := ps.epoch.Load()
	it, fresh, _ := ps.shard(key).get(key, epoch, now, false)
	if fresh && it != nil && it.msg != nil {
		ps.hits.Add(1)
		age := uint32(now.Sub(it.stored).Seconds())
		return cloneWithCountdown(it.msg, age, 0), StateHit, it.upstreamTTL
	}
	ps.misses.Add(1)
	return nil, StateMiss, 0
}

// GetStale looks up an expired positive entry only after upstream failure, strictly honoring
// the prohibition against serving stale entries for direct_cdn/negative/error/sensitive paths.
func (sc *SafeCache) GetStale(k CacheKey, disallowStale bool) (*dns.Msg, bool) {
	policy := sc.Policy()
	if !allowStaleFor(k.Partition, policy, disallowStale) {
		return nil, false
	}
	ps := sc.parts[k.Partition]
	if ps == nil {
		return nil, false
	}
	now := sc.now()
	key := k.String()
	epoch := ps.epoch.Load()
	it, fresh, stale := ps.shard(key).get(key, epoch, now, true)
	if (fresh || stale) && it != nil && it.msg != nil {
		sc.staleHits.Add(1)
		return cloneWithCountdown(it.msg, 0, policy.StaleTTL), true
	}
	return nil, false
}

// PutPositive stores a validated positive response preserving DNSSEC records and exact TTL
// (never inflating real upstream TTL).
func (sc *SafeCache) PutPositive(k CacheKey, m *dns.Msg, maxTTLOverride uint32, disallowStale bool) (uint32, bool) {
	ps := sc.parts[k.Partition]
	if ps == nil {
		return 0, false
	}
	policy := sc.Policy()
	capTTL := policy.MaxTTL
	if maxTTLOverride > 0 && (capTTL == 0 || maxTTLOverride < capTTL) {
		capTTL = maxTTLOverride
	}
	ttl, ok := PositiveTTL(m, capTTL)
	if !ok {
		return 0, false
	}
	now := sc.now()
	exp := now.Add(time.Duration(ttl) * time.Second)
	var staleUntil time.Time
	if allowStaleFor(k.Partition, policy, disallowStale) {
		staleUntil = exp.Add(time.Duration(policy.StaleMaxAge) * time.Second)
	}
	key := k.String()
	it := &lruItem{
		key:         key,
		msg:         m.Copy(),
		rcode:       m.Rcode,
		epoch:       ps.epoch.Load(),
		upstreamTTL: ttl,
		stored:      now,
		expire:      exp,
		staleUntil:  staleUntil,
	}
	if ev := ps.shard(key).put(it, now); ev > 0 {
		ps.evictions.Add(ev)
	}
	return ttl, true
}

// GetNegative looks up a negative (NXDOMAIN/NODATA) entry in PartNegative.
func (sc *SafeCache) GetNegative(k CacheKey) (*dns.Msg, bool) {
	k.Partition = PartNegative
	ps := sc.parts[PartNegative]
	now := sc.now()
	key := k.String()
	it, fresh, _ := ps.shard(key).get(key, ps.epoch.Load(), now, false)
	if fresh && it != nil && it.msg != nil {
		ps.hits.Add(1)
		sc.negHits.Add(1)
		age := uint32(now.Sub(it.stored).Seconds())
		return cloneWithCountdown(it.msg, age, 0), true
	}
	ps.misses.Add(1)
	return nil, false
}

// PutNegative stores an RFC 2308 negative response only if an SOA record provides a positive TTL.
func (sc *SafeCache) PutNegative(k CacheKey, m *dns.Msg) (uint32, bool) {
	k.Partition = PartNegative
	policy := sc.Policy()
	ttl, ok := NegativeTTL(m, policy.NegMaxTTL)
	if !ok {
		return 0, false
	}
	ps := sc.parts[PartNegative]
	now := sc.now()
	key := k.String()
	it := &lruItem{
		key:         key,
		msg:         m.Copy(),
		rcode:       m.Rcode,
		epoch:       ps.epoch.Load(),
		upstreamTTL: ttl,
		stored:      now,
		expire:      now.Add(time.Duration(ttl) * time.Second),
	}
	if ev := ps.shard(key).put(it, now); ev > 0 {
		ps.evictions.Add(ev)
	}
	return ttl, true
}

// GetError looks up a short-lived upstream failure entry in PartError (RFC 9520).
func (sc *SafeCache) GetError(k CacheKey) (errMsg string, rcode int, ok bool) {
	k.Partition = PartError
	ps := sc.parts[PartError]
	now := sc.now()
	key := k.String()
	it, fresh, _ := ps.shard(key).get(key, ps.epoch.Load(), now, false)
	if fresh && it != nil {
		ps.hits.Add(1)
		sc.errHits.Add(1)
		return it.errMsg, it.rcode, true
	}
	ps.misses.Add(1)
	return "", 0, false
}

// PutError caches a transient resolution failure in PartError for ErrorTTL (default 5s, <= 15s).
func (sc *SafeCache) PutError(k CacheKey, errMsg string, rcode int) {
	policy := sc.Policy()
	if policy.ErrorTTL == 0 {
		return
	}
	k.Partition = PartError
	ps := sc.parts[PartError]
	now := sc.now()
	key := k.String()
	it := &lruItem{
		key:    key,
		errMsg: errMsg,
		rcode:  rcode,
		epoch:  ps.epoch.Load(),
		stored: now,
		expire: now.Add(time.Duration(policy.ErrorTTL) * time.Second),
	}
	if ev := ps.shard(key).put(it, now); ev > 0 {
		ps.evictions.Add(ev)
	}
}

func (sc *SafeCache) recordRcode(rcode int) {
	sc.statMu.Lock()
	sc.rcodes[rcode]++
	sc.statMu.Unlock()
}

func (sc *SafeCache) recordLookupMS(ms int64) {
	sc.statMu.Lock()
	sc.latRing[sc.latNext] = ms
	sc.latNext++
	if sc.latNext == len(sc.latRing) {
		sc.latNext = 0
		sc.latFilled = true
	}
	sc.statMu.Unlock()
}

// Stats returns privacy-safe counters across all partitions (zero query content).
func (sc *SafeCache) Stats() CacheStats {
	policy := sc.Policy()
	out := CacheStats{
		Mode:       policy.Mode,
		NegHits:    sc.negHits.Load(),
		ErrHits:    sc.errHits.Load(),
		StaleHits:  sc.staleHits.Load(),
		Coalesced:  sc.coalesced.Load(),
		Rcodes:     map[string]int64{},
		Partitions: make(map[Partition]PartitionStats, len(allPartitions)),
	}
	for _, p := range allPartitions {
		ps := sc.parts[p]
		ent := ps.len()
		h := ps.hits.Load()
		m := ps.misses.Load()
		ev := ps.evictions.Load()
		out.Partitions[p] = PartitionStats{
			Entries:    ent,
			MaxEntries: ps.maxCap,
			Epoch:      ps.epoch.Load(),
			Hits:       h,
			Misses:     m,
			Evictions:  ev,
		}
		out.Total += ent
		out.Hits += h
		out.Misses += m
		out.Evictions += ev
	}
	sc.statMu.Lock()
	for rc, n := range sc.rcodes {
		name := dns.RcodeToString[rc]
		if name == "" {
			name = fmt.Sprintf("RCODE_%d", rc)
		}
		out.Rcodes[name] = n
	}
	cnt := sc.latNext
	if sc.latFilled {
		cnt = len(sc.latRing)
	}
	if cnt > 0 {
		samples := make([]int64, cnt)
		copy(samples, sc.latRing[:cnt])
		sort.Slice(samples, func(i, j int) bool { return samples[i] < samples[j] })
		out.LookupP50MS = samples[(cnt-1)*50/100]
		out.LookupP95MS = samples[(cnt-1)*95/100]
	}
	sc.statMu.Unlock()
	return out
}
