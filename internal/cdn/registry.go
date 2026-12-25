package cdn

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	maxRRsetDomains = 2048
	maxHealthItems  = 10000
	maxDecisions    = 200
)

type rrsetKey struct {
	domain string
	qtype  uint16
}

type rrsetRecord struct {
	ip          netip.Addr
	upstreamTTL uint32
	observedAt  time.Time
	expiresAt   time.Time
}

type healthKey struct {
	networkProfile string
	domain         string
	ip             netip.Addr
}

// HealthEntry is the current client-network view of one candidate IP for one domain.
type HealthEntry struct {
	NetworkProfile string      `json:"network_profile"`
	Domain         string      `json:"domain"`
	IP             string      `json:"ip"`
	Vantage        string      `json:"vantage"`
	Port           int         `json:"port"`
	Proto          string      `json:"proto"`
	State          HealthState `json:"state"`
	ConnectOK      bool        `json:"connect_ok"`
	ConnectMS      int         `json:"connect_ms"`
	ThroughputMbps float64     `json:"throughput_mbps"`
	StallPct       float64     `json:"stall_pct"`
	SampleBytes    int64       `json:"sample_bytes"`
	ErrReason      string      `json:"err_reason,omitempty"`
	ConsecOK       int         `json:"consec_ok"`
	ConsecFail     int         `json:"consec_fail"`
	ObservedAt     int64       `json:"observed_at"`
	ExpiresAt      int64       `json:"expires_at"`
}

type healthRec struct {
	entry     HealthEntry
	expiresAt time.Time
}

type prefKey struct {
	networkProfile string
	domain         string
	qtype          uint16
}

// Registry maintains:
//  1. Legitimate, non-expired RRset IPs observed from trusted DNS upstreams (strict provenance).
//  2. Time-bounded client-network health evidence with hysteresis (never permanent global bans).
//  3. Recent shadow/active decisions for observability.
type Registry struct {
	mu        sync.RWMutex
	rrsets    map[rrsetKey]map[netip.Addr]rrsetRecord
	health    map[healthKey]*healthRec
	preferred map[prefKey]netip.Addr
	decisions []Decision
	now       func() time.Time
}

func NewRegistry() *Registry {
	return &Registry{
		rrsets:    map[rrsetKey]map[netip.Addr]rrsetRecord{},
		health:    map[healthKey]*healthRec{},
		preferred: map[prefKey]netip.Addr{},
		now:       time.Now,
	}
}

// ObserveRRset records genuine upstream-resolved IPs for (domain, qtype) strictly bounded
// by their real upstream TTL (never extended or inflated).
func (r *Registry) ObserveRRset(domain string, qtype uint16, ips []netip.Addr, upstreamTTL uint32) {
	if upstreamTTL == 0 || len(ips) == 0 {
		return
	}
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	now := r.now()
	exp := now.Add(time.Duration(upstreamTTL) * time.Second)
	k := rrsetKey{domain: domain, qtype: qtype}

	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.rrsets) >= maxRRsetDomains && r.rrsets[k] == nil {
		r.pruneRRsetsLocked(now)
	}
	m := r.rrsets[k]
	if m == nil {
		m = map[netip.Addr]rrsetRecord{}
		r.rrsets[k] = m
	}
	for _, ip := range ips {
		ip = ip.Unmap()
		if !IsPublicDest(ip) {
			continue
		}
		m[ip] = rrsetRecord{
			ip:          ip,
			upstreamTTL: upstreamTTL,
			observedAt:  now,
			expiresAt:   exp,
		}
	}
}

func (r *Registry) pruneRRsetsLocked(now time.Time) {
	for k, m := range r.rrsets {
		for ip, rec := range m {
			if !rec.expiresAt.After(now) {
				delete(m, ip)
			}
		}
		if len(m) == 0 {
			delete(r.rrsets, k)
		}
	}
}

type ValidCandidate struct {
	IP           netip.Addr
	RemainingTTL uint32
	Health       *HealthEntry // nil if no fresh client-network evidence
}

// ValidCandidates returns ONLY non-expired genuine RRset IPs of (domain, qtype),
// annotated with any fresh (non-expired) client-network health evidence.
func (r *Registry) ValidCandidates(networkProfile, domain string, qtype uint16) []ValidCandidate {
	domain = strings.TrimSuffix(strings.ToLower(domain), ".")
	networkProfile = strings.ToLower(strings.TrimSpace(networkProfile))
	now := r.now()
	k := rrsetKey{domain: domain, qtype: qtype}

	r.mu.RLock()
	defer r.mu.RUnlock()
	m := r.rrsets[k]
	if len(m) == 0 {
		return nil
	}
	out := make([]ValidCandidate, 0, len(m))
	for _, rec := range m {
		left := rec.expiresAt.Sub(now)
		if left <= 0 {
			continue
		}
		remTTL := uint32(left.Seconds())
		if remTTL == 0 {
			remTTL = 1
		}
		if remTTL > rec.upstreamTTL {
			remTTL = rec.upstreamTTL
		}
		vc := ValidCandidate{IP: rec.ip, RemainingTTL: remTTL}
		if hr := r.health[healthKey{networkProfile: networkProfile, domain: domain, ip: rec.ip}]; hr != nil && hr.expiresAt.After(now) {
			cp := hr.entry
			vc.Health = &cp
		}
		out = append(out, vc)
	}
	return out
}

// IngestSample records a validated client-network probe sample with EWMA smoothing,
// hysteresis, and strict time-bounded expiry (evidenceTTL).
func (r *Registry) IngestSample(s ProbeSample, ip netip.Addr, p Profile) HealthEntry {
	now := r.now()
	obs := now
	if s.ObservedAt > 0 {
		t := time.Unix(s.ObservedAt, 0)
		// Reject future timestamps beyond 60s skew; keep past timestamps for expiry check.
		if t.Before(now.Add(60 * time.Second)) {
			obs = t
		}
	}
	p = p.Normalize()
	exp := obs.Add(time.Duration(p.EvidenceTTL) * time.Second)

	k := healthKey{networkProfile: s.NetworkProfile, domain: s.Domain, ip: ip}

	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.health) >= maxHealthItems && r.health[k] == nil {
		for hk, hr := range r.health {
			if !hr.expiresAt.After(now) {
				delete(r.health, hk)
			}
		}
	}
	prev := r.health[k]

	// Determine raw pass/fail from real transfer quality (connect + throughput + stall%).
	sampleOK := s.ConnectOK && s.HTTPStatus == 206 && s.RangeVerified && s.ErrReason == "" && s.SampleBytes >= 64*1024 && s.SampleBytes == s.RequestedBytes && s.TransferMS > 0 && s.StallPct <= p.MaxStallPct && s.ThroughputMbps >= p.MinThroughputMbps

	var consecOK, consecFail int
	tp := s.ThroughputMbps
	stall := s.StallPct
	cms := s.ConnectMS
	if prev != nil && prev.expiresAt.After(now) {
		if sampleOK {
			consecOK = prev.entry.ConsecOK + 1
			consecFail = 0
		} else {
			consecFail = prev.entry.ConsecFail + 1
			consecOK = 0
		}
		// EWMA blend (60% new, 40% previous) when previous had valid measurements.
		if prev.entry.SampleBytes > 0 && s.SampleBytes > 0 {
			tp = 0.6*s.ThroughputMbps + 0.4*prev.entry.ThroughputMbps
			stall = 0.6*s.StallPct + 0.4*prev.entry.StallPct
		}
		if prev.entry.ConnectOK && s.ConnectOK && prev.entry.ConnectMS > 0 && s.ConnectMS > 0 {
			cms = (s.ConnectMS*6 + prev.entry.ConnectMS*4) / 10
		}
	} else {
		if sampleOK {
			consecOK = 1
		} else {
			consecFail = 1
		}
	}

	// State machine: hard transport failure (connect_ok=false) or severe stall immediately
	// marks UNHEALTHY; degraded metrics require hysteresis or recovery confirmation.
	var state HealthState
	switch {
	case !s.ConnectOK || (s.RangeVerified && s.ErrReason != ""):
		state = HealthUnhealthy
	case s.StallPct > p.MaxStallPct*2 || (s.SampleBytes > 0 && s.ThroughputMbps < p.MinThroughputMbps/4):
		state = HealthUnhealthy
	case !sampleOK:
		if consecFail >= 2 {
			state = HealthUnhealthy
		} else {
			state = HealthDegraded
		}
	default:
		if prev != nil && prev.entry.State == HealthUnhealthy && consecOK < 2 {
			state = HealthDegraded // require 2 consecutive good samples to recover from UNHEALTHY
		} else {
			state = HealthHealthy
		}
	}

	e := HealthEntry{
		NetworkProfile: s.NetworkProfile,
		Domain:         s.Domain,
		IP:             ip.String(),
		Vantage:        s.Vantage,
		Port:           s.Port,
		Proto:          s.Proto,
		State:          state,
		ConnectOK:      s.ConnectOK,
		ConnectMS:      cms,
		ThroughputMbps: tp,
		StallPct:       stall,
		SampleBytes:    s.SampleBytes,
		ErrReason:      s.ErrReason,
		ConsecOK:       consecOK,
		ConsecFail:     consecFail,
		ObservedAt:     obs.Unix(),
		ExpiresAt:      exp.Unix(),
	}
	r.health[k] = &healthRec{entry: e, expiresAt: exp}
	return e
}

func (r *Registry) Preferred(networkProfile, domain string, qtype uint16) (netip.Addr, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	ip, ok := r.preferred[prefKey{networkProfile: networkProfile, domain: domain, qtype: qtype}]
	return ip, ok
}

func (r *Registry) SetPreferred(networkProfile, domain string, qtype uint16, ip netip.Addr) {
	r.mu.Lock()
	r.preferred[prefKey{networkProfile: networkProfile, domain: domain, qtype: qtype}] = ip
	r.mu.Unlock()
}

func (r *Registry) RecordDecision(d Decision) {
	r.mu.Lock()
	r.decisions = append(r.decisions, d)
	if len(r.decisions) > maxDecisions {
		r.decisions = r.decisions[len(r.decisions)-maxDecisions:]
	}
	r.mu.Unlock()
}

// Snapshot returns fresh health entries and recent decisions for GET /api/v1/cdn/health.
func (r *Registry) Snapshot() (entries []HealthEntry, decisions []Decision) {
	now := r.now()
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, hr := range r.health {
		if hr.expiresAt.After(now) {
			entries = append(entries, hr.entry)
		}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].NetworkProfile != entries[j].NetworkProfile {
			return entries[i].NetworkProfile < entries[j].NetworkProfile
		}
		if entries[i].Domain != entries[j].Domain {
			return entries[i].Domain < entries[j].Domain
		}
		return entries[i].IP < entries[j].IP
	})
	decisions = append([]Decision(nil), r.decisions...)
	return entries, decisions
}

// ClearProfile removes transient health/preferred records for a profile on rollback/reset.
func (r *Registry) ClearProfile(networkProfile string) {
	networkProfile = strings.ToLower(strings.TrimSpace(networkProfile))
	r.mu.Lock()
	defer r.mu.Unlock()
	for k := range r.health {
		if networkProfile == "" || k.networkProfile == networkProfile {
			delete(r.health, k)
		}
	}
	for k := range r.preferred {
		if networkProfile == "" || k.networkProfile == networkProfile {
			delete(r.preferred, k)
		}
	}
}

func (v ValidCandidate) String() string {
	return fmt.Sprintf("%s(ttl=%d)", v.IP, v.RemainingTTL)
}
