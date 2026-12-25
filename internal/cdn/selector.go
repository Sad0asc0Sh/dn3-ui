package cdn

import (
	"context"
	"net/netip"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/resolver"
)

// SelectorStats reports privacy-safe counters for Direct CDN operations.
type SelectorStats struct {
	ActiveServed      int64 `json:"active_served"`
	ShadowEvaluated   int64 `json:"shadow_evaluated"`
	FallbackDirect    int64 `json:"fallback_direct"`
	DNSSECPassthrough int64 `json:"dnssec_passthrough"`
	UnhealthyAvoided  int64 `json:"unhealthy_avoided"`
	ProbesIngested    int64 `json:"probes_ingested"`
	ProbesRejected    int64 `json:"probes_rejected"`
}

// Selector chooses client-network-reachable IPs strictly from legitimate non-expired RRsets
// of the exact queried domain, with zero download proxying and full DNSSEC integrity.
type Selector struct {
	reg   *Registry
	cfg   atomic.Pointer[Config]
	epoch atomic.Uint64
	now   func() time.Time

	activeServed      atomic.Int64
	shadowEvaluated   atomic.Int64
	fallbackDirect    atomic.Int64
	dnssecPassthrough atomic.Int64
	unhealthyAvoided  atomic.Int64
	probesIngested    atomic.Int64
	probesRejected    atomic.Int64
}

func NewSelector(cfg Config) *Selector {
	s := &Selector{reg: NewRegistry(), now: time.Now}
	s.epoch.Store(1)
	s.UpdateConfig(cfg)
	return s
}

func (s *Selector) Registry() *Registry { return s.reg }

// UpdateConfig replaces the CDN profile configuration atomically and bumps the policy epoch.
func (s *Selector) UpdateConfig(cfg Config) {
	norm := Config{Profiles: make(map[string]Profile, len(cfg.Profiles))}
	for k, p := range cfg.Profiles {
		if p.Name == "" {
			p.Name = k
		}
		p = p.Normalize()
		if p.Name != "" {
			norm.Profiles[p.Name] = p
		}
	}
	s.cfg.Store(&norm)
	s.epoch.Add(1)
}

func (s *Selector) Config() Config {
	if c := s.cfg.Load(); c != nil {
		return *c
	}
	return Config{Profiles: map[string]Profile{}}
}

func (s *Selector) Profile(name string) (Profile, bool) {
	c := s.cfg.Load()
	if c == nil {
		return Profile{}, false
	}
	p, ok := c.Profiles[strings.ToLower(strings.TrimSpace(name))]
	return p, ok
}

// IngestProbe validates and stores a client-network probe sample (rejects Germany/proxy vantage).
func (s *Selector) IngestProbe(sample ProbeSample) (HealthEntry, error) {
	ip, err := sample.Validate()
	if err != nil {
		s.probesRejected.Add(1)
		return HealthEntry{}, err
	}
	// Match profile settings by network_profile for thresholds/TTL.
	prof := Profile{NetworkProfile: sample.NetworkProfile}.Normalize()
	if c := s.cfg.Load(); c != nil {
		for _, p := range c.Profiles {
			if p.NetworkProfile == sample.NetworkProfile {
				prof = p
				break
			}
		}
	}
	entry := s.reg.IngestSample(sample, ip, prof)
	s.probesIngested.Add(1)
	return entry, nil
}

// HealthReport returns current stats, fresh health entries, and recent shadow/active decisions.
func (s *Selector) HealthReport() map[string]any {
	entries, decisions := s.reg.Snapshot()
	return map[string]any{
		"stats": SelectorStats{
			ActiveServed:      s.activeServed.Load(),
			ShadowEvaluated:   s.shadowEvaluated.Load(),
			FallbackDirect:    s.fallbackDirect.Load(),
			DNSSECPassthrough: s.dnssecPassthrough.Load(),
			UnhealthyAvoided:  s.unhealthyAvoided.Load(),
			ProbesIngested:    s.probesIngested.Load(),
			ProbesRejected:    s.probesRejected.Load(),
		},
		"profiles":  s.Config().Profiles,
		"health":    entries,
		"decisions": decisions,
	}
}

func isDNSSECSigned(m *dns.Msg) bool {
	if m == nil {
		return false
	}
	if m.AuthenticatedData {
		return true
	}
	for _, sec := range [][]dns.RR{m.Answer, m.Ns} {
		for _, rr := range sec {
			switch rr.Header().Rrtype {
			case dns.TypeRRSIG, dns.TypeNSEC, dns.TypeNSEC3:
				return true
			}
		}
	}
	return false
}

func queryWantsDNSSEC(q *dns.Msg) bool {
	if o := q.IsEdns0(); o != nil {
		return o.Do()
	}
	return false
}

func extractAnswerIPs(m *dns.Msg, qtype uint16) (ips []netip.Addr, minTTL uint32, owner string, cnames []dns.RR) {
	if m == nil {
		return nil, 0, "", nil
	}
	if len(m.Question) > 0 {
		owner = m.Question[0].Name
	}
	foundTTL := false
	for _, rr := range m.Answer {
		switch a := rr.(type) {
		case *dns.CNAME:
			cnames = append(cnames, dns.Copy(a))
			owner = a.Target
		case *dns.A:
			if qtype != dns.TypeA {
				continue
			}
			if ip, ok := netip.AddrFromSlice(a.A.To4()); ok && IsPublicDest(ip) {
				ips = append(ips, ip)
				owner = a.Hdr.Name
				if !foundTTL || a.Hdr.Ttl < minTTL {
					minTTL = a.Hdr.Ttl
					foundTTL = true
				}
			}
		case *dns.AAAA:
			if qtype != dns.TypeAAAA {
				continue
			}
			if ip, ok := netip.AddrFromSlice(a.AAAA); ok && IsPublicDest(ip) {
				ips = append(ips, ip)
				owner = a.Hdr.Name
				if !foundTTL || a.Hdr.Ttl < minTTL {
					minTTL = a.Hdr.Ttl
					foundTTL = true
				}
			}
		}
	}
	return ips, minTTL, owner, cnames
}

// Resolve evaluates a Direct CDN query.
// Guarantees:
//   - Only legitimate non-expired RRset IPs of the exact domain are considered.
//   - Never inflates TTL above real upstream TTL.
//   - Never tampers with DNSSEC-signed RRsets (passes through intact).
//   - Never strips AAAA/HTTPS/SVCB unless explicitly opted-in on non-DO queries.
//   - Never proxies downloads; on insufficient evidence falls back cleanly to normal direct DNS.
func (s *Selector) Resolve(ctx context.Context, res *resolver.Resolver, profileName string, q *dns.Msg) (reply *dns.Msg, handled bool, cached bool, dec Decision) {
	if res == nil || q == nil || len(q.Question) != 1 {
		return nil, false, false, dec
	}
	prof, ok := s.Profile(profileName)
	if !ok || prof.RolloutMode == RolloutOff {
		return nil, false, false, dec
	}
	qq := q.Question[0]
	domain := strings.TrimSuffix(strings.ToLower(qq.Name), ".")
	dec = Decision{
		TS:      s.now().UnixMilli(),
		Profile: prof.Name,
		Mode:    prof.RolloutMode,
		Domain:  domain,
		QType:   qq.Qtype,
	}

	// AAAA and HTTPS/SVCB are preserved by default; suppression is strictly opt-in AND
	// forbidden when the client requests DNSSEC (DO=1).
	if qq.Qtype == dns.TypeAAAA {
		if prof.RolloutMode == RolloutActive && prof.SuppressAAAA && !queryWantsDNSSEC(q) {
			m := new(dns.Msg)
			m.SetReply(q)
			m.RecursionAvailable = true
			dec.Reason = "opt_in_suppress_aaaa"
			s.reg.RecordDecision(dec)
			return m, true, false, dec
		}
		return nil, false, false, dec
	}
	if qq.Qtype == dns.TypeHTTPS || qq.Qtype == dns.TypeSVCB {
		if prof.RolloutMode == RolloutActive && prof.SuppressHTTPSSVCB && !queryWantsDNSSEC(q) {
			m := new(dns.Msg)
			m.SetReply(q)
			m.RecursionAvailable = true
			dec.Reason = "opt_in_suppress_https_svcb"
			s.reg.RecordDecision(dec)
			return m, true, false, dec
		}
		return nil, false, false, dec
	}
	if qq.Qtype != dns.TypeA {
		return nil, false, false, dec
	}

	// Resolve via SafeCache PartDirectCDN (Serve-Stale is hard-forbidden on PartDirectCDN).
	exRes, err := res.ExchangeScoped(ctx, q, resolver.ExchangeOptions{
		Partition:      resolver.PartDirectCDN,
		NetworkProfile: prof.NetworkProfile,
		PolicyEpoch:    s.epoch.Load(),
		MaxTTLOverride: prof.MaxTTL,
		DisallowStale:  true,
	})
	if err != nil || exRes.Msg == nil {
		return nil, false, false, dec
	}
	upMsg := exRes.Msg
	isCached := exRes.State == resolver.StateHit || exRes.State == resolver.StateNegHit

	// Hard DNSSEC invariant: NEVER mutate or rewrite a DNSSEC-signed/validated RRset.
	if isDNSSECSigned(upMsg) {
		s.dnssecPassthrough.Add(1)
		dec.DNSSECPassthrough = true
		dec.FallbackDirect = true
		dec.Reason = "dnssec_passthrough"
		s.reg.RecordDecision(dec)
		return upMsg, true, isCached, dec
	}

	upIPs, upTTL, ownerName, cnames := extractAnswerIPs(upMsg, qq.Qtype)
	for _, ip := range upIPs {
		dec.UpstreamIPs = append(dec.UpstreamIPs, ip.String())
	}
	if len(upIPs) == 0 || upTTL == 0 {
		s.fallbackDirect.Add(1)
		dec.FallbackDirect = true
		dec.Reason = "no_public_a_record"
		s.reg.RecordDecision(dec)
		return upMsg, true, isCached, dec
	}

	// Record genuine RRset IPs strictly bounded by their real upstream TTL.
	s.reg.ObserveRRset(domain, qq.Qtype, upIPs, upTTL)

	// Gather ALL currently valid (non-expired) genuine RRset IPs for this exact domain.
	cands := s.reg.ValidCandidates(prof.NetworkProfile, domain, qq.Qtype)

	// If every IP in the current response is marked UNHEALTHY from client-network probes,
	// also query any remaining trusted upstreams for fresh legitimate RRset IPs of THIS exact domain.
	if allIPsUnhealthy(upIPs, cands) {
		if extra := res.ProbeAlternateUpstreams(ctx, q); len(extra) > 0 {
			for _, em := range extra {
				if isDNSSECSigned(em) {
					continue
				}
				eIPs, eTTL, _, _ := extractAnswerIPs(em, qq.Qtype)
				if len(eIPs) > 0 && eTTL > 0 {
					s.reg.ObserveRRset(domain, qq.Qtype, eIPs, eTTL)
				}
			}
			cands = s.reg.ValidCandidates(prof.NetworkProfile, domain, qq.Qtype)
		}
	}

	// Classify candidates using fresh client-network health evidence.
	var healthy, unknown, degraded, unhealthy []ValidCandidate
	for _, c := range cands {
		if c.Health == nil {
			unknown = append(unknown, c)
			continue
		}
		switch c.Health.State {
		case HealthHealthy:
			healthy = append(healthy, c)
		case HealthDegraded:
			degraded = append(degraded, c)
		case HealthUnhealthy:
			unhealthy = append(unhealthy, c)
			dec.AvoidedUnhealthy = append(dec.AvoidedUnhealthy, c.IP.String())
		default:
			unknown = append(unknown, c)
		}
	}

	// Sort healthy candidates by highest real throughput, then lowest stall%, then lowest connect ms.
	sort.Slice(healthy, func(i, j int) bool {
		hi, hj := healthy[i].Health, healthy[j].Health
		if hi.ThroughputMbps != hj.ThroughputMbps {
			return hi.ThroughputMbps > hj.ThroughputMbps
		}
		if hi.StallPct != hj.StallPct {
			return hi.StallPct < hj.StallPct
		}
		if hi.ConnectMS != hj.ConnectMS {
			return hi.ConnectMS < hj.ConnectMS
		}
		return healthy[i].IP.Less(healthy[j].IP)
	})

	// Hysteresis: keep currently preferred healthy IP unless the best rival improves throughput by >=20%.
	if len(healthy) > 1 {
		if prefIP, hasPref := s.reg.Preferred(prof.NetworkProfile, domain, qq.Qtype); hasPref {
			for i := 1; i < len(healthy); i++ {
				if healthy[i].IP == prefIP {
					bestTP := healthy[0].Health.ThroughputMbps
					prefTP := healthy[i].Health.ThroughputMbps
					if prefTP > 0 && bestTP < prefTP*1.20 {
						healthy[0], healthy[i] = healthy[i], healthy[0]
					}
					break
				}
			}
		}
	}

	var chosen []ValidCandidate
	switch {
	case len(healthy) > 0:
		n := prof.MaxAnswers
		if n > len(healthy) {
			n = len(healthy)
		}
		chosen = healthy[:n]
		dec.ThroughputMbps = chosen[0].Health.ThroughputMbps
		dec.StallPct = chosen[0].Health.StallPct
		dec.Reason = "client_network_healthy_rrset"
	case allIPsUnhealthy(upIPs, cands) && len(unknown) > 0:
		// Upstream returned a known-unhealthy IP (e.g. 92.223.97.79), while another genuine
		// non-expired RRset IP of the exact same domain has no negative evidence.
		n := prof.MaxAnswers
		if n > len(unknown) {
			n = len(unknown)
		}
		chosen = unknown[:n]
		dec.Reason = "avoid_unhealthy_pick_alternate_rrset"
	default:
		// Insufficient positive evidence (or all known RRset IPs unhealthy):
		// clean fallback to normal direct DNS answer (NEVER tunnel to L7!).
		s.fallbackDirect.Add(1)
		dec.FallbackDirect = true
		if len(unhealthy) > 0 && len(healthy) == 0 && len(unknown) == 0 {
			dec.Reason = "all_candidates_unhealthy_fallback_direct"
		} else {
			dec.Reason = "no_client_evidence_fallback_direct"
		}
		s.reg.RecordDecision(dec)
		return upMsg, true, isCached, dec
	}

	for _, c := range chosen {
		dec.SelectedIPs = append(dec.SelectedIPs, c.IP.String())
	}
	if len(dec.AvoidedUnhealthy) > 0 && !containsIP(upIPs, chosen[0].IP) {
		s.unhealthyAvoided.Add(1)
	}
	s.reg.SetPreferred(prof.NetworkProfile, domain, qq.Qtype, chosen[0].IP)

	// Cap TTL strictly downward: NEVER inflate above real upstream TTL.
	finalTTL := chosen[0].RemainingTTL
	if prof.MaxTTL > 0 && finalTTL > prof.MaxTTL {
		finalTTL = prof.MaxTTL
	}
	if finalTTL == 0 {
		finalTTL = 1
	}
	dec.TTL = finalTTL

	if prof.RolloutMode == RolloutShadow {
		s.shadowEvaluated.Add(1)
		dec.FallbackDirect = true // shadow observes without altering client answer
		s.reg.RecordDecision(dec)
		return upMsg, true, isCached, dec
	}

	// Active mode: construct clean RFC-compliant direct reply preserving any CNAME chain
	// and substituting ONLY the chosen genuine RRset IP(s) with TTL <= upstreamTTL.
	out := new(dns.Msg)
	out.SetReply(q)
	out.RecursionAvailable = true
	for _, cn := range cnames {
		h := cn.Header()
		if h.Ttl > finalTTL {
			h.Ttl = finalTTL
		}
		out.Answer = append(out.Answer, cn)
	}
	if ownerName == "" {
		ownerName = qq.Name
	}
	for _, c := range chosen {
		cTTL := c.RemainingTTL
		if cTTL > finalTTL {
			cTTL = finalTTL
		}
		if cTTL == 0 {
			cTTL = 1
		}
		out.Answer = append(out.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: ownerName, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: cTTL},
			A:   c.IP.AsSlice(),
		})
	}
	s.activeServed.Add(1)
	s.reg.RecordDecision(dec)
	return out, true, isCached, dec
}

func allIPsUnhealthy(ips []netip.Addr, cands []ValidCandidate) bool {
	if len(ips) == 0 {
		return false
	}
	stateByIP := make(map[netip.Addr]HealthState, len(cands))
	for _, c := range cands {
		if c.Health != nil {
			stateByIP[c.IP] = c.Health.State
		}
	}
	for _, ip := range ips {
		if stateByIP[ip] != HealthUnhealthy {
			return false
		}
	}
	return true
}

func containsIP(list []netip.Addr, target netip.Addr) bool {
	for _, ip := range list {
		if ip == target {
			return true
		}
	}
	return false
}
