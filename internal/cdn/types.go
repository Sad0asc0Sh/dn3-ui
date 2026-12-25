// Package cdn implements Phase 2 Direct CDN selection: choosing client-network-reachable
// edge IPs exclusively from legitimate, non-expired RRsets of the exact queried domain,
// without proxying download traffic, inflating TTLs, or tampering with DNSSEC.
package cdn

import (
	"errors"
	"net/netip"
	"strings"
)

// RolloutMode controls safe progression from shadow observation to active pilot.
const (
	RolloutOff    = "off"
	RolloutShadow = "shadow"
	RolloutActive = "active"
)

// HealthState classifies an edge IP from the client network's vantage point.
type HealthState string

const (
	HealthUnknown   HealthState = "unknown"
	HealthHealthy   HealthState = "healthy"
	HealthDegraded  HealthState = "degraded"
	HealthUnhealthy HealthState = "unhealthy"
)

// Profile configures Direct CDN behavior for a group (e.g. "xbox-pilot").
// By design:
//   - No static/manual IP overrides or L7 tunnel auto-fallback exist.
//   - SuppressAAAA and SuppressHTTPSSVCB default to false.
//   - MaxTTL only clamps downward and NEVER inflates real upstream TTLs.
type Profile struct {
	Name              string   `json:"name"`
	NetworkProfile    string   `json:"network_profile"`
	RolloutMode       string   `json:"rollout_mode"`        // "off", "shadow", "active"
	Domains           []string `json:"domains,omitempty"`   // informational/documented exact domains
	MaxTTL            uint32   `json:"max_ttl"`             // downward ceiling only (default 60s)
	EvidenceTTL       int      `json:"evidence_ttl"`        // seconds before probe evidence expires (default 600s, max 3600s)
	MinThroughputMbps float64  `json:"min_throughput_mbps"` // real transfer floor (default 2.0 Mbps)
	MaxStallPct       float64  `json:"max_stall_pct"`       // stall ceiling (default 20%)
	MaxAnswers        int      `json:"max_answers"`         // 1..4 (default 1)
	SuppressAAAA      bool     `json:"suppress_aaaa"`       // default false; opt-in only, never on DNSSEC DO=1
	SuppressHTTPSSVCB bool     `json:"suppress_https_svcb"` // default false; opt-in only, never on DNSSEC DO=1
}

// Normalize clamps Profile fields to safe defaults.
func (p Profile) Normalize() Profile {
	p.Name = strings.ToLower(strings.TrimSpace(p.Name))
	p.NetworkProfile = strings.ToLower(strings.TrimSpace(p.NetworkProfile))
	if p.NetworkProfile == "" {
		p.NetworkProfile = "default"
	}
	switch strings.ToLower(strings.TrimSpace(p.RolloutMode)) {
	case RolloutShadow:
		p.RolloutMode = RolloutShadow
	case RolloutActive:
		p.RolloutMode = RolloutActive
	default:
		p.RolloutMode = RolloutOff
	}
	if p.MaxTTL == 0 || p.MaxTTL > 300 {
		p.MaxTTL = 60
	}
	if p.EvidenceTTL <= 0 || p.EvidenceTTL > 3600 {
		p.EvidenceTTL = 600
	}
	if p.MinThroughputMbps <= 0 {
		p.MinThroughputMbps = 2.0
	}
	if p.MaxStallPct <= 0 || p.MaxStallPct > 100 {
		p.MaxStallPct = 20.0
	}
	if p.MaxAnswers <= 0 {
		p.MaxAnswers = 1
	}
	if p.MaxAnswers > 4 {
		p.MaxAnswers = 4
	}
	return p
}

// Config is stored in Settings > CDN ("cdn" section).
type Config struct {
	Profiles map[string]Profile `json:"profiles"`
}

// DefaultConfig returns a safe disabled/off configuration containing the documented Xbox
// Direct CDN pilot template ready to be switched to shadow/active in staging.
func DefaultConfig() Config {
	return Config{
		Profiles: map[string]Profile{
			"xbox-pilot": {
				Name:           "xbox-pilot",
				NetworkProfile: "pilot-ir",
				RolloutMode:    RolloutOff,
				Domains: []string{
					"tlu.dl.delivery.mp.microsoft.com",
					"1d.tlu.dl.delivery.mp.microsoft.com",
					"assets1.xboxlive.com",
					"msedge.b.tlu.dl.delivery.mp.microsoft.com",
				},
				MaxTTL:            60,
				EvidenceTTL:       600,
				MinThroughputMbps: 2.0,
				MaxStallPct:       20.0,
				MaxAnswers:        1,
				SuppressAAAA:      false,
				SuppressHTTPSSVCB: false,
			},
		},
	}
}

// ProbeSample is a privacy-safe technical measurement reported from the client network.
type ProbeSample struct {
	NetworkProfile string  `json:"network_profile"`
	Vantage        string  `json:"vantage"` // must identify client-network vantage, never Germany/proxy egress
	Domain         string  `json:"domain"`
	IP             string  `json:"ip"`
	Port           int     `json:"port"`
	Proto          string  `json:"proto"` // "http" or "https"
	ConnectOK      bool    `json:"connect_ok"`
	ConnectMS      int     `json:"connect_ms"`
	ThroughputMbps float64 `json:"throughput_mbps"`
	StallPct       float64 `json:"stall_pct"`
	SampleBytes    int64   `json:"sample_bytes"`
	HTTPStatus     int     `json:"http_status,omitempty"`
	RangeVerified  bool    `json:"range_verified,omitempty"`
	RequestedBytes int64   `json:"requested_bytes,omitempty"`
	TransferMS     int64   `json:"transfer_ms,omitempty"`
	ErrReason      string  `json:"err_reason,omitempty"`
	ObservedAt     int64   `json:"observed_at,omitempty"` // unix seconds; 0 means now
}

// IsForeignEgressVantage rejects health samples collected from Germany or proxy egress nodes:
// Direct CDN health must be measured from the client network, not from the proxy server.
func IsForeignEgressVantage(vantage string) bool {
	v := strings.ToLower(strings.TrimSpace(vantage))
	if v == "" {
		return true
	}
	for _, bad := range []string{"germany", "panel-de", "panel-germany", "de-egress", "l7-egress", "proxy-egress", "foreign"} {
		if v == bad || strings.Contains(v, bad) {
			return true
		}
	}
	return false
}

// Validate checks a ProbeSample for structural, privacy, and vantage validity.
func (s *ProbeSample) Validate() (netip.Addr, error) {
	if IsForeignEgressVantage(s.Vantage) {
		return netip.Addr{}, errors.New("vantage must be a client-network probe, not Germany/proxy egress")
	}
	s.NetworkProfile = strings.ToLower(strings.TrimSpace(s.NetworkProfile))
	if s.NetworkProfile == "" {
		return netip.Addr{}, errors.New("network_profile is required")
	}
	s.Domain = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s.Domain)), ".")
	if s.Domain == "" || strings.ContainsAny(s.Domain, " /\\:@?") {
		return netip.Addr{}, errors.New("invalid domain name")
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(s.IP))
	if err != nil {
		return netip.Addr{}, errors.New("invalid candidate IP")
	}
	ip = ip.Unmap()
	if !IsPublicDest(ip) {
		return netip.Addr{}, errors.New("candidate IP must be a public unicast address")
	}
	if s.Port < 1 || s.Port > 65535 {
		return netip.Addr{}, errors.New("port must be between 1 and 65535")
	}
	s.Proto = strings.ToLower(strings.TrimSpace(s.Proto))
	if s.Proto == "" {
		if s.Port == 443 {
			s.Proto = "https"
		} else {
			s.Proto = "http"
		}
	}
	if s.Proto != "http" && s.Proto != "https" {
		return netip.Addr{}, errors.New("proto must be http or https")
	}
	// A TCP handshake or an HTTP error page is not evidence that an edge can
	// serve game data. Old success reports without verified range metadata are
	// intentionally rejected; genuine connection failures remain usable.
	if s.ConnectOK {
		if s.HTTPStatus != 206 || !s.RangeVerified || s.RequestedBytes < 64*1024 || s.RequestedBytes > 4*1024*1024 || s.TransferMS <= 0 || s.SampleBytes < 0 || s.SampleBytes > s.RequestedBytes {
			return netip.Addr{}, errors.New("probe requires a verified HTTP 206 binary range and bounded sample")
		}
		if s.ErrReason == "" && (s.SampleBytes != s.RequestedBytes || s.ThroughputMbps <= 0) {
			return netip.Addr{}, errors.New("successful probe requires a complete nonempty transfer")
		}
		if s.ErrReason != "" && s.ErrReason != "timeout" && s.ErrReason != "reset" && s.ErrReason != "io_err" {
			return netip.Addr{}, errors.New("invalid transfer failure evidence")
		}
	} else if s.SampleBytes != 0 || s.HTTPStatus != 0 || s.RangeVerified {
		return netip.Addr{}, errors.New("invalid connection failure evidence")
	}
	if s.StallPct < 0 {
		s.StallPct = 0
	}
	if s.StallPct > 100 {
		s.StallPct = 100
	}
	if s.ThroughputMbps < 0 {
		s.ThroughputMbps = 0
	}
	return ip, nil
}

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// IsPublicDest returns true only for routable global unicast addresses.
func IsPublicDest(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsValid() || !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() {
		return false
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(a) {
			return false
		}
	}
	return true
}

// Decision records a privacy-safe Direct CDN evaluation (used for shadow audits and health API).
type Decision struct {
	TS                int64    `json:"ts"`
	Profile           string   `json:"profile"`
	Mode              string   `json:"mode"`
	Domain            string   `json:"domain"`
	QType             uint16   `json:"qtype"`
	UpstreamIPs       []string `json:"upstream_ips"`
	SelectedIPs       []string `json:"selected_ips,omitempty"`
	AvoidedUnhealthy  []string `json:"avoided_unhealthy,omitempty"`
	FallbackDirect    bool     `json:"fallback_direct"`
	DNSSECPassthrough bool     `json:"dnssec_passthrough,omitempty"`
	ThroughputMbps    float64  `json:"throughput_mbps,omitempty"`
	StallPct          float64  `json:"stall_pct,omitempty"`
	TTL               uint32   `json:"ttl,omitempty"`
	Reason            string   `json:"reason"`
}
