package cdn

import "testing"

func TestProbeRejectsFalseHealthEvidence(t *testing.T) {
	sel := NewSelector(DefaultConfig())
	base := ProbeSample{NetworkProfile: "pilot-ir", Vantage: "client-ir", Domain: "assets1.xboxlive.com", IP: "199.232.210.172", Port: 80, Proto: "http", ConnectOK: true}
	for _, tc := range []struct {
		name   string
		adjust func(*ProbeSample)
	}{
		{"empty_tcp_only", func(s *ProbeSample) {}},
		{"http_403", func(s *ProbeSample) { s.HTTPStatus = 403; s.SampleBytes = 146; s.ThroughputMbps = 200 }},
		{"ignored_range", func(s *ProbeSample) { s.HTTPStatus = 200; s.SampleBytes = 524288; s.ThroughputMbps = 200 }},
		{"short_success", func(s *ProbeSample) {
			s.HTTPStatus = 206
			s.RangeVerified = true
			s.RequestedBytes = 524288
			s.SampleBytes = 146
			s.TransferMS = 100
			s.ThroughputMbps = 200
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := base
			tc.adjust(&s)
			if _, err := sel.IngestProbe(s); err == nil {
				t.Fatal("invalid sample was accepted")
			}
		})
	}
	good := base
	good.HTTPStatus, good.RangeVerified, good.RequestedBytes, good.SampleBytes, good.TransferMS, good.ThroughputMbps = 206, true, 524288, 524288, 100, 40
	entry, err := sel.IngestProbe(good)
	if err != nil || entry.State != HealthHealthy {
		t.Fatalf("valid sample: %v %v", entry, err)
	}
	bad := good
	bad.SampleBytes, bad.ThroughputMbps, bad.StallPct, bad.ErrReason = 0, 0, 100, "timeout"
	entry, err = sel.IngestProbe(bad)
	if err != nil || entry.State != HealthUnhealthy {
		t.Fatalf("verified stalled transfer: %v %v", entry, err)
	}
}
