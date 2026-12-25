// Command cdn-probe runs inside the CLIENT network (never on the foreign Germany proxy server)
// to measure real CDN edge reachability, download throughput (Mbps), and stall-time percentage
// for legitimate DNS-resolved IPs, and optionally posts privacy-safe samples to DNS-UI.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/cdn"
)

func main() {
	var (
		panelURL   = flag.String("panel", "", "DNS-UI API base URL (e.g. https://panel.example:2053/path/api/v1)")
		token      = flag.String("token", os.Getenv("DNS_UI_API_TOKEN"), "Bearer API token (or set DNS_UI_API_TOKEN)")
		netProfile = flag.String("profile", "pilot-ir", "network_profile name")
		vantage    = flag.String("vantage", "client-ir-isp", "client-network vantage identifier (must not be Germany/proxy)")
		domainsCSV = flag.String("domains", "tlu.dl.delivery.mp.microsoft.com,1d.tlu.dl.delivery.mp.microsoft.com,assets1.xboxlive.com", "comma-separated exact target domains")
		probePath  = flag.String("path", "/", "HTTP path for bounded sample read (optional; keep non-private)")
		port       = flag.Int("port", 80, "target port (80 for HTTP Delivery Optimization, 443 for HTTPS)")
		proto      = flag.String("proto", "http", "protocol: http or https")
		sampleKB   = flag.Int("sample-kb", 512, "max kilobytes to read per candidate during throughput/stall check")
		timeoutSec = flag.Int("timeout", 6, "per-candidate probe timeout in seconds")
		stallMbps  = flag.Float64("stall-mbps", 0.5, "per-slice Mbps threshold below which an interval counts as stalled")
		dryRun     = flag.Bool("dry-run", false, "print JSON report to stdout without posting to panel")
	)
	flag.Parse()

	if cdn.IsForeignEgressVantage(*vantage) {
		fmt.Fprintf(os.Stderr, "error: vantage %q is rejected; run cdn-probe inside the client network\n", *vantage)
		os.Exit(2)
	}

	var samples []cdn.ProbeSample
	for _, raw := range strings.Split(*domainsCSV, ",") {
		domain := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
		if domain == "" {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		addrs, err := net.DefaultResolver.LookupIPAddr(ctx, domain)
		cancel()
		if err != nil {
			fmt.Fprintf(os.Stderr, "resolve %s: %v\n", domain, err)
			continue
		}
		seen := map[netip.Addr]bool{}
		for _, a := range addrs {
			ip, ok := netip.AddrFromSlice(a.IP)
			if !ok {
				continue
			}
			ip = ip.Unmap()
			if !ip.Is4() || !cdn.IsPublicDest(ip) || seen[ip] {
				continue
			}
			seen[ip] = true
			s := probeCandidate(domain, ip, *port, *proto, *probePath, *sampleKB*1024, time.Duration(*timeoutSec)*time.Second, *stallMbps)
			s.NetworkProfile = *netProfile
			s.Vantage = *vantage
			s.ObservedAt = time.Now().Unix()
			samples = append(samples, s)
		}
	}

	payload := map[string]any{"samples": samples}
	out, _ := json.MarshalIndent(payload, "", "  ")
	if *dryRun || *panelURL == "" {
		fmt.Println(string(out))
		return
	}
	req, err := http.NewRequest(http.MethodPost, strings.TrimSuffix(*panelURL, "/")+"/cdn/probes/report", bytes.NewReader(out))
	if err != nil {
		fmt.Fprintf(os.Stderr, "request: %v\n", err)
		os.Exit(1)
	}
	req.Header.Set("Content-Type", "application/json")
	if *token != "" {
		req.Header.Set("Authorization", "Bearer "+*token)
	}
	hc := &http.Client{Timeout: 15 * time.Second}
	resp, err := hc.Do(req)
	if err != nil {
		fmt.Fprintf(os.Stderr, "post report: %v\n", err)
		os.Exit(1)
	}
	defer resp.Body.Close()
	rb, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != 200 {
		fmt.Fprintf(os.Stderr, "panel returned %s: %s\n", resp.Status, strings.TrimSpace(string(rb)))
		os.Exit(1)
	}
	fmt.Println(string(rb))
}

func probeCandidate(domain string, ip netip.Addr, port int, proto, path string, maxBytes int, timeout time.Duration, stallThresholdMbps float64) cdn.ProbeSample {
	s := cdn.ProbeSample{Domain: domain, IP: ip.String(), Port: port, Proto: proto}
	addr := netip.AddrPortFrom(ip, uint16(port)).String()

	// 1. TCP connect measurement.
	t0 := time.Now()
	dialer := &net.Dialer{Timeout: min(timeout/2, 3*time.Second)}
	conn, err := dialer.Dial("tcp", addr)
	if err != nil {
		s.ConnectOK = false
		s.StallPct = 100
		s.ErrReason = classifyErr(err)
		return s
	}
	s.ConnectOK = true
	s.ConnectMS = int(time.Since(t0).Milliseconds())
	conn.Close()

	// 2. Bounded real HTTP/HTTPS ranged sample transfer measuring throughput & stall%.
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", addr)
		},
		TLSClientConfig: &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS12},
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr, Timeout: timeout}

	scheme := "http"
	if proto == "https" {
		scheme = "https"
	}
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s://%s%s", scheme, domain, path), nil)
	if err != nil {
		s.ErrReason = "bad_request"
		return s
	}
	if maxBytes > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", maxBytes-1))
	}
	start := time.Now()
	resp, err := hc.Do(req)
	if err != nil {
		s.StallPct = 100
		s.ErrReason = classifyErr(err)
		return s
	}
	defer resp.Body.Close()

	// Sample throughput in 500ms slices to detect stalls (like 0.01-0.12 Mbps Xbox stalls).
	buf := make([]byte, 32*1024)
	var totalBytes int64
	var sliceBytes int64
	var slices, stalled int
	sliceStart := time.Now()
	for totalBytes < int64(maxBytes) {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			totalBytes += int64(n)
			sliceBytes += int64(n)
		}
		if elapsed := time.Since(sliceStart); elapsed >= 500*time.Millisecond {
			slices++
			mbps := float64(sliceBytes*8) / elapsed.Seconds() / 1e6
			if mbps < stallThresholdMbps {
				stalled++
			}
			sliceBytes = 0
			sliceStart = time.Now()
		}
		if rerr != nil {
			if rerr != io.EOF {
				s.ErrReason = classifyErr(rerr)
			}
			break
		}
	}
	dur := time.Since(start).Seconds()
	if dur < 0.001 {
		dur = 0.001
	}
	s.SampleBytes = totalBytes
	if totalBytes > 0 {
		s.ThroughputMbps = float64(totalBytes*8) / dur / 1e6
		if slices > 0 {
			s.StallPct = float64(stalled) * 100 / float64(slices)
		} else if s.ThroughputMbps < stallThresholdMbps {
			s.StallPct = 100
		}
	}
	return s
}

func classifyErr(err error) string {
	var ne net.Error
	if err != nil && strings.Contains(strings.ToLower(err.Error()), "reset") {
		return "reset"
	}
	if ok := false; err != nil {
		if e, isNet := err.(net.Error); isNet && e.Timeout() {
			ok = true
		}
		_ = ne
		if ok || strings.Contains(strings.ToLower(err.Error()), "timeout") {
			return "timeout"
		}
	}
	return "io_err"
}
