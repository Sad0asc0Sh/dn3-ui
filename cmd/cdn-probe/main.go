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
	"strconv"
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
		domainsCSV = flag.String("domains", "tlu.dl.delivery.mp.microsoft.com,1d.tlu.dl.delivery.mp.microsoft.com,assets1.xboxlive.com,msedge.b.tlu.dl.delivery.mp.microsoft.com", "comma-separated exact target domains")
		probePath  = flag.String("path", "/", "HTTP path for bounded sample read (optional; keep non-private)")
		port       = flag.Int("port", 80, "target port (80 for HTTP Delivery Optimization, 443 for HTTPS)")
		proto      = flag.String("proto", "http", "protocol: http or https")
		sampleKB   = flag.Int("sample-kb", 2048, "max kilobytes to read per candidate during throughput/stall check")
		timeoutSec = flag.Int("timeout", 6, "per-candidate probe timeout in seconds")
		stallMbps  = flag.Float64("stall-mbps", 0.5, "per-slice Mbps threshold below which an interval counts as stalled")
		dryRun     = flag.Bool("dry-run", false, "print JSON report to stdout without posting to panel")
	)
	flag.Parse()
	if *sampleKB < 64 || *sampleKB > 4096 || *timeoutSec < 1 || *timeoutSec > 30 {
		fmt.Fprintln(os.Stderr, "sample-kb must be 64..4096 and timeout must be 1..30 seconds")
		os.Exit(2)
	}
	if *probePath == "/" || !strings.HasPrefix(*probePath, "/") || strings.HasPrefix(*probePath, "//") || strings.ContainsAny(*probePath, "?#\r\n") {
		fmt.Fprintln(os.Stderr, "provide an explicitly authorized non-private binary object path supporting Range; the root URL is not a download sample")
		os.Exit(2)
	}
	if len(strings.Split(*domainsCSV, ",")) != 1 {
		fmt.Fprintln(os.Stderr, "probe one exact domain per authorized object path")
		os.Exit(2)
	}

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
			if _, err := s.Validate(); err != nil {
				fmt.Fprintf(os.Stderr, "skip invalid sample %s %s: %s (%s)\n", domain, ip, err, s.ErrReason)
				continue
			}
			samples = append(samples, s)
		}
	}

	if len(samples) == 0 {
		fmt.Fprintln(os.Stderr, "no valid measurement; no report submitted")
		os.Exit(1)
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
		TLSClientConfig:    &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS12},
		DisableCompression: true,
	}
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: tr, Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	scheme := "http"
	if proto == "https" {
		scheme = "https"
	}
	req, err := http.NewRequest(http.MethodGet, fmt.Sprintf("%s://%s%s", scheme, domain, path), nil)
	if err != nil {
		s.ErrReason = "bad_request"
		return s
	}
	req.Header.Set("Range", fmt.Sprintf("bytes=0-%d", maxBytes-1))
	req.Header.Set("Accept-Encoding", "identity")
	start := time.Now()
	resp, err := hc.Do(req)
	if err != nil {
		s.StallPct = 100
		s.ErrReason = classifyErr(err)
		return s
	}
	defer resp.Body.Close()

	// Require exactly the requested binary object range. A redirect, 403, 404,
	// HTML error page, ignored Range, or an empty response is not a measurement.
	s.HTTPStatus = resp.StatusCode
	s.RequestedBytes = int64(maxBytes)
	if !validRange(resp, maxBytes) {
		s.ErrReason = "invalid_http_range"
		return s
	}
	s.RangeVerified = true

	// Measure wall-clock intervals, including silent time before the first byte
	// and blocked reads. Credit delivered bytes to the interval in which the
	// Read completed; this is conservative when a read spans several intervals.
	const slice = 500 * time.Millisecond
	buf := make([]byte, 32*1024)
	var totalBytes, sliceBytes int64
	var stalled, measured time.Duration
	sliceStart := start
	for totalBytes < int64(maxBytes) {
		remaining := int64(maxBytes) - totalBytes
		if remaining < int64(len(buf)) {
			buf = buf[:remaining]
		}
		n, rerr := resp.Body.Read(buf)
		now := time.Now()
		for now.Sub(sliceStart) >= slice {
			measured += slice
			if float64(sliceBytes*8)/slice.Seconds()/1e6 < stallThresholdMbps {
				stalled += slice
			}
			sliceBytes = 0
			sliceStart = sliceStart.Add(slice)
		}
		if n > 0 {
			totalBytes += int64(n)
			sliceBytes += int64(n)
		}
		if rerr != nil {
			if totalBytes < int64(maxBytes) {
				s.ErrReason = classifyErr(rerr)
			}
			break
		}
	}
	now := time.Now()
	if remain := now.Sub(sliceStart); remain > 0 {
		measured += remain
		if float64(sliceBytes*8)/remain.Seconds()/1e6 < stallThresholdMbps {
			stalled += remain
		}
	}
	dur := now.Sub(start)
	if dur < time.Millisecond {
		dur = time.Millisecond
	}
	s.TransferMS = dur.Milliseconds()
	s.SampleBytes = totalBytes
	s.ThroughputMbps = float64(totalBytes*8) / dur.Seconds() / 1e6
	if measured > 0 {
		s.StallPct = float64(stalled) * 100 / float64(measured)
	}
	if totalBytes != int64(maxBytes) {
		if s.ErrReason == "" {
			s.ErrReason = "io_err"
		}
		s.StallPct = 100
	}
	return s
}

func validRange(resp *http.Response, maxBytes int) bool {
	if resp.StatusCode != http.StatusPartialContent || maxBytes < 64*1024 {
		return false
	}
	typ := strings.ToLower(strings.TrimSpace(strings.Split(resp.Header.Get("Content-Type"), ";")[0]))
	if typ == "" || strings.HasPrefix(typ, "text/") || strings.Contains(typ, "html") || strings.Contains(typ, "json") || strings.Contains(typ, "xml") {
		return false
	}
	enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding")))
	if enc != "" && enc != "identity" {
		return false
	}
	raw := strings.TrimSpace(resp.Header.Get("Content-Range"))
	if !strings.HasPrefix(raw, "bytes 0-") {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(raw, "bytes 0-"), "/")
	if len(parts) != 2 {
		return false
	}
	end, e1 := strconv.ParseInt(parts[0], 10, 64)
	total, e2 := strconv.ParseInt(parts[1], 10, 64)
	if e1 != nil || e2 != nil || end != int64(maxBytes)-1 || total <= end {
		return false
	}
	return resp.ContentLength == -1 || resp.ContentLength == int64(maxBytes)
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
