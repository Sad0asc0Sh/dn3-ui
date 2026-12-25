package engine

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"

	"github.com/Sir-MmD/dns-ui/internal/logs"
	"github.com/Sir-MmD/dns-ui/internal/resolver"
)

func buildTestClientHello(sni string) []byte {
	// Minimal valid TLS 1.2 ClientHello carrying SNI extension for parseSNI/readClientHello.
	sniBytes := []byte(sni)
	// server_name list entry: type(1)=0, len(2), host
	entry := make([]byte, 3+len(sniBytes))
	entry[0] = 0
	binary.BigEndian.PutUint16(entry[1:3], uint16(len(sniBytes)))
	copy(entry[3:], sniBytes)
	// server_name extension data: list_len(2) + entry
	extData := make([]byte, 2+len(entry))
	binary.BigEndian.PutUint16(extData[0:2], uint16(len(entry)))
	copy(extData[2:], entry)
	// extension: type(2)=0, len(2), extData
	ext := make([]byte, 4+len(extData))
	binary.BigEndian.PutUint16(ext[0:2], 0)
	binary.BigEndian.PutUint16(ext[2:4], uint16(len(extData)))
	copy(ext[4:], extData)

	// ClientHello body: version(2) + random(32) + sid_len(1)=0 + cs_len(2)=2 + cs(2) + comp_len(1)=1 + comp(1)=0 + exts_len(2) + ext
	body := make([]byte, 0, 64+len(ext))
	body = append(body, 0x03, 0x03)              // TLS 1.2
	body = append(body, make([]byte, 32)...)     // random
	body = append(body, 0x00)                    // session_id len
	body = append(body, 0x00, 0x02, 0x13, 0x01)  // 1 cipher suite
	body = append(body, 0x01, 0x00)              // 1 compression method
	elen := make([]byte, 2)
	binary.BigEndian.PutUint16(elen, uint16(len(ext)))
	body = append(body, elen...)
	body = append(body, ext...)

	// Handshake header: type=1, len(3)
	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	// TLS record header: type=0x16, version=0x0301, len(2)
	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1], rec[2] = 0x03, 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func startLocalMockDNS(t *testing.T, ips []string) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, ip := range ips {
			m.Answer = append(m.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP(ip).To4(),
			})
		}
		w.WriteMsg(m)
	})}
	started := make(chan struct{})
	srv.NotifyStartedFunc = func() { close(started) }
	go srv.ActivateAndServe()
	<-started
	t.Cleanup(func() { srv.Shutdown() })
	return "udp://" + pc.LocalAddr().String()
}

func TestL7DialFailoverScopedHealthAndRollback(t *testing.T) {
	e := New(Options{Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	ipBad := netip.MustParseAddr("104.16.120.50")
	ipGood := netip.MustParseAddr("104.16.119.50")
	ipPrivate := netip.MustParseAddr("10.0.0.5")

	var tried []string
	e.dialFn = func(ctx context.Context, network, addr string) (net.Conn, error) {
		tried = append(tried, addr)
		if addr == "104.16.120.50:443" {
			return nil, errors.New("connect: connection refused")
		}
		c1, c2 := net.Pipe()
		c2.Close()
		return c1, nil
	}

	// 1. First call skips private IP, fails on ipBad, and succeeds on ipGood (attempt 2).
	res, err := e.dialL7Candidates(context.Background(), []netip.Addr{ipPrivate, ipBad, ipGood}, "auth.riotgames.com", 443, "node-1:direct", DefaultL7FailoverConfig())
	if err != nil || res.destIP != ipGood || res.attempts != 2 {
		t.Fatalf("failover failed: res=%+v err=%v tried=%v", res, err, tried)
	}
	res.conn.Close()

	// 2. Second call for SAME (host, port, egress) immediately picks ipGood first (1 attempt)!
	tried = nil
	res2, err := e.dialL7Candidates(context.Background(), []netip.Addr{ipBad, ipGood}, "auth.riotgames.com", 443, "node-1:direct", DefaultL7FailoverConfig())
	if err != nil || res2.destIP != ipGood || res2.attempts != 1 {
		t.Fatalf("expected cooldown to pick ipGood first: res=%+v err=%v tried=%v", res2, err, tried)
	}
	res2.conn.Close()

	// 3. DIFFERENT host, port, or egressPath MUST NOT inherit penalty (no global IP blacklist!).
	for _, tc := range []struct {
		host   string
		port   int
		egress string
	}{
		{"x.com", 443, "node-1:direct"},
		{"auth.riotgames.com", 80, "node-1:direct"},
		{"auth.riotgames.com", 443, "node-1:ingress:87.107.128.233"},
	} {
		ordered := e.l7Health.orderCandidates(tc.host, tc.port, tc.egress, []netip.Addr{ipBad, ipGood})
		if ordered[0] != ipBad {
			t.Fatalf("global IP blacklist leak for %+v: got %v want %v first", tc, ordered, ipBad)
		}
	}

	// 4. Rollback mode (Enabled=false) dials ONLY the first allowed IP once (no failover).
	legacy := DefaultL7FailoverConfig()
	legacy.Enabled = false
	tried = nil
	_, err = e.dialL7Candidates(context.Background(), []netip.Addr{ipBad, ipGood}, "instagram.com", 443, "node-1:direct", legacy)
	if err == nil || len(tried) != 1 || tried[0] != "104.16.120.50:443" {
		t.Fatalf("legacy rollback should dial only first IP once: tried=%v err=%v", tried, err)
	}
}

func tcpPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srvCh := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		srvCh <- c
	}()
	cl, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	return cl, <-srvCh
}

func TestL7HandleFailoverBeforeSendAndNoPostWriteReplay(t *testing.T) {
	dnsAddr := startLocalMockDNS(t, []string{"198.51.100.11", "198.51.100.12"})
	var events []logs.Conn
	e := New(Options{
		Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Events: func(c logs.Conn) {
			events = append(events, c)
		},
	})
	if err := e.Apply(Config{
		Version:   1,
		NodeID:    1,
		L7:        false, // invoke handle() directly via loopback TCP sockets
		Whitelist: false,
		Upstreams: []string{dnsAddr},
		Groups: []GroupConf{
			{ID: 6, Name: "Riot Auth", Layer: "L7", Domains: []string{"auth.riotgames.com"}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	// Ensure resolver uses our local mock DNS.
	r, _ := resolver.NewWithPolicy([]string{dnsAddr}, resolver.DefaultCachePolicy(100), "node-1-egress")
	e.res.Store(r)

	hello := buildTestClientHello("auth.riotgames.com")

	// Case A: IP #1 refuses TCP dial -> seamlessly switches to IP #2 before writing ClientHello!
	var ip2GotHello atomic.Bool
	e.dialFn = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "198.51.100.11:443" {
			return nil, errors.New("dial tcp: connection refused")
		}
		a, b := tcpPair(t)
		go func() {
			defer b.Close()
			buf := make([]byte, len(hello))
			if _, err := io.ReadFull(b, buf); err == nil && bytes.Equal(buf, hello) {
				ip2GotHello.Store(true)
				_, _ = b.Write([]byte("SERVER_OK"))
			}
		}()
		return a, nil
	}

	cClient, cServer := tcpPair(t)
	done := make(chan struct{})
	go func() {
		e.handle(cServer, true, false)
		close(done)
	}()
	_, _ = cClient.Write(hello)
	_ = cClient.(*net.TCPConn).CloseWrite()
	resp, _ := io.ReadAll(cClient)
	cClient.Close()
	<-done
	if !ip2GotHello.Load() || string(resp) != "SERVER_OK" {
		t.Fatalf("Case A pre-send failover failed: ip2GotHello=%v resp=%q", ip2GotHello.Load(), string(resp))
	}

	// Case B (CRITICAL v1 INVARIANT): IP #1 accepts TCP dial, receives ClientHello, then drops
	// immediately WITHOUT sending any byte -> MUST NOT replay ClientHello to IP #2!
	e.l7Health.reset()
	var ip1Conns, ip2Conns atomic.Int32
	e.dialFn = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "198.51.100.11:443" {
			ip1Conns.Add(1)
			a, b := tcpPair(t)
			go func() {
				buf := make([]byte, len(hello))
				_, _ = io.ReadFull(b, buf) // ClientHello already transmitted to IP #1!
				b.Close()                  // drop before sending response byte
			}()
			return a, nil
		}
		ip2Conns.Add(1)
		a, b := tcpPair(t)
		b.Close()
		return a, nil
	}

	cClient2, cServer2 := tcpPair(t)
	done2 := make(chan struct{})
	go func() {
		e.handle(cServer2, true, false)
		close(done2)
	}()
	_, _ = cClient2.Write(hello)
	_ = cClient2.(*net.TCPConn).CloseWrite()
	_, _ = io.ReadAll(cClient2)
	cClient2.Close()
	<-done2

	if ip1Conns.Load() != 1 || ip2Conns.Load() != 0 {
		t.Fatalf("SAFETY VIOLATION: post-write replay occurred! ip1Conns=%d ip2Conns=%d (want 1, 0)", ip1Conns.Load(), ip2Conns.Load())
	}
}
