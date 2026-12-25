package engine

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"testing"
)

func proxyHeader(fam, cmd byte, body []byte) []byte {
	b := append([]byte(nil), proxyV2Magic...)
	b = append(b, cmd, fam, 0, 0)
	binary.BigEndian.PutUint16(b[14:], uint16(len(body)))
	return append(b, body...)
}

func TestProxyV2OriginalIPAndUnmodifiedPayload(t *testing.T) {
	h := proxyHeader(0x11, 0x21, []byte{203, 0, 113, 9, 198, 51, 100, 8, 0x12, 0x34, 1, 0xbb})
	payload := []byte{22, 3, 3, 0, 1, 1}
	r := bytes.NewReader(append(h, payload...))
	src, dst, err := readProxyV2(r)
	if err != nil || src != netip.MustParseAddr("203.0.113.9") || dst != netip.MustParseAddr("198.51.100.8") {
		t.Fatalf("source=%v dest=%v err=%v", src, dst, err)
	}
	rest := make([]byte, len(payload))
	if _, err := r.Read(rest); err != nil || !bytes.Equal(rest, payload) {
		t.Fatal("TLS bytes altered")
	}
}
func TestProxyV2RejectInvalid(t *testing.T) {
	cases := [][]byte{
		[]byte("PROXY TCP4 203.0.113.9 198.51.100.8 1000 443\r\n"),
		proxyHeader(0x11, 0x20, make([]byte, 12)),
		proxyHeader(0x12, 0x21, make([]byte, 12)),
		proxyHeader(0x11, 0x21, make([]byte, 8)),
		proxyHeader(0x11, 0x21, make([]byte, 513)),
		proxyHeader(0x11, 0x21, []byte{127, 0, 0, 1, 198, 51, 100, 8, 1, 1, 1, 187}),
		proxyHeader(0x11, 0x21, []byte{203, 0, 113, 9, 0, 0, 0, 0, 1, 1, 1, 187}),
	}
	for i, b := range cases {
		if _, _, err := readProxyV2(bytes.NewReader(b)); err == nil {
			t.Fatalf("accepted invalid case %d", i)
		}
	}
}

func TestProxyIngressAccessControl(t *testing.T) {
	client := netip.MustParseAddr("203.0.113.9")
	ingress := netip.MustParseAddr("198.51.100.8")
	cl := &ClientConf{Groups: []int64{3}}
	cfg := &compiled{cfg: Config{Whitelist: true}, groups: map[int64]*GroupConf{3: {ID: 3, Layer: "L7", L7IngressIPv4: ingress.String()}, 4: {ID: 4, Layer: "L7"}}, clients: map[netip.Addr]*ClientConf{client: cl}}
	if !proxyClientAllowed(cfg, client, 3, ingress) {
		t.Fatal("authorized relay refused")
	}
	if proxyClientAllowed(cfg, client, 4, ingress) || proxyClientAllowed(cfg, netip.MustParseAddr("203.0.113.10"), 3, ingress) || proxyClientAllowed(cfg, client, 3, netip.MustParseAddr("198.51.100.9")) {
		t.Fatal("unauthorized relay accepted")
	}
	cl.Blocked = true
	if proxyClientAllowed(cfg, client, 3, ingress) {
		t.Fatal("blocked quota client accepted")
	}
	cl.Blocked = false
	cfg.cfg.Whitelist = false
	if proxyClientAllowed(cfg, client, 3, ingress) {
		t.Fatal("public relay unexpectedly accepted")
	}
}

func TestProxyV2LocalDestinationIsInformational(t *testing.T) {
	b := proxyHeader(0x11, 0x21, []byte{203, 0, 113, 9, 127, 0, 0, 1, 1, 1, 1, 187})
	src, dst, err := readProxyV2(bytes.NewReader(b))
	if err != nil || src != netip.MustParseAddr("203.0.113.9") || !dst.IsLoopback() {
		t.Fatalf("src=%v dst=%v err=%v", src, dst, err)
	}
}
