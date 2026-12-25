package engine

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"net/netip"
)

var proxyV2Magic = []byte("\r\n\r\n\x00\r\nQUIT\n")

// readProxyV2 accepts only PROXY command and TCP over IPv4/IPv6. The caller
// must be a trusted, dedicated loopback listener, never the public listener.
// The destination is informational. The trusted configured loopback listener
// identifies the ingress, because a relay may encode its local listener address.
func readProxyV2(r io.Reader) (src, dst netip.Addr, err error) {
	var h [16]byte
	if _, err = io.ReadFull(r, h[:]); err != nil {
		return
	}
	if !bytes.Equal(h[:12], proxyV2Magic) || h[12] != 0x21 {
		err = errors.New("invalid PROXY v2 signature/command")
		return
	}
	n := int(binary.BigEndian.Uint16(h[14:]))
	var need int
	switch h[13] {
	case 0x11:
		need = 12
	case 0x21:
		need = 36
	default:
		err = errors.New("PROXY v2 not TCP/IPv4 or TCP/IPv6")
		return
	}
	if n < need || n > 512 {
		err = errors.New("invalid PROXY v2 address length")
		return
	}
	body := make([]byte, n)
	if _, err = io.ReadFull(r, body); err != nil {
		return
	}
	if need == 12 {
		src = netip.AddrFrom4([4]byte(body[:4]))
		dst = netip.AddrFrom4([4]byte(body[4:8]))
	} else {
		src = netip.AddrFrom16([16]byte(body[:16])).Unmap()
		dst = netip.AddrFrom16([16]byte(body[16:32])).Unmap()
	}
	if !src.IsGlobalUnicast() || src.IsPrivate() || src.IsLoopback() || src.IsLinkLocalUnicast() ||
		netip.MustParsePrefix("100.64.0.0/10").Contains(src) || netip.MustParsePrefix("240.0.0.0/4").Contains(src) ||
		!dst.IsValid() || dst.IsUnspecified() || dst.IsMulticast() {
		err = errors.New("PROXY v2 addresses outside allowed public ingress policy")
	}
	return
}

// ProxyIngressReady is true only when both dedicated loopback listeners have
// actually bound. It does not imply that the external Kariz peer is healthy.
func (e *Engine) ProxyIngressReady(ip netip.Addr) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return validIngressIPv4(ip) && ip == e.l7ProxyIngress && e.l7ProxyLn[0] != nil && e.l7ProxyLn[1] != nil
}

func validIngressIPv4(a netip.Addr) bool {
	return a.Is4() && a.IsGlobalUnicast() && !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !netip.MustParsePrefix("100.64.0.0/10").Contains(a) && !netip.MustParsePrefix("240.0.0.0/4").Contains(a)
}

// Only an explicitly authorized customer and matching ingress group may relay.
// Public-mode operation and trusted-address bypass are intentionally rejected.
func proxyClientAllowed(cfg *compiled, client netip.Addr, gid int64, ingress netip.Addr) bool {
	cl, ok := cfg.client(client)
	g := cfg.groups[gid]
	return cfg.cfg.Whitelist && gid != 0 && ok && cl != nil && cl.allows(gid) &&
		g != nil && g.Layer == "L7" && validIngressIPv4(ingress) && g.L7IngressIPv4 == ingress.String()
}
