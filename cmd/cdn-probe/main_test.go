package main

import (
	"bytes"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func TestProbeCandidateRequiresBinaryRange(t *testing.T) {
	const size = 64 * 1024
	for _, tc := range []struct {
		name         string
		code         int
		typ          string
		contentRange string
		body         []byte
		valid        bool
	}{
		{"valid", 206, "application/octet-stream", "bytes 0-65535/131072", bytes.Repeat([]byte{1}, size), true},
		{"forbidden", 403, "text/html", "", []byte("denied"), false},
		{"empty", 200, "application/octet-stream", "", nil, false},
		{"ignored_range", 200, "application/octet-stream", "", bytes.Repeat([]byte{1}, size), false},
		{"html", 206, "text/html", "bytes 0-65535/131072", bytes.Repeat([]byte{1}, size), false},
		{"wrong_range", 206, "application/octet-stream", "bytes 1-65536/131072", bytes.Repeat([]byte{1}, size), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.typ)
				w.Header().Set("Content-Range", tc.contentRange)
				w.Header().Set("Content-Length", fmt.Sprint(len(tc.body)))
				w.WriteHeader(tc.code)
				w.Write(tc.body)
			}))
			defer srv.Close()
			addr := srv.Listener.Addr().(*net.TCPAddr)
			s := probeCandidate("localhost", netip.MustParseAddr("127.0.0.1"), addr.Port, "http", "/file", size, 3*time.Second, 0.5)
			if tc.valid {
				if !s.RangeVerified || s.ErrReason != "" || s.SampleBytes != size || s.HTTPStatus != 206 {
					t.Fatalf("valid transfer rejected: %+v", s)
				}
			} else if s.RangeVerified || s.SampleBytes > 0 {
				t.Fatalf("invalid response counted as transfer: %+v", s)
			}
		})
	}
}
