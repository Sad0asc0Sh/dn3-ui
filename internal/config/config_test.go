package config

import "testing"

func TestValidPath(t *testing.T) {
	for p, want := range map[string]bool{
		"/": true, "/abc/": true, "/a.b_c~d-e/f/": true, "/dns-query": true,
		"": false, "abc/": false, "/a b/": false, "/{x}/": false, "/a%20b/": false, "/a?b/": false, "GET /": false,
	} {
		if got := ValidPath(p); got != want {
			t.Errorf("ValidPath(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestValidHost(t *testing.T) {
	for h, want := range map[string]bool{
		"panel.example.com": true, "a.b": true, "xn--mgbh0fb.example": true, "203.0.113.10": true, "2001:db8::1": true,
		"": false, "localhost": false, "panel": false, "-a.example.com": false, "a_b.example.com": false,
		"panel.example.com.": false, "Panel.Example.com": false, "fe80::1%eth0": false, "1.2.3.4:80": false, "a b.com": false,
	} {
		if got := ValidHost(h); got != want {
			t.Errorf("ValidHost(%q) = %v, want %v", h, got, want)
		}
	}
	if !IsIP("203.0.113.10") || IsIP("panel.example.com") {
		t.Error("IsIP")
	}
}
