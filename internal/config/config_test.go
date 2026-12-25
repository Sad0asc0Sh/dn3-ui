package config

import (
	"path/filepath"
	"testing"

	"github.com/Sir-MmD/dns-ui/internal/cdn"
	"github.com/Sir-MmD/dns-ui/internal/store"
)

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

func TestLoadCDNDefaultsAndPersistence(t *testing.T) {
	db, err := store.Open(filepath.Join(t.TempDir(), "test.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer db.Close()

	def := LoadCDN(db)
	xp, ok := def.Profiles["xbox-pilot"]
	if !ok {
		t.Fatalf("expected default xbox-pilot profile, got %+v", def.Profiles)
	}
	if xp.RolloutMode != cdn.RolloutOff {
		t.Fatalf("default xbox-pilot mode = %q, want %q", xp.RolloutMode, cdn.RolloutOff)
	}

	xp.RolloutMode = cdn.RolloutShadow
	custom := cdn.Profile{Name: "custom-cdn", NetworkProfile: "pilot-ir", RolloutMode: cdn.RolloutActive}
	if err := db.PutJSON(KeyCDN, cdn.Config{Profiles: map[string]cdn.Profile{
		"xbox-pilot": xp,
		"custom-cdn": custom,
	}}); err != nil {
		t.Fatalf("PutJSON: %v", err)
	}
	got := LoadCDN(db)
	if len(got.Profiles) != 2 {
		t.Fatalf("expected 2 profiles, got %d (%+v)", len(got.Profiles), got.Profiles)
	}
	if got.Profiles["xbox-pilot"].RolloutMode != cdn.RolloutShadow {
		t.Fatalf("xbox-pilot mode = %q, want shadow", got.Profiles["xbox-pilot"].RolloutMode)
	}
	if got.Profiles["custom-cdn"].RolloutMode != cdn.RolloutActive {
		t.Fatalf("custom-cdn mode = %q, want active", got.Profiles["custom-cdn"].RolloutMode)
	}

	// Deleting a profile must persist instead of merging back default profiles.
	if err := db.PutJSON(KeyCDN, cdn.Config{Profiles: map[string]cdn.Profile{
		"custom-cdn": custom,
	}}); err != nil {
		t.Fatalf("PutJSON after delete: %v", err)
	}
	afterDelete := LoadCDN(db)
	if len(afterDelete.Profiles) != 1 {
		t.Fatalf("expected 1 profile after delete, got %d (%+v)", len(afterDelete.Profiles), afterDelete.Profiles)
	}
	if _, ok := afterDelete.Profiles["xbox-pilot"]; ok {
		t.Fatalf("deleted xbox-pilot profile resurrected: %+v", afterDelete.Profiles)
	}

	// Explicitly saving an empty profiles map must stay empty.
	if err := db.PutJSON(KeyCDN, cdn.Config{Profiles: map[string]cdn.Profile{}}); err != nil {
		t.Fatalf("PutJSON empty: %v", err)
	}
	empty := LoadCDN(db)
	if len(empty.Profiles) != 0 {
		t.Fatalf("expected 0 profiles after clearing, got %d (%+v)", len(empty.Profiles), empty.Profiles)
	}
}
