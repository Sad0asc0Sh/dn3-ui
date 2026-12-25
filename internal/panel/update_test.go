package panel

import (
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/version"
)

func TestNewerVersionComparison(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"v0.3.0", "v0.2.0-l7.1", true},
		{"v0.2.1", "v0.2.0-l7.1", true},
		{"v0.2.0-l7.2", "v0.2.0-l7.1", true},
		{"v0.2.0-l7.10", "v0.2.0-l7.2", true},
		{"v0.2.0-l7.1", "v0.2.0-l7.1", false},
		{"v0.2.0-l7.1", "v0.3.0", false},
		{"v0.3.0", "v0.3.0-rc1", true},
		{"v0.3.0", "v0.3.0-dev", true},
		{"v0.3.0-l7.1", "v0.3.0-rc1", true},
		{"v0.3.0-l7.1", "v0.3.0-dev", true},
		{"v0.3.0-rc1", "v0.3.0-l7.1", false},
		{"v0.3.0-rc1", "v0.3.0", false},
		{"v0.2.0-l7.1", "v0.2.0", true},
		{"v0.2.0", "v0.2.0-l7.1", false},
	}
	for _, tc := range cases {
		if got := newer(tc.a, tc.b); got != tc.want {
			t.Errorf("newer(%q, %q) = %v, want %v", tc.a, tc.b, got, tc.want)
		}
	}
}

func TestUpdateRepoOverrideAndValidation(t *testing.T) {
	t.Setenv("DNS_UI_UPDATE_REPO", "")
	if got := version.UpdateRepo(); got != "Sad0asc0Sh/dn3-ui" {
		t.Fatalf("default UpdateRepo=%q want Sad0asc0Sh/dn3-ui", got)
	}
	if got := releasesAPI(); got != "https://api.github.com/repos/Sad0asc0Sh/dn3-ui/releases/latest" {
		t.Fatalf("releasesAPI=%q", got)
	}
	if got := version.DockerImage(); got != "ghcr.io/sad0asc0sh/dn3-ui" {
		t.Fatalf("DockerImage=%q", got)
	}
	t.Setenv("DNS_UI_UPDATE_REPO", "custom-org/custom-repo")
	if got := version.UpdateRepo(); got != "custom-org/custom-repo" {
		t.Fatalf("override UpdateRepo=%q want custom-org/custom-repo", got)
	}
	if got := releaseDownloadBase("v0.3.0"); got != "https://github.com/custom-org/custom-repo/releases/download/v0.3.0" {
		t.Fatalf("releaseDownloadBase=%q", got)
	}
	t.Setenv("DNS_UI_UPDATE_REPO", "https://evil.example/a/b")
	if got := version.UpdateRepo(); got != "Sad0asc0Sh/dn3-ui" {
		t.Fatalf("invalid env should fall back safely, got %q", got)
	}
}

func TestUpdateStatusTransitions(t *testing.T) {
	p := &Panel{}
	if st := p.UpdateStatus(); st.Running || st.Step != "" || st.Target != "" || st.Error != "" {
		t.Fatalf("unexpected initial UpdateStatus: %+v", st)
	}
	p.upd = updateStatus{Running: true, Step: "backup", StartedAt: 123}
	p.setUpdateTarget("v0.4.0")
	p.setUpdateStep("download")
	if st := p.UpdateStatus(); !st.Running || st.Step != "download" || st.Target != "v0.4.0" || st.StartedAt != 123 {
		t.Fatalf("unexpected UpdateStatus after step/target: %+v", st)
	}
	p.finishUpdateError(errors.New("checksum mismatch"))
	if st := p.UpdateStatus(); st.Running || st.Step != "error" || st.Error != "checksum mismatch" {
		t.Fatalf("unexpected UpdateStatus after error: %+v", st)
	}
}

func TestRequestRestartAfter(t *testing.T) {
	p := &Panel{restart: make(chan struct{}, 1)}
	p.requestRestartAfter(20 * time.Millisecond)
	select {
	case <-p.RestartRequested():
		t.Fatalf("restart signaled immediately before delay")
	default:
	}
	select {
	case <-p.RestartRequested():
	case <-time.After(time.Second):
		t.Fatalf("timed out waiting for delayed restart signal")
	}
}

func TestCheckWritableDir(t *testing.T) {
	if err := checkWritableDir(t.TempDir()); err != nil {
		t.Fatalf("expected temp dir to be writable: %v", err)
	}
	missing := filepath.Join(t.TempDir(), "missing")
	err := checkWritableDir(missing)
	if err == nil {
		t.Fatalf("expected error for non-existent dir")
	}
	if want := "ReadWritePaths=" + missing; !strings.Contains(err.Error(), want) {
		t.Fatalf("error %q does not contain %q", err.Error(), want)
	}
}
