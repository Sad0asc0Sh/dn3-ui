package panel

import (
	"testing"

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
