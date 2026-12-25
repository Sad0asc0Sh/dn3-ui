// Package version holds build information set by build.sh / release workflow through -ldflags.
package version

import (
	"os"
	"regexp"
	"strings"
)

var (
	Version = "v0.3.0-dev"
	Commit  = ""
	Built   = ""
	Repo    = "Sad0asc0Sh/dn3-ui"
)

var validRepo = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)

// UpdateRepo returns the GitHub "owner/repo" checked by Settings > Update and node installers.
// It defaults to Repo ("Sad0asc0Sh/dn3-ui") and can be overridden via DNS_UI_UPDATE_REPO.
func UpdateRepo() string {
	if env := strings.TrimSpace(os.Getenv("DNS_UI_UPDATE_REPO")); validRepo.MatchString(env) {
		return env
	}
	if validRepo.MatchString(Repo) {
		return Repo
	}
	return "Sad0asc0Sh/dn3-ui"
}

// DockerImage returns the container image name matching UpdateRepo.
func DockerImage() string {
	return "ghcr.io/" + strings.ToLower(UpdateRepo())
}

// Docker reports whether this runs in the DNS-UI Docker image, which sets DNS_UI_DOCKER=1.
// There the image is what gets updated, not the binary, and systemd is not around.
func Docker() bool { return os.Getenv("DNS_UI_DOCKER") == "1" }

// DockerUpdate tells how to update a Docker install.
const DockerUpdate = "this runs in Docker: pull the new image and recreate the container (docker compose pull && docker compose up -d)"
