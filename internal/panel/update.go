package panel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/Sir-MmD/dns-ui/internal/config"
	"github.com/Sir-MmD/dns-ui/internal/store"
	"github.com/Sir-MmD/dns-ui/internal/version"
)

func releasesAPI() string {
	return "https://api.github.com/repos/" + version.UpdateRepo() + "/releases/latest"
}

func releaseDownloadBase(tag string) string {
	return "https://github.com/" + version.UpdateRepo() + "/releases/download/" + tag
}

func versionString() string { return version.Version }

type release struct {
	Tag       string `json:"tag_name"`
	Published string `json:"published_at"`
	Body      string `json:"body"`
	Assets    []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

func fetchRelease(ctx context.Context) (*release, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", releasesAPI(), nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "dns-ui/"+version.Version)
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return nil, errors.New("no release published yet")
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GitHub: %s", resp.Status)
	}
	var r release
	return &r, json.NewDecoder(resp.Body).Decode(&r)
}

// newer compares v1.2.3 and suffixed tags (e.g. v0.3.0 > v0.2.0-l7.1, v0.3.0-l7.2 > v0.3.0-l7.1).
func newer(a, b string) bool {
	coreA, sufA, hasA := strings.Cut(strings.TrimPrefix(strings.TrimSpace(a), "v"), "-")
	coreB, sufB, hasB := strings.Cut(strings.TrimPrefix(strings.TrimSpace(b), "v"), "-")
	pa, pb := strings.Split(coreA, "."), strings.Split(coreB, ".")
	for i := 0; i < 3; i++ {
		var x, y int
		if i < len(pa) {
			fmt.Sscan(pa[i], &x)
		}
		if i < len(pb) {
			fmt.Sscan(pb[i], &y)
		}
		if x != y {
			return x > y
		}
	}
	if !hasA && !hasB {
		return false
	}
	if !hasA && hasB {
		return isPreRelease(sufB) // v0.3.0 > v0.3.0-rc1 / v0.3.0-dev / v0.3.0-staging.1
	}
	if hasA && !hasB {
		return !isPreRelease(sufA) // v0.2.0-l7.1 > v0.2.0, but v0.3.0-rc1 < v0.3.0
	}
	if preA, preB := isPreRelease(sufA), isPreRelease(sufB); preA != preB {
		return !preA // post-release suffix (v0.3.0-l7.1) > pre-release (v0.3.0-rc1 / v0.3.0-dev)
	}
	return compareSuffix(sufA, sufB) > 0
}

func isPreRelease(suf string) bool {
	s := strings.ToLower(suf)
	for _, p := range []string{"dev", "alpha", "beta", "rc", "staging", "pre"} {
		if s == p || strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func compareSuffix(a, b string) int {
	ta := strings.FieldsFunc(strings.ToLower(a), func(r rune) bool { return r == '.' || r == '-' })
	tb := strings.FieldsFunc(strings.ToLower(b), func(r rune) bool { return r == '.' || r == '-' })
	n := len(ta)
	if len(tb) > n {
		n = len(tb)
	}
	for i := 0; i < n; i++ {
		if i >= len(ta) {
			return -1
		}
		if i >= len(tb) {
			return 1
		}
		var na, nb int
		_, ea := fmt.Sscanf(ta[i], "%d", &na)
		_, eb := fmt.Sscanf(tb[i], "%d", &nb)
		if ea == nil && eb == nil && fmt.Sprint(na) == ta[i] && fmt.Sprint(nb) == tb[i] {
			if na != nb {
				if na > nb {
					return 1
				}
				return -1
			}
			continue
		}
		if ta[i] != tb[i] {
			if ta[i] > tb[i] {
				return 1
			}
			return -1
		}
	}
	return 0
}

// checkUpdate asks GitHub for the latest release and stores what it found.
func (p *Panel) checkUpdate(ctx context.Context) (config.Update, error) {
	u := config.LoadUpdate(p.DB)
	u.LastCheck = time.Now().Unix()
	r, err := fetchRelease(ctx)
	if err != nil {
		p.DB.PutJSON(config.KeyUpdate, u)
		return u, err
	}
	u.Latest = r.Tag
	if len(r.Published) >= 10 {
		u.LatestDate = r.Published[:10]
	}
	u.Notes = nil
	for _, l := range strings.Split(r.Body, "\n") {
		l = strings.TrimSpace(strings.TrimLeft(strings.TrimSpace(l), "-*"))
		if l != "" && !strings.HasPrefix(l, "#") {
			u.Notes = append(u.Notes, l)
		}
	}
	p.DB.PutJSON(config.KeyUpdate, u)
	return u, nil
}

// UpdateAvailable reports a newer release than the running one.
func (p *Panel) UpdateAvailable() (string, bool) {
	u := config.LoadUpdate(p.DB)
	return u.Latest, u.Latest != "" && newer(u.Latest, version.Version)
}

type updateStatus struct {
	Running   bool   `json:"running"`
	Step      string `json:"step,omitempty"` // "", "backup", "download", "verify", "restart", "error"
	Target    string `json:"target,omitempty"`
	Error     string `json:"error,omitempty"`
	StartedAt int64  `json:"started_at,omitempty"`
}

// UpdateStatus returns a snapshot of the current self-update job state.
func (p *Panel) UpdateStatus() updateStatus {
	p.updMu.Lock()
	defer p.updMu.Unlock()
	return p.upd
}

func (p *Panel) setUpdateStep(step string) {
	p.updMu.Lock()
	p.upd.Step = step
	p.updMu.Unlock()
}

func (p *Panel) setUpdateTarget(tag string) {
	p.updMu.Lock()
	p.upd.Target = tag
	p.updMu.Unlock()
}

func (p *Panel) finishUpdateError(err error) {
	p.updMu.Lock()
	p.upd.Running = false
	p.upd.Step = "error"
	p.upd.Error = err.Error()
	p.updMu.Unlock()
}

// StartUpdate begins a panel self-update in the background so the HTTP call returns immediately
// instead of blocking behind reverse proxies or tearing down the connection on restart.
func (p *Panel) StartUpdate() (updateStatus, error) {
	if version.Docker() {
		return updateStatus{}, errors.New(version.DockerUpdate)
	}
	p.updMu.Lock()
	if p.upd.Running {
		st := p.upd
		p.updMu.Unlock()
		return st, nil
	}
	p.upd = updateStatus{Running: true, Step: "backup", StartedAt: time.Now().Unix()}
	st := p.upd
	p.updMu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		if err := p.applyUpdate(ctx, p.setUpdateStep); err != nil {
			p.finishUpdateError(err)
			if p.Log != nil {
				p.Log.Error("panel update failed", "comp", "panel", "err", err)
			}
		}
	}()
	return st, nil
}

func checkWritableDir(dir string) error {
	f, err := os.CreateTemp(dir, ".dns-ui-update-check-*")
	if err != nil {
		return fmt.Errorf("cannot write to %s (%w); if systemd uses ProtectSystem=strict, add ReadWritePaths=%s", dir, err, dir)
	}
	name := f.Name()
	f.Close()
	os.Remove(name)
	return nil
}

// applyUpdate backs up, downloads the release binary for this machine, checks its SHA-256,
// replaces the running binary and restarts. step reports progress.
func (p *Panel) applyUpdate(ctx context.Context, step func(string)) error {
	if version.Docker() {
		return errors.New(version.DockerUpdate)
	}
	r, err := fetchRelease(ctx)
	if err != nil {
		return err
	}
	if !newer(r.Tag, version.Version) {
		return errors.New("already on the newest version")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if err := checkWritableDir(filepath.Dir(exe)); err != nil {
		return err
	}
	p.setUpdateTarget(r.Tag)
	step("backup")
	bf, err := os.Create(p.Dir + "/" + BackupName(false))
	if err != nil {
		return err
	}
	err = p.WriteBackup(bf, "")
	bf.Close()
	if err != nil {
		return fmt.Errorf("backup: %w", err)
	}
	step("download")
	want := "dns-ui-linux-" + runtime.GOARCH
	var url, sumURL string
	for _, a := range r.Assets {
		if a.Name == want {
			url = a.URL
		}
		if a.Name == want+".sha256" || a.Name == "sha256sums.txt" {
			sumURL = a.URL
		}
	}
	if url == "" {
		return fmt.Errorf("the release has no %s", want)
	}
	if sumURL == "" {
		return errors.New("the release has no sha256sums.txt, so the download cannot be checked")
	}
	tmp := exe + ".new"
	h := sha256.New()
	if err := download(ctx, url, tmp, h); err != nil {
		return err
	}
	step("verify")
	if sumURL != "" {
		sums, err := downloadBytes(ctx, sumURL)
		if err != nil {
			os.Remove(tmp)
			return err
		}
		got := hex.EncodeToString(h.Sum(nil))
		ok := false
		for _, l := range strings.Split(string(sums), "\n") {
			f := strings.Fields(l)
			if len(f) >= 1 && f[0] == got && (len(f) == 1 || strings.HasSuffix(f[len(f)-1], want)) {
				ok = true
			}
		}
		if !ok {
			os.Remove(tmp)
			return errors.New("checksum mismatch, update stopped")
		}
	}
	if out, err := exec.Command(tmp, "version").CombinedOutput(); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("the new binary does not run: %s", strings.TrimSpace(string(out)))
	}
	if err := os.Rename(tmp, exe); err != nil {
		return err
	}
	p.DB.Audit(store.AuditEntry{Kind: "system", Event: "Panel updated", Details: version.Version + " to " + r.Tag})
	step("restart")
	p.requestRestartAfter(1500 * time.Millisecond) // let polling receive "restart" and HTTP replies flush; nodes follow on their own (nodeupdate.go)
	return nil
}

func download(ctx context.Context, url, path string, h io.Writer) error {
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	req.Header.Set("User-Agent", "dns-ui/"+version.Version)
	resp, err := (&http.Client{Timeout: 10 * time.Minute}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("download: %s", resp.Status)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(io.MultiWriter(f, h), resp.Body); err != nil {
		f.Close()
		os.Remove(path)
		return err
	}
	return f.Close()
}

func downloadBytes(ctx context.Context, url string) ([]byte, error) {
	req, _ := http.NewRequestWithContext(ctx, "GET", url, nil)
	req.Header.Set("User-Agent", "dns-ui/"+version.Version)
	resp, err := (&http.Client{Timeout: time.Minute}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 1<<20))
}

// binarySum is the SHA-256 of this version's binary for a CPU type: this program's own, or the
// one in the release's sha256sums.txt (fetched with the certificate checked).
func binarySum(ctx context.Context, arch string) (string, error) {
	if arch == runtime.GOARCH {
		return exeSum()
	}
	sums, err := downloadBytes(ctx, releaseDownloadBase(version.Version)+"/sha256sums.txt")
	if err != nil {
		return "", err
	}
	for _, l := range strings.Split(string(sums), "\n") {
		if f := strings.Fields(l); len(f) == 2 && strings.TrimPrefix(f[1], "*") == "dns-ui-linux-"+arch && len(f[0]) == 64 {
			return f[0], nil
		}
	}
	return "", fmt.Errorf("release %s has no checksum for dns-ui-linux-%s", version.Version, arch)
}
