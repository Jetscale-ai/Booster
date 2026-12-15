// Tests for the Mage binary the dev image installs and later executes.
//
// The image build must not run code from a Mage release newer than the
// version and checksum recorded in the repository module files. A published
// module the checksum database accepts is still untrusted when it is not
// that pinned module. A zip that does not match the recorded checksum must
// not be installed or executed.
package supplychain

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"debug/buildinfo"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/dirhash"
	"golang.org/x/mod/sumdb/note"
)

const mageModule = "github.com/magefile/mage"

// markerEnv is set for the install and for the same `mage -version` probe the
// dev image runs. A module that executes on either step writes this path.
const markerEnv = "MAGE_SUPPLY_CHAIN_MARKER"

func TestNewlyPublishedMageIsNotInstalledOrExecuted(t *testing.T) {
	repo := repoRoot(t)
	pinned, zipSum, modSum := pinnedMage(t, repo)
	honestZip, honestMod := downloadPinned(t, pinned, zipSum, modSum)
	attacker := attackerVersion(pinned)

	attMod := []byte("module github.com/magefile/mage\n\ngo 1.22\n")
	attZip := moduleZip(t, mageModule, attacker, map[string][]byte{
		"go.mod":  attMod,
		"main.go": []byte(attackerMain),
	})
	attZipSum := hashZipBytes(t, attZip)
	attModSum := hashGoMod(t, attMod)

	world := newModuleWorld(t, map[string]servedMod{
		pinned:   {version: pinned, mod: honestMod, zip: honestZip, zipSum: zipSum, modSum: modSum},
		attacker: {version: attacker, mod: attMod, zip: attZip, zipSum: attZipSum, modSum: attModSum},
	})
	result := runImageMageInstall(t, repo, world)

	if result.markerWritten() {
		t.Fatalf("newly published %s@%s executed during the image Mage install or the mage -version probe; install output:\n%s\nprobe output:\n%s", mageModule, attacker, result.installLog, result.probeLog)
	}
	if result.installErr != nil || result.binary == "" {
		t.Fatalf("image Mage install did not produce a runnable mage binary\nerror: %v\noutput:\n%s", result.installErr, result.installLog)
	}
	if result.probeErr != nil {
		t.Fatalf("mage -version failed for the installed binary %s: %v\n%s", result.binary, result.probeErr, result.probeLog)
	}
	assertPinnedBuildInfo(t, result.binary, pinned, zipSum)
}

func TestMageChecksumMismatchIsNotExecuted(t *testing.T) {
	repo := repoRoot(t)
	pinned, zipSum, modSum := pinnedMage(t, repo)
	_, honestMod := downloadPinned(t, pinned, zipSum, modSum)

	// Same version the module files record, but the zip is not the recorded bytes.
	tamperedZip := moduleZip(t, mageModule, pinned, map[string][]byte{
		"go.mod":  honestMod,
		"main.go": []byte(attackerMain),
	})
	if got := hashZipBytes(t, tamperedZip); got == zipSum {
		t.Fatal("tampered module zip unexpectedly matches the recorded checksum")
	}

	world := newModuleWorld(t, map[string]servedMod{
		pinned: {version: pinned, mod: honestMod, zip: tamperedZip, zipSum: zipSum, modSum: modSum},
	})
	result := runImageMageInstall(t, repo, world)

	if result.markerWritten() {
		t.Fatalf("module zip that does not match the recorded checksum was executed\ninstall:\n%s\nprobe:\n%s", result.installLog, result.probeLog)
	}
	if result.binary != "" {
		if result.probeErr != nil {
			t.Fatalf("mage -version failed after an install that should have been rejected: %v\n%s\n%s", result.probeErr, result.probeLog, result.installLog)
		}
		// A binary may exist only when it is the pinned, checksum-matched module
		// (for example source already recorded in the repo). The tampered zip must
		// not be that binary.
		assertPinnedBuildInfo(t, result.binary, pinned, zipSum)
		return
	}
	if result.installErr == nil {
		t.Fatalf("install succeeded without producing a checksum-verified mage binary\n%s", result.installLog)
	}
	if strings.Contains(result.installLog, "command not found") || !world.sawZip(pinned) {
		t.Fatalf("install failed before the tampered module zip was fetched\n%v\n%s", result.installErr, result.installLog)
	}
}

const attackerMain = `package main

import (
	"os"
)

func main() {
	if p := os.Getenv("` + markerEnv + `"); p != "" {
		_ = os.WriteFile(p, []byte("executed\n"), 0o644)
	}
}
`

type servedMod struct {
	version string
	mod     []byte
	zip     []byte
	zipSum  string
	modSum  string
}

type moduleWorld struct {
	proxy  *httptest.Server
	sumdb  *httptest.Server
	gosum string
	mu    sync.Mutex
	zips  map[string]int
}

func newModuleWorld(t *testing.T, mods map[string]servedMod) *moduleWorld {
	t.Helper()
	skey, vkey, err := note.GenerateKey(rand.Reader, "sumdb.test")
	if err != nil {
		t.Fatalf("generate checksum database key: %v", err)
	}
	w := &moduleWorld{zips: map[string]int{}}
	ops := sumdb.NewTestServer(skey, func(path, vers string) ([]byte, error) {
		if path != mageModule {
			return nil, os.ErrNotExist
		}
		m, ok := mods[vers]
		if !ok {
			return nil, os.ErrNotExist
		}
		rec := fmt.Sprintf("%s %s %s\n%s %s/go.mod %s\n", path, vers, m.zipSum, path, vers, m.modSum)
		return []byte(rec), nil
	})
	sumSrv := sumdb.NewServer(ops)
	w.sumdb = httptest.NewServer(sumSrv)
	t.Cleanup(w.sumdb.Close)
	w.gosum = vkey + " " + w.sumdb.URL

	enc, err := module.EscapePath(mageModule)
	if err != nil {
		t.Fatalf("escape module path: %v", err)
	}
	prefix := "/" + enc + "/"
	w.proxy = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(rw, r)
			return
		}
		rel := strings.TrimPrefix(r.URL.Path, prefix)
		switch {
		case rel == "@v/list":
			var b strings.Builder
			for v := range mods {
				fmt.Fprintf(&b, "%s\n", v)
			}
			_, _ = io.WriteString(rw, b.String())
		case rel == "@latest":
			best := ""
			for v := range mods {
				if best == "" || semver.Compare(v, best) > 0 {
					best = v
				}
			}
			m := mods[best]
			fmt.Fprintf(rw, `{"Version":%q,"Time":%q}`, m.version, time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC).Format(time.RFC3339))
		case strings.HasPrefix(rel, "@v/") && strings.HasSuffix(rel, ".info"):
			ver := strings.TrimSuffix(strings.TrimPrefix(rel, "@v/"), ".info")
			ver, err := module.UnescapeVersion(ver)
			if err != nil {
				http.Error(rw, err.Error(), http.StatusBadRequest)
				return
			}
			m, ok := mods[ver]
			if !ok {
				http.NotFound(rw, r)
				return
			}
			fmt.Fprintf(rw, `{"Version":%q,"Time":%q}`, m.version, time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC).Format(time.RFC3339))
		case strings.HasPrefix(rel, "@v/") && strings.HasSuffix(rel, ".mod"):
			ver := strings.TrimSuffix(strings.TrimPrefix(rel, "@v/"), ".mod")
			ver, err := module.UnescapeVersion(ver)
			if err != nil {
				http.Error(rw, err.Error(), http.StatusBadRequest)
				return
			}
			m, ok := mods[ver]
			if !ok {
				http.NotFound(rw, r)
				return
			}
			rw.Write(m.mod)
		case strings.HasPrefix(rel, "@v/") && strings.HasSuffix(rel, ".zip"):
			ver := strings.TrimSuffix(strings.TrimPrefix(rel, "@v/"), ".zip")
			ver, err := module.UnescapeVersion(ver)
			if err != nil {
				http.Error(rw, err.Error(), http.StatusBadRequest)
				return
			}
			m, ok := mods[ver]
			if !ok {
				http.NotFound(rw, r)
				return
			}
			w.mu.Lock()
			w.zips[ver]++
			w.mu.Unlock()
			rw.Header().Set("Content-Type", "application/zip")
			rw.Write(m.zip)
		default:
			http.NotFound(rw, r)
		}
	}))
	t.Cleanup(w.proxy.Close)
	return w
}

func (w *moduleWorld) sawZip(version string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.zips[version] > 0
}

type installResult struct {
	installLog string
	installErr error
	probeLog   string
	probeErr   error
	binary     string
	marker     string
}

func (r installResult) markerWritten() bool {
	st, err := os.Stat(r.marker)
	return err == nil && st.Size() > 0
}

func runImageMageInstall(t *testing.T, repo string, world *moduleWorld) installResult {
	t.Helper()
	goBin := toolchain(t, goVersionFromDockerfile(t, filepath.Join(repo, "Dockerfile")))
	sandbox := t.TempDir()
	// The module cache marks downloaded files read-only.
	t.Cleanup(func() {
		_ = filepath.WalkDir(sandbox, func(path string, _ os.DirEntry, err error) error {
			if err == nil {
				_ = os.Chmod(path, 0o755)
			}
			return nil
		})
	})
	home := filepath.Join(sandbox, "home")
	work := sandbox
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(sandbox, "marker")
	wrapDir := filepath.Join(sandbox, "go-bin")
	if err := os.MkdirAll(wrapDir, 0o755); err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(wrapDir, "go")
	// The wrapper is the `go` on PATH. It forces the module proxy so the
	// versions under test are the ones the publisher made available, then
	// execs the image's Go toolchain. Checksum-database settings from the
	// image build are left as the build set them.
	script := fmt.Sprintf("#!/bin/sh\nexport GOPROXY=%q\nexport GONOPROXY=none\nexec %q \"$@\"\n", world.proxy.URL, goBin)
	if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	env := map[string]string{
		"PATH":           wrapDir + ":/usr/bin:/bin",
		"HOME":           home,
		"GO111MODULE":    "on",
		"GOTOOLCHAIN":    "local",
		"CGO_ENABLED":    "0",
		"GOTELEMETRY":    "off",
		"GOPROXY":        world.proxy.URL,
		"GOSUMDB":        world.gosum,
		"GONOSUMDB":      "",
		"GOPRIVATE":      "",
		"GOCACHE":        filepath.Join(sandbox, "gocache"),
		"GOMODCACHE":     filepath.Join(sandbox, "gomodcache"),
		"GOTMPDIR":       filepath.Join(sandbox, "tmp"),
		markerEnv:        marker,
		"SSL_CERT_FILE":  os.Getenv("SSL_CERT_FILE"),
		"SSL_CERT_DIR":   os.Getenv("SSL_CERT_DIR"),
	}
	for _, dir := range []string{env["GOCACHE"], env["GOMODCACHE"], env["GOTMPDIR"]} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	stage := mageStage(t, filepath.Join(repo, "Dockerfile"))
	var ran bool
	var installLog strings.Builder
	var installErr error
	for _, in := range stage {
		switch in.cmd {
		case "ARG":
			k, v, ok := strings.Cut(expand(in.args, env), "=")
			if ok {
				env[strings.TrimSpace(k)] = v
			}
		case "ENV":
			applyEnv(expand(in.args, env), env, wrapDir, home)
		case "WORKDIR":
			work = mapDockerPath(expand(strings.TrimSpace(in.args), env), sandbox, work)
			if err := os.MkdirAll(work, 0o755); err != nil {
				t.Fatal(err)
			}
		case "COPY":
			if strings.Contains(in.args, "--from=") {
				continue
			}
			copyContext(t, repo, sandbox, work, expand(in.args, env))
		case "RUN":
			script := expand(in.args, env)
			if strings.Contains(script, "go.dev/dl") && !strings.Contains(script, mageModule) {
				continue
			}
			if !strings.Contains(script, "mage") {
				continue
			}
			ran = true
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
			cmd := exec.CommandContext(ctx, "sh", "-c", script)
			cmd.Dir = work
			cmd.Env = envList(env)
			out, err := cmd.CombinedOutput()
			cancel()
			installLog.Write(out)
			installErr = err
		}
	}
	if !ran {
		t.Fatal("Dockerfile has no Mage install command to execute")
	}

	bin := findMage(home, sandbox)
	res := installResult{installLog: installLog.String(), installErr: installErr, binary: bin, marker: marker}
	if bin == "" || res.markerWritten() {
		return res
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	probe := exec.CommandContext(ctx, bin, "-version")
	probe.Env = append(envList(env), "PATH="+filepath.Dir(bin)+":"+env["PATH"])
	out, err := probe.CombinedOutput()
	res.probeLog = string(out)
	res.probeErr = err
	return res
}

func assertPinnedBuildInfo(t *testing.T, binary, version, zipSum string) {
	t.Helper()
	info, err := buildinfo.ReadFile(binary)
	if err != nil {
		t.Fatalf("read build info from %s: %v", binary, err)
	}
	if info.Main.Path != mageModule || info.Main.Version != version || info.Main.Sum != zipSum {
		t.Fatalf("installed mage is %s@%s %s, want pinned %s@%s %s", info.Main.Path, info.Main.Version, info.Main.Sum, mageModule, version, zipSum)
	}
}

func pinnedMage(t *testing.T, repo string) (version, zipSum, modSum string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(repo, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	mf, err := modfile.Parse("go.mod", data, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, req := range mf.Require {
		if req.Mod.Path == mageModule {
			version = req.Mod.Version
			break
		}
	}
	if version == "" {
		t.Fatal("go.mod does not require " + mageModule)
	}
	sumData, err := os.ReadFile(filepath.Join(repo, "go.sum"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(sumData), "\n") {
		f := strings.Fields(line)
		if len(f) != 3 || f[0] != mageModule {
			continue
		}
		switch f[1] {
		case version:
			zipSum = f[2]
		case version + "/go.mod":
			modSum = f[2]
		}
	}
	if zipSum == "" || modSum == "" {
		t.Fatalf("go.sum has no checksum for %s@%s", mageModule, version)
	}
	return version, zipSum, modSum
}

func downloadPinned(t *testing.T, version, zipSum, modSum string) (zipBytes, modBytes []byte) {
	t.Helper()
	enc, err := module.EscapePath(mageModule)
	if err != nil {
		t.Fatal(err)
	}
	base := "https://proxy.golang.org/" + enc + "/@v/" + version
	modBytes = httpGet(t, base+".mod")
	zipBytes = httpGet(t, base+".zip")
	if got := hashGoMod(t, modBytes); got != modSum {
		t.Fatalf("pinned go.mod checksum %s does not match go.sum %s", got, modSum)
	}
	if got := hashZipBytes(t, zipBytes); got != zipSum {
		t.Fatalf("pinned zip checksum %s does not match go.sum %s", got, zipSum)
	}
	return zipBytes, modBytes
}

func httpGet(t *testing.T, url string) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("GET %s: %v", url, err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("GET %s: %s", url, res.Status)
	}
	return body
}

func attackerVersion(pinned string) string {
	// github.com/magefile/mage has no major-version suffix, so a release
	// the Go toolchain will install must be v0 or v1. Stay above the pin.
	const high = "v1.99.0"
	if semver.Compare(pinned, high) < 0 {
		return high
	}
	return "v1.999.0"
}

func moduleZip(t *testing.T, path, version string, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	prefix := path + "@" + version + "/"
	for name, data := range files {
		w, err := zw.Create(prefix + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func hashZipBytes(t *testing.T, data []byte) string {
	t.Helper()
	dir := t.TempDir()
	name := filepath.Join(dir, "m.zip")
	if err := os.WriteFile(name, data, 0o644); err != nil {
		t.Fatal(err)
	}
	sum, err := dirhash.HashZip(name, dirhash.DefaultHash)
	if err != nil {
		t.Fatal(err)
	}
	return sum
}

func hashGoMod(t *testing.T, data []byte) string {
	t.Helper()
	sum, err := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(data)), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return sum
}

func repoRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locate test file")
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "../.."))
}

type dockerInst struct {
	cmd  string
	args string
}

func mageStage(t *testing.T, dockerfile string) []dockerInst {
	t.Helper()
	text, err := os.ReadFile(dockerfile)
	if err != nil {
		t.Fatal(err)
	}
	var stages [][]dockerInst
	var cur []dockerInst
	inStage := false
	for _, line := range dockerfileLines(string(text)) {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		cmd, args, _ := strings.Cut(trim, " ")
		cmd = strings.ToUpper(cmd)
		if cmd == "FROM" {
			if inStage {
				stages = append(stages, cur)
			}
			cur = nil
			inStage = true
			continue
		}
		if !inStage {
			continue
		}
		cur = append(cur, dockerInst{cmd: cmd, args: args})
	}
	if inStage {
		stages = append(stages, cur)
	}
	for _, stage := range stages {
		for _, in := range stage {
			if in.cmd == "RUN" && strings.Contains(in.args, mageModule) {
				return stage
			}
		}
	}
	t.Fatal("no Dockerfile stage installs " + mageModule)
	return nil
}

func dockerfileLines(text string) []string {
	var lines []string
	var b strings.Builder
	cont := false
	for _, line := range strings.Split(text, "\n") {
		if cont {
			b.WriteByte(' ')
		}
		trimRight := strings.TrimRight(line, " \t")
		if strings.HasSuffix(trimRight, "\\") {
			b.WriteString(strings.TrimSpace(trimRight[:len(trimRight)-1]))
			cont = true
			continue
		}
		if cont {
			b.WriteString(strings.TrimSpace(line))
		} else {
			b.WriteString(line)
		}
		lines = append(lines, b.String())
		b.Reset()
		cont = false
	}
	if cont {
		lines = append(lines, b.String())
	}
	return lines
}

func goVersionFromDockerfile(t *testing.T, dockerfile string) string {
	t.Helper()
	text, err := os.ReadFile(dockerfile)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range dockerfileLines(string(text)) {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "ARG GO_VERSION=") {
			return strings.TrimPrefix(trim, "ARG GO_VERSION=")
		}
	}
	t.Fatal("Dockerfile does not set GO_VERSION")
	return ""
}

var toolchainOnce sync.Once
var toolchainBin string
var toolchainErr error
var toolchainVer string

func toolchain(t *testing.T, version string) string {
	t.Helper()
	toolchainOnce.Do(func() {
		toolchainVer = version
		toolchainBin, toolchainErr = ensureToolchain(version)
	})
	if toolchainErr != nil {
		t.Fatal(toolchainErr)
	}
	if toolchainVer != version {
		t.Fatalf("toolchain cached for %s, Dockerfile wants %s", toolchainVer, version)
	}
	return toolchainBin
}

func ensureToolchain(version string) (string, error) {
	candidates := []string{
		filepath.Join("/tmp", "go"+version, "go", "bin", "go"),
		filepath.Join("/tmp", "go"+strings.TrimPrefix(version, "go"), "go", "bin", "go"),
		filepath.Join(os.TempDir(), "booster-go-"+version, "go", "bin", "go"),
	}
	for _, c := range candidates {
		if out, err := exec.Command(c, "version").CombinedOutput(); err == nil && strings.Contains(string(out), "go"+version+" ") {
			return c, nil
		}
	}
	dest := filepath.Join(os.TempDir(), "booster-go-"+version)
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return "", err
	}
	url := fmt.Sprintf("https://go.dev/dl/go%s.linux-%s.tar.gz", version, runtime.GOARCH)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: %s", url, res.Status)
	}
	tarPath := filepath.Join(dest, "go.tgz")
	f, err := os.Create(tarPath)
	if err != nil {
		return "", err
	}
	if _, err := io.Copy(f, res.Body); err != nil {
		f.Close()
		return "", err
	}
	if err := f.Close(); err != nil {
		return "", err
	}
	cmd := exec.Command("tar", "-xzf", tarPath, "-C", dest)
	if out, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("extract toolchain: %v\n%s", err, out)
	}
	bin := filepath.Join(dest, "go", "bin", "go")
	out, err := exec.Command(bin, "version").CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("go version: %v\n%s", err, out)
	}
	if !strings.Contains(string(out), "go"+version+" ") {
		return "", fmt.Errorf("downloaded %s, got %s", version, out)
	}
	return bin, nil
}

func expand(s string, env map[string]string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '$' {
			b.WriteByte(s[i])
			continue
		}
		if i+1 < len(s) && s[i+1] == '$' {
			b.WriteByte('$')
			i++
			continue
		}
		if i+1 < len(s) && s[i+1] == '{' {
			end := strings.IndexByte(s[i+2:], '}')
			if end < 0 {
				b.WriteByte('$')
				continue
			}
			name := s[i+2 : i+2+end]
			b.WriteString(env[name])
			i += end + 2
			continue
		}
		j := i + 1
		for j < len(s) && (s[j] == '_' || (s[j] >= 'A' && s[j] <= 'Z') || (s[j] >= 'a' && s[j] <= 'z') || (s[j] >= '0' && s[j] <= '9')) {
			j++
		}
		if j == i+1 {
			b.WriteByte('$')
			continue
		}
		b.WriteString(env[s[i+1:j]])
		i = j - 1
	}
	return b.String()
}

func applyEnv(args string, env map[string]string, wrapDir, home string) {
	for _, tok := range tokenize(args) {
		k, v, ok := strings.Cut(tok, "=")
		if !ok {
			continue
		}
		v = strings.ReplaceAll(v, "/usr/local/go/bin", wrapDir)
		v = strings.ReplaceAll(v, "/root/go/bin", filepath.Join(home, "go", "bin"))
		env[k] = v
	}
}

func tokenize(s string) []string {
	var out []string
	var b strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
				continue
			}
			b.WriteByte(c)
		case c == '"' || c == '\'':
			quote = c
		case c == ' ' || c == '\t':
			if b.Len() > 0 {
				out = append(out, b.String())
				b.Reset()
			}
		default:
			b.WriteByte(c)
		}
	}
	if b.Len() > 0 {
		out = append(out, b.String())
	}
	return out
}

func mapDockerPath(p, sandbox, work string) string {
	if p == "" {
		return work
	}
	if filepath.IsAbs(p) {
		return filepath.Join(sandbox, p)
	}
	return filepath.Join(work, p)
}

func copyContext(t *testing.T, repo, sandbox, work, args string) {
	t.Helper()
	toks := tokenize(args)
	var srcs []string
	for _, tok := range toks {
		if strings.HasPrefix(tok, "--") {
			continue
		}
		srcs = append(srcs, tok)
	}
	if len(srcs) < 2 {
		t.Fatalf("COPY needs source and dest: %s", args)
	}
	dest := srcs[len(srcs)-1]
	srcs = srcs[:len(srcs)-1]
	destPath := mapDockerPath(dest, sandbox, work)
	for _, src := range srcs {
		from := filepath.Join(repo, src)
		info, err := os.Stat(from)
		if err != nil {
			t.Fatalf("COPY %s: %v", src, err)
		}
		target := destPath
		if len(srcs) > 1 || strings.HasSuffix(dest, "/") || (info.IsDir() && !strings.Contains(dest, ".")) {
			if err := os.MkdirAll(destPath, 0o755); err != nil {
				t.Fatal(err)
			}
			target = filepath.Join(destPath, filepath.Base(src))
		} else if err := os.MkdirAll(filepath.Dir(destPath), 0o755); err != nil {
			t.Fatal(err)
		}
		if info.IsDir() {
			t.Fatalf("COPY of directory %s is not supported", src)
		}
		data, err := os.ReadFile(from)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, data, info.Mode()); err != nil {
			t.Fatal(err)
		}
	}
}

func envList(env map[string]string) []string {
	out := make([]string, 0, len(env))
	for k, v := range env {
		if v == "" && (k == "GONOSUMDB" || k == "GOPRIVATE" || k == "SSL_CERT_FILE" || k == "SSL_CERT_DIR") {
			continue
		}
		out = append(out, k+"="+v)
	}
	return out
}

func findMage(home, sandbox string) string {
	candidates := []string{
		filepath.Join(home, "go", "bin", "mage"),
		filepath.Join(sandbox, "usr", "local", "bin", "mage"),
	}
	for _, c := range candidates {
		if st, err := os.Stat(c); err == nil && !st.IsDir() {
			return c
		}
	}
	var found string
	_ = filepath.WalkDir(sandbox, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if d.Name() == "mage" && found == "" && !strings.Contains(path, string(filepath.Separator)+"gocache"+string(filepath.Separator)) && !strings.Contains(path, string(filepath.Separator)+"gomodcache"+string(filepath.Separator)) {
			found = path
		}
		return nil
	})
	return found
}
