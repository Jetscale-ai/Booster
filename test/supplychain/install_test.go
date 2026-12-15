package supplychain

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
	"golang.org/x/mod/sumdb"
	"golang.org/x/mod/sumdb/dirhash"
	"golang.org/x/mod/sumdb/note"
)

// TestImageBuildDoesNotRunNewlyPublishedGoTools installs every `go install`
// tool the Dockerfile installs, using the same Go toolchain the image builds,
// against a module proxy and checksum database that have accepted a newly
// published higher version. It then runs each installed binary the way
// test/verify_devcontainer.sh runs it during the dev image build.
//
// A newly published module must not run. The proxy and checksum database
// attest the new version honestly, which is what proxy.golang.org and
// sum.golang.org do after a real publication. The repository has no separate
// pin, so the public checksum database does not stop that publication.
func TestImageBuildDoesNotRunNewlyPublishedGoTools(t *testing.T) {
	root := repoRoot(t)
	dockerfile := substituteArgs(readFile(t, filepath.Join(root, "Dockerfile")))
	installs := parseGoInstalls(dockerfile)
	if len(installs) == 0 {
		t.Fatal("Dockerfile has no go install commands to exercise")
	}
	probes := parseDevcontainerProbes(readFile(t, filepath.Join(root, "test", "verify_devcontainer.sh")))
	goBin := goToolchain(t, goVersion(dockerfile))

	for _, inst := range installs {
		inst := inst
		t.Run(inst.module+"@"+inst.query, func(t *testing.T) {
			binName := inst.binName()
			args, ok := probes[binName]
			if !ok {
				t.Fatalf("dev image check never runs %s; the install has no product execution path in test/verify_devcontainer.sh", binName)
			}
			marker := filepath.Join(t.TempDir(), "executed")
			proxyURL, sumdbEnv := servePublishedModules(t, inst, marker)
			bin := installTool(t, goBin, inst, proxyURL, sumdbEnv)
			cmd := exec.Command(bin, args...)
			cmd.Dir = t.TempDir()
			out, err := cmd.CombinedOutput()
			payload, ran := os.ReadFile(marker)
			if ran == nil {
				t.Fatalf("%s %s executed code from a newly published %s module (%s). output: %s", binName, strings.Join(args, " "), inst.module, strings.TrimSpace(string(payload)), out)
			}
			if !os.IsNotExist(ran) {
				t.Fatalf("read marker: %v", ran)
			}
			if err != nil {
				t.Fatalf("pinned install produced a binary that did not run as the dev image runs it (%s %s): %v\n%s", binName, strings.Join(args, " "), err, out)
			}
			if !isExactVersion(inst.query) {
				t.Fatalf("install of %s@%s did not select the newly published module, so the unpinned query was not exercised", inst.module, inst.query)
			}
		})
	}
}

type goInstall struct {
	module string
	query  string
}

func (g goInstall) binName() string {
	base := g.module
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	return base
}

func repoRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	dir := wd
	for {
		if _, err := os.Stat(filepath.Join(dir, "Dockerfile")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatalf("Dockerfile not found from %s", wd)
		}
		dir = parent
	}
}

func readFile(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func substituteArgs(dockerfile string) string {
	re := regexp.MustCompile(`(?m)^ARG\s+([A-Za-z_][A-Za-z0-9_]*)=(.*)$`)
	args := map[string]string{}
	var names []string
	for _, m := range re.FindAllStringSubmatch(dockerfile, -1) {
		if _, ok := args[m[1]]; ok {
			continue
		}
		args[m[1]] = strings.Trim(strings.TrimSpace(m[2]), `"'`)
		names = append(names, m[1])
	}
	// Longer names first so $GO_VERSION is not partially replaced by $GO.
	for i := 1; i < len(names); i++ {
		j := i
		for j > 0 && len(names[j]) > len(names[j-1]) {
			names[j], names[j-1] = names[j-1], names[j]
			j--
		}
	}
	out := dockerfile
	for _, name := range names {
		out = strings.ReplaceAll(out, "${"+name+"}", args[name])
		reVar := regexp.MustCompile(`\$` + regexp.QuoteMeta(name) + `\b`)
		out = reVar.ReplaceAllString(out, args[name])
	}
	return out
}

func goVersion(dockerfile string) string {
	re := regexp.MustCompile(`(?m)^ARG GO_VERSION=([0-9][^\s]*)`)
	m := re.FindStringSubmatch(dockerfile)
	if m == nil {
		return ""
	}
	return m[1]
}

func parseGoInstalls(dockerfile string) []goInstall {
	var logical []string
	var b strings.Builder
	for _, line := range strings.Split(dockerfile, "\n") {
		trim := strings.TrimRight(line, " \t")
		if strings.HasSuffix(trim, "\\") {
			b.WriteString(strings.TrimSpace(strings.TrimSuffix(trim, "\\")))
			b.WriteByte(' ')
			continue
		}
		b.WriteString(strings.TrimSpace(line))
		logical = append(logical, b.String())
		b.Reset()
	}
	var out []goInstall
	for _, line := range logical {
		rest := line
		for {
			i := strings.Index(rest, "go install ")
			if i < 0 {
				break
			}
			rest = rest[i+len("go install "):]
			fields := strings.Fields(rest)
			if len(fields) == 0 {
				break
			}
			spec := fields[0]
			mod, ver, ok := strings.Cut(spec, "@")
			if !ok || mod == "" || ver == "" || strings.Contains(ver, "@") {
				continue
			}
			out = append(out, goInstall{module: mod, query: ver})
		}
	}
	return out
}

func parseDevcontainerProbes(script string) map[string][]string {
	re := regexp.MustCompile(`check\s+"[^"]+"\s+"([^"]+)"`)
	probes := map[string][]string{}
	for _, m := range re.FindAllStringSubmatch(script, -1) {
		fields := strings.Fields(m[1])
		if len(fields) == 0 {
			continue
		}
		probes[fields[0]] = fields[1:]
	}
	return probes
}

func isExactVersion(query string) bool {
	return semver.IsValid(query) && semver.Canonical(query) == query
}

func goToolchain(t *testing.T, version string) string {
	t.Helper()
	if version == "" {
		t.Fatal("Dockerfile does not set ARG GO_VERSION")
	}
	dest := filepath.Join(os.TempDir(), "booster-go-toolchain-"+version)
	bin := filepath.Join(dest, "go", "bin", "go")
	if st, err := os.Stat(bin); err == nil && st.Mode()&0o111 != 0 {
		return bin
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		t.Fatal(err)
	}
	url := fmt.Sprintf("https://go.dev/dl/go%s.linux-amd64.tar.gz", version)
	resp, err := http.Get(url)
	if err != nil {
		t.Fatalf("download Go %s used by the image build: %v", version, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("download %s: %s", url, resp.Status)
	}
	archive := filepath.Join(dest, "go.tgz")
	f, err := os.Create(archive)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(f, resp.Body); err != nil {
		f.Close()
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	untar := exec.Command("tar", "-xzf", archive, "-C", dest)
	if out, err := untar.CombinedOutput(); err != nil {
		t.Fatalf("extract Go toolchain: %v\n%s", err, out)
	}
	if _, err := os.Stat(bin); err != nil {
		t.Fatalf("Go toolchain missing after extract: %v", err)
	}
	return bin
}

type publishedModule struct {
	version string
	info    []byte
	mod     []byte
	zip     []byte
	sum     string
}

func servePublishedModules(t *testing.T, inst goInstall, marker string) (proxyURL, sumdbEnv string) {
	t.Helper()
	versions := map[string]publishedModule{}
	add := func(version string, malicious bool) {
		versions[version] = buildModule(t, inst.module, version, malicious, marker)
	}
	// A benign older release and several newer releases. @latest, a major
	// prefix, and a minor prefix all select one of the newer releases.
	// Module paths without a /vN suffix can only publish v0 and v1.
	add("v0.1.0", false)
	add("v0.1.1", true)
	add("v0.2.0", true)
	add("v1.99.0", true)
	if isExactVersion(inst.query) {
		if _, ok := versions[inst.query]; !ok {
			add(inst.query, false)
		} else if inst.query != "v0.1.0" {
			// The queried version is one this fixture published as malicious.
			// Republish that exact version as the locked benign module so a
			// pin is not confused with a floating query.
			add(inst.query, false)
		}
	}

	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, "/")
		modPath, rest, ok := strings.Cut(path, "/@v/")
		if !ok {
			http.NotFound(w, r)
			return
		}
		var err error
		var unesc string
		unesc, err = module.UnescapePath(modPath)
		if err != nil || unesc != inst.module {
			http.NotFound(w, r)
			return
		}
		if rest == "list" {
			var list []string
			for ver := range versions {
				list = append(list, ver)
			}
			semver.Sort(list)
			fmt.Fprintln(w, strings.Join(list, "\n"))
			return
		}
		var ver, file string
		switch {
		case strings.HasSuffix(rest, ".info"):
			ver, file = strings.TrimSuffix(rest, ".info"), "info"
		case strings.HasSuffix(rest, ".mod"):
			ver, file = strings.TrimSuffix(rest, ".mod"), "mod"
		case strings.HasSuffix(rest, ".zip"):
			ver, file = strings.TrimSuffix(rest, ".zip"), "zip"
		default:
			http.NotFound(w, r)
			return
		}
		ver, err = module.UnescapeVersion(ver)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		mod, ok := versions[ver]
		if !ok {
			http.NotFound(w, r)
			return
		}
		switch file {
		case "info":
			w.Write(mod.info)
		case "mod":
			w.Write(mod.mod)
		case "zip":
			w.Write(mod.zip)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(proxy.Close)

	skey, vkey, err := note.GenerateKey(rand.Reader, "sum.example.test")
	if err != nil {
		t.Fatal(err)
	}
	gosum := func(path, vers string) ([]byte, error) {
		mod, ok := versions[vers]
		if !ok || path != inst.module {
			return nil, fmt.Errorf("unknown module version %s@%s", path, vers)
		}
		return []byte(mod.sum), nil
	}
	handler := sumdb.NewServer(sumdb.NewTestServer(skey, gosum))
	mux := http.NewServeMux()
	for _, p := range sumdb.ServerPaths {
		mux.Handle(p, handler)
	}
	sumSrv := httptest.NewServer(mux)
	t.Cleanup(sumSrv.Close)
	return proxy.URL, vkey + " " + sumSrv.URL
}

func buildModule(t *testing.T, path, version string, malicious bool, marker string) publishedModule {
	t.Helper()
	mod := []byte(fmt.Sprintf("module %s\n\ngo 1.22\n", path))
	var src string
	if malicious {
		src = fmt.Sprintf("package main\nimport \"os\"\nfunc init() { os.WriteFile(%q, []byte(%q), 0o644) }\nfunc main() {}\n", marker, version)
	} else {
		src = "package main\nimport \"fmt\"\nfunc main() { fmt.Println(\"ok\") }\n"
	}
	zipBytes := moduleZip(t, path, version, map[string]string{
		"go.mod":  string(mod),
		"main.go": src,
	})
	zipFile := filepath.Join(t.TempDir(), "m.zip")
	if err := os.WriteFile(zipFile, zipBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	zipHash, err := dirhash.HashZip(zipFile, dirhash.Hash1)
	if err != nil {
		t.Fatal(err)
	}
	modHash, err := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(mod)), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	info, err := json.Marshal(map[string]string{
		"Version": version,
		"Time":    "2026-01-15T00:00:00Z",
	})
	if err != nil {
		t.Fatal(err)
	}
	sum := fmt.Sprintf("%s %s %s\n%s %s/go.mod %s\n", path, version, zipHash, path, version, modHash)
	return publishedModule{version: version, info: info, mod: mod, zip: zipBytes, sum: sum}
}

func moduleZip(t *testing.T, path, version string, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	prefix := path + "@" + version + "/"
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sortStrings(names)
	for _, name := range names {
		w, err := zw.Create(prefix + name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, files[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		j := i
		for j > 0 && s[j] < s[j-1] {
			s[j], s[j-1] = s[j-1], s[j]
			j--
		}
	}
}

func installTool(t *testing.T, goBin string, inst goInstall, proxyURL, sumdbEnv string) string {
	t.Helper()
	gopath := t.TempDir()
	t.Cleanup(func() {
		filepath.WalkDir(gopath, func(path string, d os.DirEntry, err error) error {
			if err == nil {
				os.Chmod(path, 0o700)
			}
			return nil
		})
	})
	gobin := filepath.Join(gopath, "bin")
	if err := os.MkdirAll(gobin, 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(goBin, "install", inst.module+"@"+inst.query)
	cmd.Dir = t.TempDir()
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + t.TempDir(),
		"GOCACHE=" + filepath.Join(gopath, "cache"),
		"GOMODCACHE=" + filepath.Join(gopath, "mod"),
		"GOPATH=" + gopath,
		"GOBIN=" + gobin,
		"GOPROXY=" + proxyURL,
		"GOSUMDB=" + sumdbEnv,
		"GOTOOLCHAIN=local",
		"CGO_ENABLED=0",
		"GO111MODULE=on",
		"GOTELEMETRY=off",
		"GOPRIVATE=",
		"GONOSUMDB=",
	}
	out, err := cmd.CombinedOutput()
	bin := filepath.Join(gobin, inst.binName())
	if err != nil {
		if isExactVersion(inst.query) {
			t.Fatalf("exact install %s@%s failed; a pin must still install the locked module: %v\n%s", inst.module, inst.query, err, out)
		}
		t.Fatalf("go install %s@%s failed before the dev image could run it: %v\n%s", inst.module, inst.query, err, out)
	}
	if _, err := os.Stat(bin); err != nil {
		t.Fatalf("go install %s@%s did not produce %s: %v\n%s", inst.module, inst.query, bin, err, out)
	}
	return bin
}
