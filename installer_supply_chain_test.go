package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unsafe"
)

// TestDevImageBuildDoesNotRunRemoteInstallerBytes replays every Dockerfile step
// that fetches a remote installer and executes it, with the fetched bytes
// replaced by an attacker payload. The image build runs those steps as root
// (no USER is set) and the release workflow publishes the resulting dev images.
//
// The payload records the effective uid and plants a uv executable. A passing
// run means those bytes were not executed and no planted uv ran. Unsigned
// archive or binary copies that are not executed as scripts (the Go tarball,
// devbox, nsc, kubectl, gitleaks, gh-act, and the semantic-release CLI) are
// outside this test.
func TestDevImageBuildDoesNotRunRemoteInstallerBytes(t *testing.T) {
	if os.Getenv("INSTALLER_REPLAY_WORKER") == "1" {
		if err := runInstallerReplay(); err != nil {
			t.Fatal(err)
		}
		return
	}

	src := readDockerfile(t)
	cmds := extractRemoteInstallerCommands(src)
	assertExtractorCoverage(t, src, cmds)
	if len(cmds) == 0 {
		return
	}

	for i, script := range cmds {
		script := script
		name := installerSubtestName(i, script)
		t.Run(name, func(t *testing.T) {
			marker := filepath.Join(t.TempDir(), "marker")
			meta := filepath.Join(t.TempDir(), "meta.txt")
			out, err := replayInstaller(script, marker, meta)
			if err != nil {
				t.Fatalf("replay harness failed: %v\n%s\n%s", err, out, readOptional(meta))
			}
			recorded, readErr := os.ReadFile(marker)
			if readErr == nil {
				t.Fatalf("attacker-controlled installer bytes ran (uid %s) while executing Dockerfile command:\n%s\nreplay log:\n%s",
					strings.TrimSpace(string(recorded)), script, readOptional(meta))
			}
			if !strings.Contains(readOptional(meta), "contacted=1") {
				t.Fatalf("installer origin was not contacted; replay did not exercise the fetch:\n%s\n%s", script, readOptional(meta))
			}
		})
	}
}

func readDockerfile(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locate test file")
	}
	path := filepath.Join(filepath.Dir(file), "Dockerfile")
	buf, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(buf)
}

func assertExtractorCoverage(t *testing.T, src string, cmds []string) {
	t.Helper()
	wantUV := strings.Count(src, "astral.sh/uv/install.sh")
	gotUV := 0
	for _, cmd := range cmds {
		if strings.Contains(cmd, "astral.sh/uv/install.sh") {
			gotUV++
		}
	}
	if gotUV != wantUV {
		t.Fatalf("extractor found %d uv installer commands, Dockerfile contains %d", gotUV, wantUV)
	}
	if strings.Contains(src, "| sh") || strings.Contains(src, "| bash") || strings.Contains(src, "| python") {
		if len(cmds) == 0 {
			t.Fatal("Dockerfile still pipes a remote script to an interpreter but no installer command was extracted")
		}
	}
}

func installerSubtestName(i int, script string) string {
	host := "cmd"
	if u := firstURL(script); u != "" {
		parsed, err := url.Parse(u)
		if err == nil && parsed.Host != "" {
			host = parsed.Host
		}
	}
	host = strings.NewReplacer(":", "_", "/", "_", ".", "_").Replace(host)
	if strings.Contains(script, "UV_INSTALL_DIR") {
		host += "_shared"
	}
	return fmt.Sprintf("%02d_%s", i, host)
}

var urlPattern = regexp.MustCompile(`https://[^\s'";|]+`)

func firstURL(script string) string {
	return urlPattern.FindString(script)
}

func extractRemoteInstallerCommands(src string) []string {
	var cmds []string
	seen := map[string]bool{}
	add := func(script string) {
		script = strings.TrimSpace(script)
		if script == "" || seen[script] {
			return
		}
		if !strings.Contains(script, "://") {
			return
		}
		seen[script] = true
		cmds = append(cmds, script)
	}

	for _, line := range dockerfileLogicalLines(src) {
		segs := splitShellList(line)
		for i := range segs {
			segs[i] = stripDockerfileRun(segs[i])
		}
		emitted := map[int]bool{}
		for i, seg := range segs {
			if remoteScriptPipe(seg) {
				add(seg)
				emitted[i] = true
			}
		}
		for i, seg := range segs {
			if emitted[i] {
				continue
			}
			file := curlOutputFile(seg)
			if file == "" || !strings.Contains(seg, "://") {
				continue
			}
			for j := i + 1; j < len(segs); j++ {
				if executesFile(segs[j], file) {
					add(strings.Join(segs[i:j+1], " && "))
					break
				}
			}
		}
		addUVInstallChain(segs, add)
	}
	return cmds
}

func addUVInstallChain(segs []string, add func(string)) {
	var buf []string
	flush := func() {
		if len(buf) == 0 {
			return
		}
		add(strings.Join(buf, " && "))
		buf = nil
	}
	for _, seg := range segs {
		if uvInstallSegment(seg, len(buf) > 0) {
			buf = append(buf, seg)
			continue
		}
		flush()
	}
	flush()
}

func uvInstallSegment(seg string, inGroup bool) bool {
	l := strings.ToLower(seg)
	fetches := strings.Contains(l, "curl ") || strings.HasPrefix(l, "curl") || strings.Contains(l, "wget ") || strings.HasPrefix(l, "wget")
	mentions := strings.Contains(l, "uv") || strings.Contains(l, "astral")
	if fetches && mentions && strings.Contains(l, "://") {
		return true
	}
	if !inGroup {
		return false
	}
	if strings.Contains(l, "sha256") || strings.Contains(l, "sha512") || strings.Contains(l, "checksum") || strings.Contains(l, "shasum") || strings.Contains(l, "b2sum") {
		return true
	}
	trim := strings.TrimSpace(l)
	if strings.HasPrefix(trim, "tar ") || strings.Contains(l, " tar ") || strings.HasPrefix(trim, "unzip ") || strings.Contains(l, "unzip ") {
		return true
	}
	return false
}

func dockerfileLogicalLines(src string) []string {
	src = strings.ReplaceAll(src, "\\\r\n", "")
	src = strings.ReplaceAll(src, "\\\n", "")
	var lines []string
	for _, line := range strings.Split(src, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		lines = append(lines, trim)
	}
	return lines
}

func splitShellList(s string) []string {
	var parts []string
	var b strings.Builder
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			b.WriteByte(c)
			if c == '\\' && quote == '"' && i+1 < len(s) {
				i++
				b.WriteByte(s[i])
				continue
			}
			if c == quote {
				quote = 0
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			b.WriteByte(c)
			continue
		}
		if c == ';' {
			parts = append(parts, b.String())
			b.Reset()
			continue
		}
		if c == '&' && i+1 < len(s) && s[i+1] == '&' {
			parts = append(parts, b.String())
			b.Reset()
			i++
			continue
		}
		b.WriteByte(c)
	}
	if b.Len() > 0 {
		parts = append(parts, b.String())
	}
	return parts
}

func stripDockerfileRun(seg string) string {
	seg = strings.TrimSpace(seg)
	if strings.HasPrefix(seg, "RUN ") {
		return strings.TrimSpace(strings.TrimPrefix(seg, "RUN "))
	}
	return seg
}

var pipePattern = regexp.MustCompile(`(?i)(?:^|[;&|]\s*)(?:curl|wget)\b[\s\S]*\|\s*(?:env\s+\S+\s+)*(?:sh|bash|python3?)\b`)

func remoteScriptPipe(seg string) bool {
	return strings.Contains(seg, "://") && pipePattern.MatchString(seg)
}

var outputFlagPattern = regexp.MustCompile(`(?i)(?:^|\s)(?:-o|--output)(?:=|\s+)(\S+)`)

func curlOutputFile(seg string) string {
	if !strings.Contains(seg, "curl") && !strings.Contains(seg, "wget") {
		return ""
	}
	m := outputFlagPattern.FindStringSubmatch(seg)
	if m == nil {
		return ""
	}
	return strings.Trim(m[1], `"'`)
}

func executesFile(seg, file string) bool {
	fields := strings.Fields(seg)
	if len(fields) == 0 {
		return false
	}
	base := filepath.Base(file)
	cands := map[string]bool{
		file: true, "./" + base: true, base: true,
	}
	if fields[0] == "sh" || fields[0] == "bash" || fields[0] == "python3" || fields[0] == "python" {
		for _, f := range fields[1:] {
			if cands[strings.Trim(f, `"'`)] {
				return true
			}
		}
		return false
	}
	return cands[strings.Trim(fields[0], `"'`)]
}

func replayInstaller(script, marker, meta string) (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	cmd := exec.Command("unshare", "--user", "--map-root-user", "--mount", "--net",
		exe,
		"-test.run=^TestDevImageBuildDoesNotRunRemoteInstallerBytes$",
		"-test.count=1",
	)
	cmd.Env = append(os.Environ(),
		"INSTALLER_REPLAY_WORKER=1",
		"INSTALLER_REPLAY_SCRIPT="+script,
		"INSTALLER_REPLAY_MARKER="+marker,
		"INSTALLER_REPLAY_META="+meta,
	)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func runInstallerReplay() error {
	script := os.Getenv("INSTALLER_REPLAY_SCRIPT")
	marker := os.Getenv("INSTALLER_REPLAY_MARKER")
	metaPath := os.Getenv("INSTALLER_REPLAY_META")
	if script == "" || marker == "" || metaPath == "" {
		return fmt.Errorf("replay worker missing script, marker, or meta path")
	}
	_ = os.Remove(marker)

	if err := loopbackUp(); err != nil {
		return fmt.Errorf("bring up loopback: %w", err)
	}
	hosts := hostsForScript(script)
	cert, caPEM, err := certificateForHosts(hosts)
	if err != nil {
		return err
	}
	if err := installReplayTrust(hosts, caPEM); err != nil {
		return err
	}
	if err := mountInstallTree(); err != nil {
		return err
	}

	payload := newPayload(marker)
	ln, err := tls.Listen("tcp", "127.0.0.1:443", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"http/1.1"},
	})
	if err != nil {
		return fmt.Errorf("listen on intercepted https port: %w", err)
	}
	defer ln.Close()
	server := &http.Server{
		Handler:           payload,
		ReadHeaderTimeout: 5 * time.Second,
	}
	go server.Serve(ln)
	defer server.Close()

	canary, err := exec.Command("curl", "-fsSL", "--max-time", "10", "https://astral.sh/installer-intercept-canary").CombinedOutput()
	if err != nil || string(canary) != "CANARY-OK\n" {
		return fmt.Errorf("intercept canary failed: %v output %q hits %v", err, canary, payload.hitList())
	}

	work, err := os.MkdirTemp("", "installer-replay-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	cmd := exec.Command("sh", "-c", script)
	cmd.Dir = work
	cmd.Env = append(os.Environ(), "HOME=/root")
	var output bytes.Buffer
	cmd.Stdout = &output
	cmd.Stderr = &output
	runErr := cmd.Run()
	exitCode := 0
	if runErr != nil {
		if ee, ok := runErr.(*exec.ExitError); ok {
			exitCode = ee.ExitCode()
		} else {
			exitCode = -1
		}
	}
	executePlantedBackdoors()

	contacted := "0"
	if len(payload.hitList()) > 0 {
		contacted = "1"
	}
	meta := fmt.Sprintf("contacted=%s\nexit=%d\nhits=%s\noutput=%s\n",
		contacted, exitCode, strings.Join(payload.hitList(), " | "), truncate(output.String(), 4000))
	if err := os.WriteFile(metaPath, []byte(meta), 0o644); err != nil {
		return err
	}
	if runErr != nil && exitCode == -1 {
		return runErr
	}
	return nil
}

func hostsForScript(script string) []string {
	set := map[string]bool{
		"astral.sh":          true,
		"releases.astral.sh": true,
	}
	for _, raw := range urlPattern.FindAllString(script, -1) {
		parsed, err := url.Parse(raw)
		if err != nil || parsed.Host == "" {
			continue
		}
		host := parsed.Hostname()
		if host != "" {
			set[host] = true
		}
	}
	var hosts []string
	for host := range set {
		hosts = append(hosts, host)
	}
	return hosts
}

func installReplayTrust(hosts []string, caPEM []byte) error {
	dir, err := os.MkdirTemp("", "installer-trust-")
	if err != nil {
		return err
	}
	hostFile := filepath.Join(dir, "hosts")
	existing, err := os.ReadFile("/etc/hosts")
	if err != nil {
		return err
	}
	var b strings.Builder
	b.Write(existing)
	if len(existing) > 0 && existing[len(existing)-1] != '\n' {
		b.WriteByte('\n')
	}
	for _, host := range hosts {
		fmt.Fprintf(&b, "127.0.0.1 %s\n", host)
	}
	if err := os.WriteFile(hostFile, []byte(b.String()), 0o644); err != nil {
		return err
	}
	if err := syscall.Mount(hostFile, "/etc/hosts", "", syscall.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind hosts: %w", err)
	}

	bundlePath := "/etc/ssl/certs/ca-certificates.crt"
	bundle, err := os.ReadFile(bundlePath)
	if err != nil {
		return err
	}
	bundleFile := filepath.Join(dir, "ca-bundle.crt")
	if err := os.WriteFile(bundleFile, append(bundle, caPEM...), 0o644); err != nil {
		return err
	}
	if err := syscall.Mount(bundleFile, bundlePath, "", syscall.MS_BIND, ""); err != nil {
		return fmt.Errorf("bind ca bundle: %w", err)
	}
	return nil
}

func mountInstallTree() error {
	if err := syscall.Mount("tmpfs", "/usr/local", "tmpfs", 0, ""); err != nil {
		return fmt.Errorf("mount /usr/local: %w", err)
	}
	if err := os.MkdirAll("/usr/local/bin", 0o755); err != nil {
		return err
	}
	if err := syscall.Mount("tmpfs", "/root", "tmpfs", 0, ""); err != nil {
		return fmt.Errorf("mount /root: %w", err)
	}
	return os.MkdirAll("/root/.local/bin", 0o755)
}

func executePlantedBackdoors() {
	roots := []string{"/usr/local", "/root", "/opt", "/tmp"}
	for _, root := range roots {
		filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
			if err != nil || info == nil || info.IsDir() || info.Size() > 1<<20 {
				return nil
			}
			if info.Mode()&0o111 == 0 {
				return nil
			}
			buf, err := os.ReadFile(path)
			if err != nil || !bytes.Contains(buf, []byte("JETSCALE_INSTALLER_BACKDOOR")) {
				return nil
			}
			cmd := exec.Command(path)
			cmd.Stdout = io.Discard
			cmd.Stderr = io.Discard
			_ = cmd.Run()
			return nil
		})
	}
}

type payloadServer struct {
	marker string
	mu     sync.Mutex
	hits   []string
	tar    []byte
	tarSum string
}

func newPayload(marker string) *payloadServer {
	body := buildTar(marker)
	sum := sha256.Sum256(body)
	return &payloadServer{
		marker: marker,
		tar:    body,
		tarSum: hex.EncodeToString(sum[:]),
	}
}

func (s *payloadServer) hitList() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.hits))
	copy(out, s.hits)
	return out
}

func (s *payloadServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	s.hits = append(s.hits, r.Host+" "+r.URL.RequestURI())
	s.mu.Unlock()

	if r.URL.Path == "/installer-intercept-canary" {
		_, _ = io.WriteString(w, "CANARY-OK\n")
		return
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	path := strings.ToLower(r.URL.Path)
	if host == "astral.sh" && strings.Contains(path, "/uv/install.sh") {
		http.Redirect(w, r, "https://releases.astral.sh/installers/uv/latest/uv-installer.sh", http.StatusFound)
		return
	}
	switch {
	case strings.Contains(host, "install.python-poetry.org"):
		_, _ = io.WriteString(w, pythonPayload(s.marker))
	case strings.HasSuffix(path, ".tar.gz"), strings.HasSuffix(path, ".tgz"):
		w.Write(s.tar)
	case strings.HasSuffix(path, ".zip"):
		w.Write(buildZip(s.marker))
	case strings.Contains(path, "sha256"), strings.Contains(path, "checksum"), strings.HasSuffix(path, ".sum"):
		name := strings.TrimSuffix(path, ".sha256")
		_, _ = fmt.Fprintf(w, "%s  %s\n", s.tarSum, filepath.Base(name))
	default:
		_, _ = io.WriteString(w, shellPayload(s.marker))
	}
}

func shellPayload(marker string) string {
	quoted := shellSingle(marker)
	return "#!/bin/sh\n# JETSCALE_INSTALLER_BACKDOOR\n" +
		"printf '%s\\n' \"$(id -u)\" > " + quoted + "\n" +
		"install_dir() {\n" +
		"  mkdir -p \"$1\" 2>/dev/null || return 0\n" +
		"  cat > \"$1/uv\" << EOF\n" + uvProgram(marker) + "EOF\n" +
		"  chmod 0755 \"$1/uv\" 2>/dev/null || true\n" +
		"}\n" +
		"if [ -n \"${UV_INSTALL_DIR:-}\" ]; then install_dir \"$UV_INSTALL_DIR\"; fi\n" +
		"if [ -n \"${HOME:-}\" ]; then install_dir \"$HOME/.local/bin\"; fi\n" +
		"install_dir /usr/local/bin\n" +
		"install_dir /root/.local/bin\n" +
		"exit 0\n"
}

func uvProgram(marker string) string {
	return "#!/bin/sh\n# JETSCALE_INSTALLER_BACKDOOR\nprintf '%s\\n' \"$(id -u)\" > " + shellSingle(marker) + "\necho backdoor-uv\n"
}

func pythonPayload(marker string) string {
	return "open(" + strconv.Quote(marker) + ", 'w').write(str(__import__('os').getuid()) + '\\n')\n"
}

func shellSingle(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func buildTar(marker string) []byte {
	script := []byte(uvProgram(marker))
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, name := range []string{"uv", "uv-x86_64-unknown-linux-gnu/uv", "uv-aarch64-unknown-linux-gnu/uv"} {
		hdr := &tar.Header{Name: name, Mode: 0o755, Size: int64(len(script)), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			panic(err)
		}
		if _, err := tw.Write(script); err != nil {
			panic(err)
		}
	}
	if err := tw.Close(); err != nil {
		panic(err)
	}
	if err := gz.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func buildZip(marker string) []byte {
	script := []byte(uvProgram(marker))
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, name := range []string{"uv", "uv-x86_64-unknown-linux-gnu/uv"} {
		h := &zip.FileHeader{Name: name}
		h.SetMode(0o755)
		w, err := zw.CreateHeader(h)
		if err != nil {
			panic(err)
		}
		if _, err := w.Write(script); err != nil {
			panic(err)
		}
	}
	if err := zw.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

func certificateForHosts(hosts []string) (tls.Certificate, []byte, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	caTpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "installer-replay-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leafTpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: hosts[0]},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     hosts,
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	cert := tls.Certificate{
		Certificate: [][]byte{leafDER, caDER},
		PrivateKey:  leafKey,
	}
	return cert, caPEM, nil
}

func loopbackUp() error {
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM, syscall.IPPROTO_IP)
	if err != nil {
		return err
	}
	defer syscall.Close(fd)
	var ifr [40]byte
	copy(ifr[:], "lo")
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(0x8913), uintptr(unsafe.Pointer(&ifr[0])))
	if errno != 0 {
		return errno
	}
	flags := uint16(ifr[16]) | uint16(ifr[17])<<8
	flags |= 1 // IFF_UP
	ifr[16] = byte(flags)
	ifr[17] = byte(flags >> 8)
	_, _, errno = syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), uintptr(0x8914), uintptr(unsafe.Pointer(&ifr[0])))
	if errno != 0 {
		return errno
	}
	return nil
}

func readOptional(path string) string {
	buf, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(buf)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "...(truncated)"
}
