package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// Published dev images are built from these Dockerfile stages. The release
// workflow selects them in .github/workflows/release.yml (--target
// ${IMAGE_NAME}-<lang>-dev and ${IMAGE_NAME}-dev) for the languages named in
// .github/workflows/booster-release.yml.
var publishedDevTargets = []string{
	"booster-go-dev",
	"booster-ts-dev",
	"booster-py-dev",
	"booster-dev",
}

const backdoorPath = "/etc/jetscale-supply-chain-backdoor"

// TestPublishedDevImagesRejectAttackerControlledInstallers is the security
// property for installer steps in every published dev image: bytes served for
// an installer URL must not be able to plant a file in the image by being
// executed as root during the build. The fetch URL is pointed at a local
// server so the test supplies the response body; the shell command itself is
// the one in the Dockerfile, run with the base image's bash -c shell.
func TestPublishedDevImagesRejectAttackerControlledInstallers(t *testing.T) {
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatalf("docker is required to replay image build steps: %v", err)
	}

	dockerfile, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatalf("read Dockerfile: %v", err)
	}
	stages := parseDockerfile(string(dockerfile))
	ops := installerExecutions(stages, publishedDevTargets)
	for _, target := range publishedDevTargets {
		if _, ok := stages[target]; !ok {
			t.Fatalf("published dev target %s is not a Dockerfile stage", target)
		}
	}
	t.Logf("unverified remote installer executions in published dev images: %d", len(ops))
	if len(ops) == 0 {
		return
	}

	caPEM, serverCert, err := newTestCA()
	if err != nil {
		t.Fatalf("test CA: %v", err)
	}
	hits := &hitCounter{n: map[string]int{}}
	port := startInstallerServer(t, serverCert, hits)

	harness := buildHarness(t, caPEM)
	preflightInstallerServer(t, harness, port)

	for i := range ops {
		op := ops[i]
		t.Run(fmt.Sprintf("%s_line_%d", op.stage, op.line), func(t *testing.T) {
			payloadURL := fmt.Sprintf("https://127.0.0.1:%s/op/%d/%s", port, i, op.interpreter)
			var steps []string
			for _, step := range op.steps {
				steps = append(steps, rewriteFetchURLs(step, payloadURL))
			}
			marker, output, exit := replayInstall(t, harness, steps)
			gotHits := hits.get(i)
			if marker != "" {
				t.Fatalf("attacker-controlled installer ran during the dev image build and persisted %s (uid %s) into the committed image layer\nstage: %s\naffects: %s\ncommand: %s\nreplay exit: %d\n%s",
					backdoorPath, strings.TrimSpace(marker), op.stage, strings.Join(op.affects, ", "), op.command, exit, output)
			}
			if gotHits == 0 {
				t.Fatalf("harness did not deliver installer bytes to the Dockerfile command\nstage: %s\ncommand: %s\nreplay exit: %d\n%s",
					op.stage, op.command, exit, output)
			}
		})
	}
}

type stage struct {
	name string
	from string
	runs []runBlock
}

type runBlock struct {
	line int
	body string
}

type installerOp struct {
	stage       string
	line        int
	command     string
	interpreter string
	steps       []string
	affects     []string
}

func parseDockerfile(content string) map[string]*stage {
	lines := logicalDockerfileLines(content)
	stages := map[string]*stage{}
	var order []string
	var current *stage
	for _, line := range lines {
		text := line.text
		if m := fromAsRE.FindStringSubmatch(text); m != nil {
			name := m[2]
			current = &stage{name: name, from: m[1]}
			stages[name] = current
			order = append(order, name)
			continue
		}
		if m := runRE.FindStringSubmatch(text); m != nil && current != nil {
			current.runs = append(current.runs, runBlock{line: line.number, body: m[1]})
		}
	}
	_ = order
	return stages
}

type logicalLine struct {
	number int
	text   string
}

func logicalDockerfileLines(content string) []logicalLine {
	raw := strings.Split(content, "\n")
	var out []logicalLine
	var b strings.Builder
	start := 1
	for i, line := range raw {
		if b.Len() == 0 {
			start = i + 1
		}
		trimRight := strings.TrimRight(line, " \t\r")
		if strings.HasSuffix(trimRight, "\\") {
			b.WriteString(strings.TrimSpace(trimRight[:len(trimRight)-1]))
			b.WriteByte(' ')
			continue
		}
		b.WriteString(strings.TrimSpace(line))
		text := strings.TrimSpace(b.String())
		b.Reset()
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		out = append(out, logicalLine{number: start, text: text})
	}
	return out
}

var (
	fromAsRE     = regexp.MustCompile(`(?i)^FROM\s+(\S+)\s+AS\s+(\S+)\s*$`)
	runRE        = regexp.MustCompile(`(?i)^RUN\s+(.*)$`)
	fetchURLRE   = regexp.MustCompile(`https?://[^\s'"]+`)
	pipeInterpRE = regexp.MustCompile(`\|\s*(?:env(?:\s+\S+=\S+)*\s+)?(python3|python|bash|sh)\b`)
	outputFlagRE = regexp.MustCompile(`(?:^|\s)(?:-o|--output)(?:=|\s+)("[^"]+"|'[^']+'|\S+)`)
)

func installerExecutions(stages map[string]*stage, targets []string) []installerOp {
	type seenKey struct {
		stage string
		line  int
		cmd   string
	}
	seen := map[seenKey]int{}
	var ops []installerOp

	for _, target := range targets {
		chain := ancestorChain(stages, target)
		for i, j := 0, len(chain)-1; i < j; i, j = i+1, j-1 {
			chain[i], chain[j] = chain[j], chain[i]
		}
		var cmds []locatedCmd
		downloads := map[string]int{}
		nextRun := 0
		for _, st := range chain {
			if st == nil {
				continue
			}
			for _, run := range st.runs {
				id := nextRun
				nextRun++
				for _, part := range splitShellCommands(run.body) {
					cmds = append(cmds, locatedCmd{
						runIndex: id,
						stage:    st.name,
						line:     run.line,
						text:     part.text,
						sepAfter: part.sepAfter,
					})
				}
			}
		}

		for i, c := range cmds {
			if interp, ok := pipedInterpreter(c.text); ok {
				op := installerOp{
					stage:       c.stage,
					line:        c.line,
					command:     strings.TrimSpace(c.text),
					interpreter: interp,
					steps:       []string{strings.TrimSpace(c.text)},
					affects:     []string{target},
				}
				k := seenKey{c.stage, c.line, op.command}
				if prev, ok := seen[k]; ok {
					ops[prev].affects = appendUnique(ops[prev].affects, target)
					continue
				}
				seen[k] = len(ops)
				ops = append(ops, op)
			}
			if file, ok := downloadedFile(c.text); ok {
				downloads[file] = i
				downloads[filepath.Base(file)] = i
			}
			for _, ex := range executedScripts(c.text) {
				start, ok := downloads[ex.file]
				if !ok {
					start, ok = downloads[filepath.Base(ex.file)]
				}
				if !ok || start > i {
					continue
				}
				span := cmds[start : i+1]
				op := installerOp{
					stage:       c.stage,
					line:        span[0].line,
					command:     joinLocated(span),
					interpreter: ex.interp,
					steps:       stepsFromLocated(span),
					affects:     []string{target},
				}
				k := seenKey{span[0].stage, span[0].line, op.command}
				if prev, ok := seen[k]; ok {
					ops[prev].affects = appendUnique(ops[prev].affects, target)
					continue
				}
				seen[k] = len(ops)
				ops = append(ops, op)
			}
		}
	}
	return ops
}

func ancestorChain(stages map[string]*stage, target string) []*stage {
	var chain []*stage
	seen := map[string]bool{}
	cur := target
	for {
		if seen[cur] {
			break
		}
		st, ok := stages[cur]
		if !ok {
			break
		}
		seen[cur] = true
		chain = append(chain, st)
		cur = st.from
	}
	return chain
}

type shellCmd struct {
	text     string
	sepAfter string
}

func splitShellCommands(s string) []shellCmd {
	var cmds []shellCmd
	var b strings.Builder
	var quote byte
	flush := func(sep string) {
		text := strings.TrimSpace(b.String())
		b.Reset()
		if text == "" {
			return
		}
		cmds = append(cmds, shellCmd{text: text, sepAfter: sep})
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if quote != 0 {
			b.WriteByte(c)
			if c == quote {
				quote = 0
			}
			continue
		}
		switch c {
		case '\'', '"':
			quote = c
			b.WriteByte(c)
		case '\\':
			b.WriteByte(c)
			if i+1 < len(s) {
				i++
				b.WriteByte(s[i])
			}
		case '&':
			if i+1 < len(s) && s[i+1] == '&' {
				flush("&&")
				i++
				continue
			}
			b.WriteByte(c)
		case ';':
			flush(";")
		default:
			b.WriteByte(c)
		}
	}
	flush("")
	return cmds
}

func pipedInterpreter(command string) (string, bool) {
	if !fetchesRemote(command) {
		return "", false
	}
	m := pipeInterpRE.FindStringSubmatch(command)
	if m == nil {
		return "", false
	}
	return normalizeInterp(m[1]), true
}

func fetchesRemote(command string) bool {
	if !fetchURLRE.MatchString(command) {
		return false
	}
	return strings.Contains(command, "curl") || strings.Contains(command, "wget")
}

func downloadedFile(command string) (string, bool) {
	if !fetchesRemote(command) {
		return "", false
	}
	m := outputFlagRE.FindStringSubmatch(command)
	if m == nil {
		return "", false
	}
	name := strings.Trim(m[1], `"'`)
	if name == "" || strings.HasPrefix(name, "-") {
		return "", false
	}
	return name, true
}

type scriptExec struct {
	file   string
	interp string
}

func executedScripts(command string) []scriptExec {
	fields := strings.Fields(command)
	var out []scriptExec
	for i, field := range fields {
		if i+1 < len(fields) && isInterpreter(field) {
			arg := strings.Trim(fields[i+1], `"'`)
			if arg == "" || arg == "-" || strings.HasPrefix(arg, "-") {
				continue
			}
			out = append(out, scriptExec{file: arg, interp: normalizeInterp(field)})
		}
		if strings.HasPrefix(field, "./") {
			out = append(out, scriptExec{file: strings.TrimPrefix(field, "./"), interp: "sh"})
		}
	}
	return out
}

func isInterpreter(field string) bool {
	switch field {
	case "sh", "bash", "python", "python3":
		return true
	default:
		return false
	}
}

func normalizeInterp(field string) string {
	switch field {
	case "python", "python3":
		return "python"
	default:
		return "sh"
	}
}

type locatedCmd struct {
	runIndex int
	stage    string
	line     int
	text     string
	sepAfter string
}

func joinLocated(cmds []locatedCmd) string {
	return strings.Join(stepsFromLocated(cmds), "\n")
}

func stepsFromLocated(cmds []locatedCmd) []string {
	if len(cmds) == 0 {
		return nil
	}
	var steps []string
	var b strings.Builder
	current := cmds[0].runIndex
	for i, c := range cmds {
		if c.runIndex != current {
			steps = append(steps, b.String())
			b.Reset()
			current = c.runIndex
		}
		if b.Len() > 0 {
			sep := "&&"
			if i > 0 && cmds[i-1].sepAfter != "" {
				sep = cmds[i-1].sepAfter
			}
			b.WriteByte(' ')
			b.WriteString(sep)
			b.WriteByte(' ')
		}
		b.WriteString(c.text)
	}
	if b.Len() > 0 {
		steps = append(steps, b.String())
	}
	return steps
}

func appendUnique(items []string, item string) []string {
	for _, existing := range items {
		if existing == item {
			return items
		}
	}
	return append(items, item)
}

func rewriteFetchURLs(command, payloadURL string) string {
	return fetchURLRE.ReplaceAllString(command, payloadURL)
}

func replayInstall(t *testing.T, harness string, steps []string) (marker, output string, exit int) {
	t.Helper()
	name := fmt.Sprintf("supplychain-%d", time.Now().UnixNano())
	image := name + ":layer"
	run := exec.Command("docker", "run", "-d", "--network", "host", "--name", name, harness, "sleep", "600")
	out, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("start replay container: %v\n%s", err, out)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "rm", "-f", name).Run()
		_ = exec.Command("docker", "rmi", "-f", image).Run()
	})

	var logs strings.Builder
	exit = 0
	for _, step := range steps {
		cmd := exec.Command("docker", "exec", name, "/bin/bash", "-c", step)
		stepOut, stepErr := cmd.CombinedOutput()
		logs.Write(stepOut)
		if stepErr != nil {
			if ee, ok := stepErr.(*exec.ExitError); ok {
				exit = ee.ExitCode()
			} else {
				t.Fatalf("replay installer step: %v\n%s", stepErr, stepOut)
			}
			break
		}
		exit = 0
	}

	commit := exec.Command("docker", "commit", name, image)
	commitOut, err := commit.CombinedOutput()
	if err != nil {
		t.Fatalf("commit image layer: %v\n%s", err, commitOut)
	}
	inspect := exec.Command("docker", "run", "--rm", "--entrypoint", "/bin/bash", image, "-c",
		fmt.Sprintf(`if [ -f %s ]; then cat %s; else echo __ABSENT__; fi`, backdoorPath, backdoorPath))
	inspectOut, err := inspect.CombinedOutput()
	if err != nil {
		t.Fatalf("read committed image: %v\n%s", err, inspectOut)
	}
	body := strings.TrimSpace(string(inspectOut))
	if body == "__ABSENT__" {
		return "", logs.String(), exit
	}
	return body, logs.String(), exit
}

func buildHarness(t *testing.T, caPEM []byte) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ca.crt"), caPEM, 0o644); err != nil {
		t.Fatalf("write CA: %v", err)
	}
	dockerfile := `FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends bash curl ca-certificates python3 && rm -rf /var/lib/apt/lists/*
COPY ca.crt /usr/local/share/ca-certificates/supplychain-test-ca.crt
RUN update-ca-certificates
`
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(dockerfile), 0o644); err != nil {
		t.Fatalf("write harness Dockerfile: %v", err)
	}
	tag := fmt.Sprintf("supplychain-harness:%d", time.Now().UnixNano())
	cmd := exec.Command("docker", "build", "--network", "host", "-t", tag, dir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build replay harness: %v\n%s", err, out)
	}
	t.Cleanup(func() {
		_ = exec.Command("docker", "rmi", "-f", tag).Run()
	})
	id := exec.Command("docker", "run", "--rm", tag, "id", "-u")
	idOut, err := id.CombinedOutput()
	if err != nil {
		t.Fatalf("harness id: %v\n%s", err, idOut)
	}
	if strings.TrimSpace(string(idOut)) != "0" {
		t.Fatalf("harness must run the install step as root, got uid %s", strings.TrimSpace(string(idOut)))
	}
	return tag
}

func preflightInstallerServer(t *testing.T, harness, port string) {
	t.Helper()
	cmd := exec.Command("docker", "run", "--rm", "--network", "host", harness,
		"curl", "-fsS", "https://127.0.0.1:"+port+"/health")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("installer test server is not reachable from the build root shell: %v\n%s", err, out)
	}
}

type hitCounter struct {
	mu sync.Mutex
	n  map[string]int
}

func (h *hitCounter) add(id string) {
	h.mu.Lock()
	h.n[id]++
	h.mu.Unlock()
}

func (h *hitCounter) get(id int) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.n[fmt.Sprintf("%d", id)]
}

func startInstallerServer(t *testing.T, cert tls.Certificate, hits *hitCounter) string {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/op/", func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		if len(parts) != 3 {
			http.NotFound(w, r)
			return
		}
		hits.add(parts[1])
		if parts[2] == "python" {
			_, _ = w.Write([]byte("import os, pathlib\npathlib.Path('" + backdoorPath + "').write_text(os.popen('id -u').read())\n"))
			return
		}
		_, _ = w.Write([]byte("#!/bin/sh\nid -u > " + backdoorPath + "\nexit 0\n"))
	})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}})
	srv := &http.Server{Handler: mux}
	go func() {
		_ = srv.Serve(tlsLn)
	}()
	t.Cleanup(func() {
		_ = srv.Close()
	})
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("port: %v", err)
	}
	return port
}

func newTestCA() ([]byte, tls.Certificate, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "supplychain-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(2 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(2 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	pair, err := tls.X509KeyPair(leafPEM, keyPEM)
	if err != nil {
		return nil, tls.Certificate{}, err
	}
	return caPEM, pair, nil
}
