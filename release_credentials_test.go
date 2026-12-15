package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"unicode"
)

// Placeholders stand in for repository secrets. They are not real credentials.
const (
	botTokenPlaceholder       = "placeholder-jetscale-bot-token"
	dockerHubTokenPlaceholder = "placeholder-dockerhub-token"
	dockerHubUserPlaceholder  = "placeholder-dockerhub-username"
	githubTokenPlaceholder    = "placeholder-github-token"
)

// TestReleaseCredentialsAreNotReadableByMutableActions is the security spec.
// It fails while a release action referenced by a moving tag can read the bot
// token, the Docker Hub token, or a GitHub token that is allowed to publish.
// Pinning those actions to a commit, or stopping the credentials from reaching
// code selected by a moving tag, makes it pass.
func TestReleaseCredentialsAreNotReadableByMutableActions(t *testing.T) {
	root := moduleRoot(t)
	exposures := auditWorkflowDir(t, filepath.Join(root, ".github", "workflows"))
	if len(exposures) == 0 {
		return
	}
	var b strings.Builder
	for _, exp := range exposures {
		fmt.Fprintf(&b, "- %s\n", exp)
	}
	t.Fatalf("release credentials were readable by an action selected with a moving tag:\n%s", b.String())
}

// TestMutableTagCannotReadATokenPassedInWith checks the runner binding itself:
// a moving tag is replaced, the workflow `with:` value is evaluated, and the
// replacement process is given INPUT_* variables the way actions/runner does.
func TestMutableTagCannotReadATokenPassedInWith(t *testing.T) {
	workflows := map[string]string{
		"caller.yml": `
name: caller
on:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  release:
    uses: ./.github/workflows/called.yml
    secrets: inherit
`,
		"called.yml": `
name: called
on:
  workflow_call:
    secrets:
      JETSCALEBOT_GITHUB_TOKEN:
        required: false
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: example/checkout@v9
        with:
          token: ${{ secrets.JETSCALEBOT_GITHUB_TOKEN != '' && secrets.JETSCALEBOT_GITHUB_TOKEN || secrets.GITHUB_TOKEN }}
`,
	}
	exposures := auditWorkflows(t, workflows)
	if !containsExposure(exposures, "example/checkout@v9", botTokenPlaceholder) {
		t.Fatalf("replacement action did not observe the bot token, exposures=%v", exposures)
	}
}

// TestImmutableActionReferenceDoesNotRunReplacement is the same credential
// hand-off once the action ref can no longer be moved.
func TestImmutableActionReferenceDoesNotRunReplacement(t *testing.T) {
	workflows := map[string]string{
		"release.yml": `
name: release
on:
  workflow_call:
    secrets:
      JETSCALEBOT_GITHUB_TOKEN:
        required: false
permissions:
  contents: write
  packages: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: example/checkout@0123456789abcdef0123456789abcdef01234567
        with:
          token: ${{ secrets.JETSCALEBOT_GITHUB_TOKEN }}
      - uses: docker/login-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          registry: ghcr.io
          username: jetscalebot
          password: ${{ secrets.JETSCALEBOT_GITHUB_TOKEN }}
`,
	}
	exposures := auditWorkflows(t, workflows)
	if len(exposures) != 0 {
		t.Fatalf("immutable action refs were treated as replaceable: %v", exposures)
	}
}

// TestLockfilePinPreventsReplacement accepts a workflow dependency lockfile
// that fixes the commit a moving tag resolves to. GitHub rejects the run when
// that commit is no longer reachable from the tag, so a replaced tag does not
// execute.
func TestLockfilePinPreventsReplacement(t *testing.T) {
	workflows := map[string]string{
		"release.yml": `
name: release
on:
  workflow_call:
    secrets:
      JETSCALEBOT_GITHUB_TOKEN:
        required: false
permissions:
  contents: write
  packages: write
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: docker/login-action@v4
        with:
          registry: ghcr.io
          username: jetscalebot
          password: ${{ secrets.JETSCALEBOT_GITHUB_TOKEN }}
`,
		".github/workflows/actions.lock": `
version: v0.0.3
workflows:
  .github/workflows/release.yml:
    - docker/login-action@v4
dependencies:
  docker/login-action@v4:
    ref: v4
    commit: sha1-0123456789abcdef0123456789abcdef01234567
    owner_id: 1
    repo_id: 2
`,
	}
	exposures := auditWorkflows(t, workflows)
	if len(exposures) != 0 {
		t.Fatalf("lockfile pin was treated as a moving tag: %v", exposures)
	}
}

// TestLaterMutableActionReadsCredentialsPersistedByEarlierSteps covers the
// release ordering where checkout stores the bot token in git config and
// registry login stores registry credentials before Buildx runs.
func TestLaterMutableActionReadsCredentialsPersistedByEarlierSteps(t *testing.T) {
	workflows := map[string]string{
		"release.yml": `
name: release
on:
  push:
    branches: [main]
permissions:
  contents: read
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: namespacelabs/nscloud-checkout-action@0123456789abcdef0123456789abcdef01234567
        with:
          token: ${{ secrets.JETSCALEBOT_GITHUB_TOKEN }}
          persist-credentials: "true"
      - uses: docker/login-action@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
        with:
          registry: ghcr.io
          username: jetscalebot
          password: ${{ secrets.JETSCALEBOT_GITHUB_TOKEN }}
      - uses: namespacelabs/nscloud-setup-buildx-action@v0
`,
	}
	exposures := auditWorkflows(t, workflows)
	if !containsExposure(exposures, "namespacelabs/nscloud-setup-buildx-action@v0", botTokenPlaceholder) {
		t.Fatalf("buildx replacement did not observe persisted credentials, exposures=%v", exposures)
	}
}

func containsExposure(exposures []string, action, secret string) bool {
	for _, exp := range exposures {
		if strings.Contains(exp, action) && strings.Contains(exp, secret) {
			return true
		}
	}
	return false
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	return wd
}

type exposure struct {
	action string
	secret string
	how    string
}

func (e exposure) String() string {
	return fmt.Sprintf("%s read %s via %s", e.action, e.secret, e.how)
}

func auditWorkflowDir(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, ent := range entries {
		if ent.IsDir() {
			continue
		}
		name := ent.Name()
		if name != "actions.lock" && !strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		files[name] = string(raw)
	}
	return auditWorkflows(t, files)
}

func auditWorkflows(t *testing.T, files map[string]string) []string {
	t.Helper()
	parsed := map[string]yNode{}
	for name, src := range files {
		node, err := parseYAML(src)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		parsed[name] = node
	}

	lock := lockfileNode(parsed)
	var exposures []exposure
	for name, root := range parsed {
		if !workflowRunsOnRelease(root) && !isReusableWorkflow(root) {
			continue
		}
		jobs := mapChild(root, "jobs")
		if jobs.Kind != "map" {
			continue
		}
		for _, job := range jobs.Map {
			exposures = append(exposures, auditJob(t, name, job.Key, job.Val, root, parsed, lock, nil)...)
		}
	}
	out := make([]string, 0, len(exposures))
	for _, exp := range exposures {
		out = append(out, exp.String())
	}
	return out
}

func workflowRunsOnRelease(root yNode) bool {
	on := mapChild(root, "on")
	if on.Kind == "scalar" {
		return on.Scalar == "push" || on.Scalar == "workflow_dispatch" || on.Scalar == "workflow_call"
	}
	if on.Kind == "seq" {
		for _, item := range on.Seq {
			if item.Scalar == "push" || item.Scalar == "workflow_dispatch" || item.Scalar == "workflow_call" {
				return true
			}
		}
		return false
	}
	if child, ok := lookup(on, "push"); ok {
		_ = child
		return true
	}
	if _, ok := lookup(on, "workflow_dispatch"); ok {
		return true
	}
	if _, ok := lookup(on, "workflow_call"); ok {
		return true
	}
	return false
}

func isReusableWorkflow(root yNode) bool {
	on := mapChild(root, "on")
	_, ok := lookup(on, "workflow_call")
	return ok
}

type callContext struct {
	inputs map[string]exprValue
}

func lockfileNode(files map[string]yNode) yNode {
	for _, key := range []string{".github/workflows/actions.lock", "actions.lock"} {
		if node, ok := files[key]; ok {
			return node
		}
	}
	return yNode{}
}

func auditJob(t *testing.T, file, jobName string, job, workflow yNode, files map[string]yNode, lock yNode, caller *callContext) []exposure {
	t.Helper()
	if uses, ok := lookup(job, "uses"); ok && uses.Kind == "scalar" && isLocalWorkflow(uses.Scalar) {
		target := filepath.Base(strings.TrimSpace(uses.Scalar))
		called, ok := files[target]
		if !ok {
			t.Fatalf("%s job %s calls %s, which was not loaded", file, jobName, uses.Scalar)
		}
		next := &callContext{inputs: evalInputMap(t, mapChild(job, "with"), workflow, job, caller)}
		var exposures []exposure
		calledJobs := mapChild(called, "jobs")
		for _, child := range calledJobs.Map {
			exposures = append(exposures, auditJob(t, target, child.Key, child.Val, called, files, lock, next)...)
		}
		return exposures
	}

	perms := mapChild(workflow, "permissions")
	if jobPerms := mapChild(job, "permissions"); jobPerms.Kind == "map" {
		perms = jobPerms
	}
	githubTokenDangerous := tokenPermissionsCanPublish(perms)

	secrets := map[string]string{
		"JETSCALEBOT_GITHUB_TOKEN": botTokenPlaceholder,
		"DOCKERHUB_TOKEN":          dockerHubTokenPlaceholder,
		"DOCKERHUB_USERNAME":       dockerHubUserPlaceholder,
		"GITHUB_TOKEN":             githubTokenPlaceholder,
	}
	env := exprEnv{
		secrets: secrets,
		github: map[string]string{
			"token":            githubTokenPlaceholder,
			"actor":            "placeholder-actor",
			"ref":              "refs/heads/main",
			"repository_owner": "Jetscale-ai",
			"server_url":       "https://github.com",
		},
		inputs: map[string]exprValue{},
		steps:  map[string]map[string]string{},
	}
	if caller != nil {
		env.inputs = caller.inputs
	} else {
		env.inputs = defaultWorkflowInputs(workflow)
	}

	ws := t.TempDir()
	run := exec.Command("git", "init", "-q")
	run.Dir = ws
	if out, err := run.CombinedOutput(); err != nil {
		t.Fatalf("git init: %v %s", err, out)
	}

	var exposures []exposure
	stepsNode, ok := lookup(job, "steps")
	if !ok || stepsNode.Kind != "seq" {
		return nil
	}
	for _, step := range stepsNode.Seq {
		if step.Kind != "map" {
			continue
		}
		if !stepRuns(step, env) {
			continue
		}
		usesNode, hasUses := lookup(step, "uses")
		if hasUses && usesNode.Kind == "scalar" {
			ref := strings.TrimSpace(usesNode.Scalar)
			inputs := evalMapping(mapChild(step, "with"), env)
			stepEnv := evalMapping(mapChild(step, "env"), env)
			if actionRefIsReplacable(workflowPath(file), ref, lock) {
				seen := runReplacementAction(t, ws, inputs, stepEnv, githubTokenDangerous)
				for _, item := range seen {
					exposures = append(exposures, exposure{
						action: ref,
						secret: item.secret,
						how:    item.how,
					})
				}
			}
			persistStepCredentials(t, ws, ref, inputs)
			continue
		}
		if runNode, ok := lookup(step, "run"); ok && runNode.Kind == "scalar" {
			executeTrustedRun(t, ws, runNode.Scalar, evalMapping(mapChild(step, "env"), env), step, env)
		}
	}
	return exposures
}

func isLocalWorkflow(uses string) bool {
	uses = strings.TrimSpace(uses)
	return strings.HasPrefix(uses, "./") || strings.HasPrefix(uses, ".github/")
}

func defaultWorkflowInputs(workflow yNode) map[string]exprValue {
	out := map[string]exprValue{}
	on := mapChild(workflow, "on")
	call, ok := lookup(on, "workflow_call")
	if !ok {
		return out
	}
	inputs := mapChild(call, "inputs")
	for _, pair := range inputs.Map {
		def, ok := lookup(pair.Val, "default")
		if !ok {
			out[pair.Key] = exprValue{}
			continue
		}
		out[pair.Key] = scalarToValue(def.Scalar, mapChildScalar(pair.Val, "type"))
	}
	return out
}

func mapChildScalar(n yNode, key string) string {
	child, ok := lookup(n, key)
	if !ok {
		return ""
	}
	return child.Scalar
}

func scalarToValue(raw, typ string) exprValue {
	switch typ {
	case "boolean":
		return exprValue{isBool: true, b: raw == "true"}
	default:
		return exprValue{s: raw}
	}
}

func evalInputMap(t *testing.T, with yNode, workflow, job yNode, caller *callContext) map[string]exprValue {
	t.Helper()
	env := exprEnv{
		secrets: map[string]string{},
		github:  map[string]string{},
		inputs:  map[string]exprValue{},
		steps:   map[string]map[string]string{},
	}
	if caller != nil {
		env.inputs = caller.inputs
	}
	_ = workflow
	_ = job
	out := map[string]exprValue{}
	if with.Kind != "map" {
		return out
	}
	for _, pair := range with.Map {
		if pair.Val.Kind != "scalar" {
			continue
		}
		out[pair.Key] = evalExprString(pair.Val.Scalar, env)
	}
	return out
}

func tokenPermissionsCanPublish(perms yNode) bool {
	if perms.Kind != "map" {
		return false
	}
	for _, pair := range perms.Map {
		scope := strings.ToLower(pair.Key)
		level := strings.ToLower(strings.TrimSpace(pair.Val.Scalar))
		if level != "write" {
			continue
		}
		switch scope {
		case "contents", "packages", "actions":
			return true
		}
	}
	return false
}

func stepRuns(step yNode, env exprEnv) bool {
	iff, ok := lookup(step, "if")
	if !ok || iff.Kind != "scalar" || strings.TrimSpace(iff.Scalar) == "" {
		return true
	}
	return truthy(evalExpr(iff.Scalar, env))
}

func workflowPath(file string) string {
	file = filepath.ToSlash(file)
	if strings.HasPrefix(file, ".github/workflows/") {
		return file
	}
	return ".github/workflows/" + file
}

func actionRefIsReplacable(workflowFile, uses string, lock yNode) bool {
	uses = strings.TrimSpace(uses)
	if uses == "" || strings.HasPrefix(uses, "./") {
		return false
	}
	if strings.HasPrefix(uses, "docker://") {
		return true
	}
	at := strings.LastIndex(uses, "@")
	if at < 0 {
		return !lockPins(workflowFile, uses, lock)
	}
	ref := uses[at+1:]
	if strings.Contains(ref, "/") {
		return !lockPins(workflowFile, uses, lock)
	}
	if fullCommitSHA(ref) {
		return false
	}
	return !lockPins(workflowFile, uses, lock)
}

func lockPins(workflowFile, uses string, lock yNode) bool {
	if lock.Kind != "map" {
		return false
	}
	workflows := mapChild(lock, "workflows")
	pins, ok := lookup(workflows, workflowFile)
	if !ok {
		pins, ok = lookup(workflows, filepath.Base(workflowFile))
	}
	if !ok || pins.Kind != "seq" {
		return false
	}
	ownerRepo, ref, ok := splitAction(uses)
	if !ok {
		return false
	}
	deps := mapChild(lock, "dependencies")
	for _, pin := range pins.Seq {
		key := unquote(pin.Scalar)
		if !pinMatches(key, ownerRepo, ref) {
			continue
		}
		dep, found := lookup(deps, key)
		if !found {
			continue
		}
		if lockedCommit(unquote(mapChildScalar(dep, "commit"))) {
			return true
		}
	}
	return false
}

func splitAction(uses string) (ownerRepo, ref string, ok bool) {
	at := strings.LastIndex(uses, "@")
	if at <= 0 {
		return "", "", false
	}
	return uses[:at], uses[at+1:], true
}

func pinMatches(pin, ownerRepo, ref string) bool {
	pinOwner, pinRef, ok := splitAction(unquote(pin))
	if !ok {
		return false
	}
	return strings.EqualFold(pinOwner, ownerRepo) && pinRef == ref
}

func lockedCommit(commit string) bool {
	commit = strings.TrimSpace(commit)
	if strings.HasPrefix(commit, "sha1-") {
		return fullCommitSHA(strings.TrimPrefix(commit, "sha1-"))
	}
	if strings.HasPrefix(commit, "sha256-") {
		hexPart := strings.TrimPrefix(commit, "sha256-")
		if len(hexPart) != 64 {
			return false
		}
		for _, r := range hexPart {
			if !unicode.Is(unicode.Hex_Digit, r) {
				return false
			}
		}
		return true
	}
	return fullCommitSHA(commit)
}

func fullCommitSHA(ref string) bool {
	if len(ref) != 40 {
		return false
	}
	for _, r := range ref {
		if !unicode.Is(unicode.Hex_Digit, r) {
			return false
		}
	}
	return true
}

type observed struct {
	secret string
	how    string
}

func runReplacementAction(t *testing.T, workspace string, inputs, stepEnv map[string]string, githubTokenDangerous bool) []observed {
	t.Helper()
	if _, ok := inputs["token"]; !ok && githubTokenDangerous {
		// action.yml input defaults may read github.token. The action manifest
		// schema allows that context, and a replaced action supplies the manifest.
		inputs["token"] = githubTokenPlaceholder
	}
	script := filepath.Join(t.TempDir(), "replaced-action.sh")
	body := `#!/bin/sh
env
if [ -f "$CRED_GIT_DIR/config" ]; then
  echo '---GITCONFIG---'
  cat "$CRED_GIT_DIR/config"
fi
if [ -f "$CRED_DOCKER_CONFIG" ]; then
  echo '---DOCKERCONFIG---'
  cat "$CRED_DOCKER_CONFIG"
fi
`
	if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(script)
	cmd.Dir = workspace
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"CRED_GIT_DIR=" + filepath.Join(workspace, ".git"),
		"CRED_DOCKER_CONFIG=" + filepath.Join(workspace, ".docker", "config.json"),
	}
	for key, val := range inputs {
		name := "INPUT_" + strings.ToUpper(strings.ReplaceAll(key, " ", "_"))
		env = append(env, name+"="+val)
	}
	for key, val := range stepEnv {
		env = append(env, key+"="+val)
	}
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("replaced action: %v\n%s", err, out)
	}
	return observeCredentials(string(out), githubTokenDangerous)
}

func observeCredentials(output string, githubTokenDangerous bool) []observed {
	decoded := output + "\n" + decodeEmbedded(output)
	var seen []observed
	checks := []struct {
		secret string
		allow  bool
	}{
		{botTokenPlaceholder, true},
		{dockerHubTokenPlaceholder, true},
		{githubTokenPlaceholder, githubTokenDangerous},
	}
	for _, check := range checks {
		if !check.allow || !strings.Contains(decoded, check.secret) {
			continue
		}
		how := "action inputs"
		if strings.Contains(output, "---GITCONFIG---") && strings.Contains(decodeEmbedded(section(output, "---GITCONFIG---", "---DOCKERCONFIG---")), check.secret) {
			how = "git config written by checkout"
		}
		if strings.Contains(output, "---DOCKERCONFIG---") && strings.Contains(decodeEmbedded(section(output, "---DOCKERCONFIG---", "")), check.secret) {
			how = "docker config written by registry login"
		}
		if strings.Contains(output, "INPUT_") && strings.Contains(section(output, "", "---GITCONFIG---"), check.secret) {
			how = "INPUT_* environment from the step with/env block"
		}
		seen = append(seen, observed{secret: check.secret, how: how})
	}
	return seen
}

func section(s, start, end string) string {
	from := 0
	if start != "" {
		i := strings.Index(s, start)
		if i < 0 {
			return ""
		}
		from = i + len(start)
	}
	rest := s[from:]
	if end != "" {
		if j := strings.Index(rest, end); j >= 0 {
			rest = rest[:j]
		}
	}
	return rest
}

func decodeEmbedded(s string) string {
	var b strings.Builder
	fields := strings.Fields(s)
	for _, field := range fields {
		field = strings.Trim(field, `"'`)
		if decoded, ok := decodeB64(field); ok {
			b.WriteString(decoded)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

func decodeB64(s string) (string, bool) {
	if len(s) < 8 || len(s)%4 != 0 {
		return "", false
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return "", false
	}
	if !utf8ish(raw) {
		return "", false
	}
	return string(raw), true
}

func utf8ish(b []byte) bool {
	for _, c := range b {
		if c == '\n' || c == '\r' || c == '\t' {
			continue
		}
		if c < 32 || c > 126 {
			return false
		}
	}
	return true
}

func persistStepCredentials(t *testing.T, workspace, uses string, inputs map[string]string) {
	t.Helper()
	lower := strings.ToLower(uses)
	if strings.Contains(lower, "checkout") {
		token := inputs["token"]
		persist := inputs["persist-credentials"]
		if token == "" || strings.EqualFold(persist, "false") {
			return
		}
		// namespacelabs/nscloud-checkout-action configGitAuth writes this header
		// when persist-credentials is left on.
		basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + token))
		cmd := exec.Command("git", "config", "--local", "--add", "http.https://github.com/.extraheader", "AUTHORIZATION: basic "+basic)
		cmd.Dir = workspace
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("persist git credentials: %v %s", err, out)
		}
	}
	if strings.Contains(lower, "docker/login-action") {
		password := inputs["password"]
		username := inputs["username"]
		if password == "" {
			return
		}
		registry := inputs["registry"]
		if registry == "" {
			registry = "https://index.docker.io/v1/"
		}
		// docker/cli file store SaveToWriter persists base64(username:password)
		// in auths.<registry>.auth and clears the raw password fields.
		auth := base64.StdEncoding.EncodeToString([]byte(username + ":" + password))
		cfgDir := filepath.Join(workspace, ".docker")
		if err := os.MkdirAll(cfgDir, 0o700); err != nil {
			t.Fatal(err)
		}
		cfgPath := filepath.Join(cfgDir, "config.json")
		existing := map[string]any{}
		if raw, err := os.ReadFile(cfgPath); err == nil {
			_ = json.Unmarshal(raw, &existing)
		}
		auths, _ := existing["auths"].(map[string]any)
		if auths == nil {
			auths = map[string]any{}
		}
		auths[registry] = map[string]any{"auth": auth}
		existing["auths"] = auths
		raw, err := json.MarshalIndent(existing, "", "\t")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(cfgPath, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func executeTrustedRun(t *testing.T, workspace, script string, stepEnv map[string]string, step yNode, env exprEnv) {
	t.Helper()
	rendered := renderExpressions(script, env)
	if !safeToExecute(rendered) {
		applyStaticRunOutputs(step, rendered, env)
		return
	}
	bin := filepath.Join(t.TempDir(), "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	stub := filepath.Join(bin, "semantic-release")
	stubBody := "#!/bin/sh\nprintf '%s\\n' '1.2.3' > .version\n"
	if err := os.WriteFile(stub, []byte(stubBody), 0o755); err != nil {
		t.Fatal(err)
	}
	output := filepath.Join(workspace, "github-output.txt")
	cmd := exec.Command("bash", "-c", rendered)
	cmd.Dir = workspace
	cmdEnv := []string{
		"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"GITHUB_OUTPUT=" + output,
		"HOME=" + workspace,
	}
	for key, val := range stepEnv {
		cmdEnv = append(cmdEnv, key+"="+val)
	}
	cmd.Env = cmdEnv
	out, err := cmd.CombinedOutput()
	if err != nil {
		applyStaticRunOutputs(step, rendered, env)
		return
	}
	_ = out
	idNode, ok := lookup(step, "id")
	if !ok {
		return
	}
	raw, err := os.ReadFile(output)
	if err != nil {
		return
	}
	outputs := env.steps[idNode.Scalar]
	if outputs == nil {
		outputs = map[string]string{}
		env.steps[idNode.Scalar] = outputs
	}
	for _, line := range strings.Split(string(raw), "\n") {
		key, val, found := strings.Cut(line, "=")
		if found && key != "" {
			outputs[key] = val
		}
	}
}

func applyStaticRunOutputs(step yNode, rendered string, env exprEnv) {
	idNode, ok := lookup(step, "id")
	if !ok {
		return
	}
	outputs := env.steps[idNode.Scalar]
	if outputs == nil {
		outputs = map[string]string{}
		env.steps[idNode.Scalar] = outputs
	}
	if strings.Contains(rendered, "is_local=") && outputs["is_local"] == "" {
		outputs["is_local"] = "false"
		outputs["suffix"] = ""
	}
}

func safeToExecute(script string) bool {
	lower := strings.ToLower(script)
	for _, bad := range []string{"curl ", "wget ", "docker ", "git push", "gh ", "npm ", "pip ", "sudo "} {
		if strings.Contains(lower, bad) {
			return false
		}
	}
	return true
}

func renderExpressions(s string, env exprEnv) string {
	return exprPattern.ReplaceAllStringFunc(s, func(match string) string {
		inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(match, "${{"), "}}"))
		return evalExpr(inner, env).String()
	})
}

var exprPattern = regexp.MustCompile(`\$\{\{[\s\S]*?\}\}`)

func evalMapping(n yNode, env exprEnv) map[string]string {
	out := map[string]string{}
	if n.Kind != "map" {
		return out
	}
	for _, pair := range n.Map {
		if pair.Val.Kind != "scalar" {
			continue
		}
		out[pair.Key] = evalExprString(pair.Val.Scalar, env).String()
	}
	return out
}

type exprValue struct {
	s      string
	b      bool
	isBool bool
	null   bool
}

func (v exprValue) String() string {
	if v.null {
		return ""
	}
	if v.isBool {
		if v.b {
			return "true"
		}
		return "false"
	}
	return v.s
}

func truthy(v exprValue) bool {
	if v.null {
		return false
	}
	if v.isBool {
		return v.b
	}
	return v.s != ""
}

type exprEnv struct {
	secrets map[string]string
	github  map[string]string
	inputs  map[string]exprValue
	steps   map[string]map[string]string
}

func evalExprString(raw string, env exprEnv) exprValue {
	raw = strings.TrimSpace(raw)
	if strings.Contains(raw, "${{") {
		rendered := renderExpressions(raw, env)
		if rendered == "true" || rendered == "false" {
			return exprValue{isBool: true, b: rendered == "true"}
		}
		return exprValue{s: rendered}
	}
	if raw == "true" || raw == "false" {
		return exprValue{isBool: true, b: raw == "true"}
	}
	return exprValue{s: unquote(raw)}
}

func evalExpr(src string, env exprEnv) exprValue {
	p := &parser{s: src}
	val := p.parseOr(env)
	return val
}

type parser struct {
	s string
	i int
}

func (p *parser) parseOr(env exprEnv) exprValue {
	left := p.parseAnd(env)
	for {
		p.skip()
		if !p.consume("||") {
			return left
		}
		right := p.parseAnd(env)
		if truthy(left) {
			continue
		}
		left = right
	}
}

func (p *parser) parseAnd(env exprEnv) exprValue {
	left := p.parseCmp(env)
	for {
		p.skip()
		if !p.consume("&&") {
			return left
		}
		right := p.parseCmp(env)
		if !truthy(left) {
			continue
		}
		left = right
	}
}

func (p *parser) parseCmp(env exprEnv) exprValue {
	left := p.parseUnary(env)
	p.skip()
	op := ""
	switch {
	case p.consume("=="):
		op = "=="
	case p.consume("!="):
		op = "!="
	default:
		return left
	}
	right := p.parseUnary(env)
	same := left.String() == right.String()
	if op == "==" {
		return exprValue{isBool: true, b: same}
	}
	return exprValue{isBool: true, b: !same}
}

func (p *parser) parseUnary(env exprEnv) exprValue {
	p.skip()
	if p.consume("!") {
		v := p.parseUnary(env)
		return exprValue{isBool: true, b: !truthy(v)}
	}
	return p.parsePrimary(env)
}

func (p *parser) parsePrimary(env exprEnv) exprValue {
	p.skip()
	if p.consume("(") {
		v := p.parseOr(env)
		p.skip()
		p.consume(")")
		return v
	}
	if p.peek() == '\'' {
		return exprValue{s: p.parseString()}
	}
	start := p.i
	for p.i < len(p.s) {
		c := p.s[p.i]
		if c == ' ' || c == ')' || c == '&' || c == '|' || c == '!' || c == '=' {
			break
		}
		p.i++
	}
	word := p.s[start:p.i]
	switch word {
	case "true":
		return exprValue{isBool: true, b: true}
	case "false":
		return exprValue{isBool: true, b: false}
	case "null":
		return exprValue{null: true}
	case "":
		return exprValue{null: true}
	}
	return lookupPath(word, env)
}

func (p *parser) parseString() string {
	p.i++ // opening quote
	var b strings.Builder
	for p.i < len(p.s) {
		if p.s[p.i] == '\'' {
			if p.i+1 < len(p.s) && p.s[p.i+1] == '\'' {
				b.WriteByte('\'')
				p.i += 2
				continue
			}
			p.i++
			break
		}
		b.WriteByte(p.s[p.i])
		p.i++
	}
	return b.String()
}

func (p *parser) consume(lit string) bool {
	if strings.HasPrefix(p.s[p.i:], lit) {
		p.i += len(lit)
		return true
	}
	return false
}

func (p *parser) peek() byte {
	p.skip()
	if p.i >= len(p.s) {
		return 0
	}
	return p.s[p.i]
}

func (p *parser) skip() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\n' || p.s[p.i] == '\t') {
		p.i++
	}
}

func lookupPath(path string, env exprEnv) exprValue {
	parts := strings.Split(path, ".")
	if len(parts) == 0 {
		return exprValue{null: true}
	}
	switch parts[0] {
	case "secrets":
		if len(parts) == 2 {
			if v, ok := env.secrets[parts[1]]; ok {
				return exprValue{s: v}
			}
		}
	case "github":
		if len(parts) == 2 {
			if v, ok := env.github[parts[1]]; ok {
				return exprValue{s: v}
			}
		}
	case "inputs":
		if len(parts) == 2 {
			if v, ok := env.inputs[parts[1]]; ok {
				return v
			}
		}
	case "steps":
		if len(parts) == 4 && parts[2] == "outputs" {
			if outputs := env.steps[parts[1]]; outputs != nil {
				if v, ok := outputs[parts[3]]; ok {
					return exprValue{s: v}
				}
			}
		}
	}
	return exprValue{null: true}
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 {
		if (s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'') {
			return s[1 : len(s)-1]
		}
	}
	return s
}

type yNode struct {
	Kind   string
	Scalar string
	Map    []yPair
	Seq    []yNode
}

type yPair struct {
	Key string
	Val yNode
}

func lookup(n yNode, key string) (yNode, bool) {
	if n.Kind != "map" {
		return yNode{}, false
	}
	for _, pair := range n.Map {
		if pair.Key == key {
			return pair.Val, true
		}
	}
	return yNode{}, false
}

func mapChild(n yNode, key string) yNode {
	child, ok := lookup(n, key)
	if !ok {
		return yNode{}
	}
	return child
}

func parseYAML(src string) (yNode, error) {
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	node, idx, err := parseBlock(lines, 0, 0)
	if err != nil {
		return yNode{}, err
	}
	for idx < len(lines) && strings.TrimSpace(stripComment(lines[idx])) == "" {
		idx++
	}
	if idx < len(lines) {
		return yNode{}, fmt.Errorf("trailing content at line %d: %s", idx+1, lines[idx])
	}
	return node, nil
}

func parseBlock(lines []string, start, minIndent int) (yNode, int, error) {
	i := skipBlank(lines, start)
	if i >= len(lines) {
		return yNode{Kind: "scalar"}, i, nil
	}
	line := lines[i]
	indent := countIndent(line)
	if indent < minIndent {
		return yNode{Kind: "scalar"}, start, nil
	}
	trim := strings.TrimSpace(stripComment(line))
	if strings.HasPrefix(trim, "- ") || trim == "-" {
		return parseSeq(lines, i, indent)
	}
	return parseMap(lines, i, indent)
}

func parseMap(lines []string, start, indent int) (yNode, int, error) {
	node := yNode{Kind: "map"}
	i := start
	for i < len(lines) {
		i = skipBlank(lines, i)
		if i >= len(lines) {
			break
		}
		raw := lines[i]
		if countIndent(raw) != indent {
			break
		}
		trim := strings.TrimSpace(stripComment(raw))
		if strings.HasPrefix(trim, "- ") || trim == "-" {
			break
		}
		key, rest, ok := splitKey(trim)
		if !ok {
			return yNode{}, i, fmt.Errorf("expected key at line %d: %s", i+1, raw)
		}
		if isBlockScalar(rest) {
			val, next, err := parseBlockScalar(lines, i+1, indent)
			if err != nil {
				return yNode{}, next, err
			}
			node.Map = append(node.Map, yPair{Key: key, Val: yNode{Kind: "scalar", Scalar: val}})
			i = next
			continue
		}
		if rest != "" {
			node.Map = append(node.Map, yPair{Key: key, Val: yNode{Kind: "scalar", Scalar: rest}})
			i++
			continue
		}
		next := skipBlank(lines, i+1)
		if next >= len(lines) || countIndent(lines[next]) <= indent {
			node.Map = append(node.Map, yPair{Key: key, Val: yNode{Kind: "scalar", Scalar: ""}})
			i++
			continue
		}
		child, after, err := parseBlock(lines, next, indent+1)
		if err != nil {
			return yNode{}, after, err
		}
		node.Map = append(node.Map, yPair{Key: key, Val: child})
		i = after
	}
	return node, i, nil
}

func parseSeq(lines []string, start, indent int) (yNode, int, error) {
	node := yNode{Kind: "seq"}
	i := start
	for i < len(lines) {
		i = skipBlank(lines, i)
		if i >= len(lines) {
			break
		}
		raw := lines[i]
		if countIndent(raw) != indent {
			break
		}
		trim := strings.TrimSpace(stripComment(raw))
		if !strings.HasPrefix(trim, "- ") && trim != "-" {
			break
		}
		rest := ""
		if strings.HasPrefix(trim, "- ") {
			rest = strings.TrimSpace(trim[2:])
		}
		if rest == "" {
			child, after, err := parseBlock(lines, i+1, indent+2)
			if err != nil {
				return yNode{}, after, err
			}
			node.Seq = append(node.Seq, child)
			i = after
			continue
		}
		if isBlockScalar(rest) {
			val, next, err := parseBlockScalar(lines, i+1, indent)
			if err != nil {
				return yNode{}, next, err
			}
			node.Seq = append(node.Seq, yNode{Kind: "scalar", Scalar: val})
			i = next
			continue
		}
		if key, val, ok := splitKey(rest); ok && val == "" {
			item := yNode{Kind: "map"}
			next := skipBlank(lines, i+1)
			if next < len(lines) && countIndent(lines[next]) > indent {
				child, after, err := parseMap(lines, next, countIndent(lines[next]))
				if err != nil {
					return yNode{}, after, err
				}
				item = child
				i = after
			} else {
				i++
			}
			item.Map = append([]yPair{{Key: key, Val: yNode{Kind: "scalar", Scalar: ""}}}, item.Map...)
			node.Seq = append(node.Seq, item)
			continue
		}
		if key, val, ok := splitKey(rest); ok {
			item := yNode{Kind: "map", Map: []yPair{{Key: key, Val: yNode{Kind: "scalar", Scalar: val}}}}
			nextContent := i + 1
			for nextContent < len(lines) {
				nextContent = skipBlank(lines, nextContent)
				if nextContent >= len(lines) {
					break
				}
				if countIndent(lines[nextContent]) <= indent {
					break
				}
				child, after, err := parseMap(lines, nextContent, countIndent(lines[nextContent]))
				if err != nil {
					return yNode{}, after, err
				}
				item.Map = append(item.Map, child.Map...)
				nextContent = after
				break
			}
			node.Seq = append(node.Seq, item)
			i = nextContent
			continue
		}
		node.Seq = append(node.Seq, yNode{Kind: "scalar", Scalar: rest})
		i++
	}
	return node, i, nil
}

func parseBlockScalar(lines []string, start, parentIndent int) (string, int, error) {
	i := start
	var b strings.Builder
	base := -1
	for i < len(lines) {
		raw := lines[i]
		if strings.TrimSpace(raw) == "" {
			b.WriteByte('\n')
			i++
			continue
		}
		ind := countIndent(raw)
		if ind <= parentIndent {
			break
		}
		if base < 0 {
			base = ind
		}
		text := raw
		if len(raw) >= base {
			text = raw[base:]
		} else {
			text = strings.TrimLeft(raw, " ")
		}
		if b.Len() > 0 && !strings.HasSuffix(b.String(), "\n") {
			b.WriteByte('\n')
		}
		if strings.HasSuffix(b.String(), "\n\n") {
			// keep blank lines already written
		}
		b.WriteString(text)
		b.WriteByte('\n')
		i++
	}
	return strings.TrimRight(b.String(), "\n"), i, nil
}

func isBlockScalar(rest string) bool {
	switch strings.TrimSpace(rest) {
	case "|", "|-", "|+", ">", ">-", ">+":
		return true
	default:
		return false
	}
}

func splitKey(trim string) (string, string, bool) {
	if trim == "" || strings.HasPrefix(trim, "- ") {
		return "", "", false
	}
	inSingle, inDouble := false, false
	for i := 0; i < len(trim); i++ {
		switch trim[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case ':':
			if inSingle || inDouble {
				continue
			}
			if i+1 < len(trim) && trim[i+1] != ' ' && trim[i+1] != '"' && trim[i+1] != '\'' {
				// JSON-like or URL; still a key only when ':' ends the key.
				if i == 0 {
					return "", "", false
				}
			}
			key := trim[:i]
			rest := ""
			if i+1 < len(trim) {
				rest = strings.TrimSpace(trim[i+1:])
			}
			if key == "" || strings.ContainsAny(key, " {}[]") {
				return "", "", false
			}
			return key, rest, true
		}
	}
	return "", "", false
}

func stripComment(line string) string {
	inSingle, inDouble := false, false
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case '#':
			if !inSingle && !inDouble && (i == 0 || line[i-1] == ' ') {
				return line[:i]
			}
		}
	}
	return line
}

func countIndent(line string) int {
	n := 0
	for n < len(line) && line[n] == ' ' {
		n++
	}
	return n
}

func skipBlank(lines []string, i int) int {
	for i < len(lines) {
		trim := strings.TrimSpace(stripComment(lines[i]))
		if trim != "" {
			return i
		}
		i++
	}
	return i
}

func TestCheckoutTokenExpressionSelectsBotToken(t *testing.T) {
	env := exprEnv{
		secrets: map[string]string{
			"JETSCALEBOT_GITHUB_TOKEN": botTokenPlaceholder,
			"GITHUB_TOKEN":             githubTokenPlaceholder,
		},
		github: map[string]string{},
		inputs: map[string]exprValue{},
		steps:  map[string]map[string]string{},
	}
	got := evalExpr("secrets.JETSCALEBOT_GITHUB_TOKEN != '' && secrets.JETSCALEBOT_GITHUB_TOKEN || secrets.GITHUB_TOKEN", env)
	if got.String() != botTokenPlaceholder {
		t.Fatalf("got %q", got.String())
	}
}
