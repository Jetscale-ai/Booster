package main

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

// TestUntrustedGhActReleaseIsNotInstalledOrExecuted runs the dev image's
// gh-act install recipe and the devcontainer invocation of `gh act` against
// release bytes the release host can substitute. The image must not install
// those bytes and must not execute them.
func TestUntrustedGhActReleaseIsNotInstalledOrExecuted(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("locate test source")
	}
	script := filepath.Join(filepath.Dir(file), "test", "gh_act_untrusted_release.sh")
	cmd := exec.Command("bash", script)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("gh-act release bytes were installed or executed, or the exercise could not run:\n%s", out)
	}
	if len(out) > 0 {
		t.Log(string(out))
	}
}
