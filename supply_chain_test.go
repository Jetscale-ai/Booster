package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestReplacedNamespaceReleaseIsNotInstalled fails while the dev image installs
// nsc or devbox from a GitHub release archive that it does not verify.
func TestReplacedNamespaceReleaseIsNotInstalled(t *testing.T) {
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(root, "test", "nsc_release_integrity_test.py")
	cmd := exec.Command("python3", script)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("replaced Namespace release was installed or executed, or the harness failed:\n%s", out)
	}
}
