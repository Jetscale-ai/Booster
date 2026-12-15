package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestReplacedDevboxReleaseIsNotInstalled replays the Dockerfile install that
// downloads Devbox. A release origin that serves a different archive, and
// checksums for that archive, must not leave a program on PATH or execute it.
func TestReplacedDevboxReleaseIsNotInstalled(t *testing.T) {
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(root, "test", "devbox_supply_chain_test.sh")
	cmd := exec.Command("bash", script)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	t.Log(string(out))
	if err != nil {
		t.Fatalf("replaced Devbox release archive was installed or executed: %v", err)
	}
}
