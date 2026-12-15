package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Published dev images must not execute attacker-controlled installer bytes.
// The command fails while those RUN steps still accept substituted responses.
func TestPublishedImagesDoNotRunUnauthenticatedInstallers(t *testing.T) {
	root, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	script := filepath.Join(root, "test", "live_installer_supply_chain_test.py")
	cmd := exec.Command("python3", script)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("unauthenticated installer bytes were executed or the replay could not run:\n%s", out)
	}
}
