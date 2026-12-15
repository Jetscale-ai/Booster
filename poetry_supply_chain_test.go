package main

import (
	"os"
	"os/exec"
	"testing"
)

// TestPoetryInstallerSupplyChain fails while a published dev image executes the
// live Poetry installer, and passes once that installer cannot run attacker-controlled bytes.
func TestPoetryInstallerSupplyChain(t *testing.T) {
	cmd := exec.Command("python3", "test/poetry_installer_supply_chain_test.py")
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("Poetry installer supply-chain check failed: %v", err)
	}
}
