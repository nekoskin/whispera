package client

import (
	"os"
	"path/filepath"
	"testing"
)

func seedBypassFiles(t *testing.T, dir string) {
	t.Helper()
	for _, name := range []string{
		"policy-online.json",
		"policy-online.json.bak",
		"policy-tuned.bin",
		genePoolFile,
		thinkerStateFile,
		synthConfigsFile,
		vmInventionsFile,
		sigGuardFile,
		"device.id",
		"dials.csv",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("test"), 0600); err != nil {
			t.Fatal(err)
		}
	}
}

func fileExists(dir, name string) bool {
	_, err := os.Stat(filepath.Join(dir, name))
	return err == nil
}

func TestAutoResetOnStartup_SameBinaryAndServerKeepsMemory(t *testing.T) {
	dir := t.TempDir()
	seedBypassFiles(t, dir)

	// First run writes stamp without clearing.
	if cleared, _ := checkAutoResetInDir(dir, "app/v0.9.15", "1000:100", "48.102.41.11:443"); cleared {
		t.Fatal("first run must not clear existing memory")
	}
	// Normal restart with same binary and same server keeps everything.
	if cleared, _ := checkAutoResetInDir(dir, "app/v0.9.15", "1000:100", "48.102.41.11:443"); cleared {
		t.Fatal("normal restart must not clear bypass memory")
	}
	if !fileExists(dir, "policy-online.json") || !fileExists(dir, genePoolFile) || !fileExists(dir, "policy-tuned.bin") {
		t.Fatal("normal restart deleted bypass memory files")
	}
}

func TestAutoResetOnStartup_ServerChangeClearsBypassKeepsTunedAndDeviceID(t *testing.T) {
	dir := t.TempDir()
	seedBypassFiles(t, dir)

	checkAutoResetInDir(dir, "app/v0.9.15", "1000:100", "13.143.66.78:443")
	cleared, _ := checkAutoResetInDir(dir, "app/v0.9.15", "1000:100", "48.102.41.11:443")
	if !cleared {
		t.Fatal("expected server change to trigger auto-reset")
	}
	if fileExists(dir, "policy-online.json") || fileExists(dir, genePoolFile) || fileExists(dir, synthConfigsFile) {
		t.Fatal("server change did not remove bypass cache files")
	}
	if !fileExists(dir, "policy-tuned.bin") || !fileExists(dir, "device.id") || !fileExists(dir, "dials.csv") {
		t.Fatal("server change removed policy-tuned.bin, device.id, or dials.csv")
	}
}

func TestAutoResetOnStartup_BinaryReinstallClearsTunedToo(t *testing.T) {
	dir := t.TempDir()
	seedBypassFiles(t, dir)

	checkAutoResetInDir(dir, "app/v0.9.15", "1000:100", "48.102.41.11:443")
	// Same version string, but new binary size/mtime (reinstalled MSI).
	cleared, _ := checkAutoResetInDir(dir, "app/v0.9.15", "2000:200", "48.102.41.11:443")
	if !cleared {
		t.Fatal("expected binary reinstall to trigger auto-reset")
	}
	if fileExists(dir, "policy-online.json") || fileExists(dir, "policy-tuned.bin") {
		t.Fatal("binary reinstall did not remove policy-online.json and policy-tuned.bin")
	}
	if !fileExists(dir, "device.id") || !fileExists(dir, "dials.csv") {
		t.Fatal("binary reinstall must preserve device.id and dials.csv")
	}
}
