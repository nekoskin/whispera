package client

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

func deviceIDPath() string {
	return statePath("device.id")
}

func onlinePolicyPath() string {
	return statePath(onlinePolicyFile)
}

func stateDir() string {
	if stateDirFlag != nil && *stateDirFlag != "" {
		if err := os.MkdirAll(*stateDirFlag, 0o700); err == nil {
			return *stateDirFlag
		}
		return *stateDirFlag
	}
	// On Android there is no home directory and the temp one is not ours to
	// write in: every save failed and said so in the log, thousands of times.
	// The log file we were given sits in the app's own directory, so state goes
	// beside it.
	if mobileMode && *logFilePath != "" {
		if dir := filepath.Dir(*logFilePath); dir != "" && dir != "." {
			if err := os.MkdirAll(dir, 0o700); err == nil {
				return dir
			}
		}
	}
	if runtime.GOOS == "windows" {
		appData := os.Getenv("APPDATA")
		if appData == "" {
			appData = os.TempDir()
		}
		dir := filepath.Join(appData, "whispera")
		if err := os.MkdirAll(dir, 0o700); err == nil {
			return dir
		}
		return dir
	}
	if home, err := os.UserHomeDir(); err == nil {
		dir := filepath.Join(home, ".whispera")
		if err := os.MkdirAll(dir, 0o700); err == nil {
			return dir
		}
	}
	dir := filepath.Join(os.TempDir(), ".whispera")
	if err := os.MkdirAll(dir, 0o700); err == nil {
		return dir
	}
	return os.TempDir()
}

func statePath(name string) string {
	return filepath.Join(stateDir(), name)
}

// migrateLegacyStateDir copies device.id and dials.csv from the legacy
// %APPDATA%\whispera folder into -state-dir once when migrating to a unified
// client directory. Existing files in -state-dir are never overwritten.
func migrateLegacyStateDir() {
	if runtime.GOOS != "windows" || stateDirFlag == nil || *stateDirFlag == "" {
		return
	}
	appData := os.Getenv("APPDATA")
	if appData == "" {
		return
	}
	legacy := filepath.Join(appData, "whispera")
	dst := stateDir()
	if filepath.Clean(legacy) == filepath.Clean(dst) {
		return
	}
	for _, name := range []string{"device.id", dialTraceFile} {
		dstPath := filepath.Join(dst, name)
		if _, err := os.Stat(dstPath); err == nil {
			continue
		}
		data, err := os.ReadFile(filepath.Join(legacy, name))
		if err != nil || len(data) == 0 {
			continue
		}
		_ = os.WriteFile(dstPath, data, 0o600)
	}
}

func loadOrCreateDeviceID() ([16]byte, error) {
	var id [16]byte
	path := deviceIDPath()

	data, err := os.ReadFile(path)
	if err == nil {
		s := strings.TrimSpace(string(data))
		l, decErr := hex.DecodeString(s)
		if decErr == nil && len(l) == 16 {
			copy(id[:], l)
			return id, nil
		}
	}

	if _, err := rand.Read(id[:]); err != nil {
		return id, fmt.Errorf("failed to generate device ID: %w", err)
	}

	id[6] = (id[6] & 0x0f) | 0x40
	id[8] = (id[8] & 0x3f) | 0x80

	if mkErr := os.MkdirAll(filepath.Dir(path), 0700); mkErr == nil {
		_ = os.WriteFile(path, []byte(hex.EncodeToString(id[:])+"\n"), 0600)
	}

	return id, nil
}
