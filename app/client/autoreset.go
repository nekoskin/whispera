package client

import (
	"encoding/json"
	"fmt"
	stdlog "log"
	"os"
	"path/filepath"
	"strings"

	"github.com/nekoskin/whispera/core/protocol"
	"github.com/nekoskin/whispera/core/tunnel"
)

const clientStampFile = "client-stamp.json"

type clientStamp struct {
	Version string `json:"version,omitempty"`
	ExeSig  string `json:"exe_sig,omitempty"`
	Server  string `json:"server,omitempty"`
}

func currentExeSignature() string {
	exe, err := os.Executable()
	if err != nil || exe == "" {
		return ""
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil && resolved != "" {
		exe = resolved
	}
	info, err := os.Stat(exe)
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d:%d", info.Size(), info.ModTime().Unix())
}

// clearBypassMemoryFiles removes persisted bypass memory files from dir while
// keeping device.id and dials.csv intact. When includeTuned is true (manual
// reset or client binary update/reinstall), policy-tuned.bin is also removed.
func clearBypassMemoryFiles(dir string, includeTuned bool) {
	if dir == "" {
		return
	}
	files := []string{
		"policy-online.json",
		genePoolFile,
		thinkerStateFile,
		synthConfigsFile,
		vmInventionsFile,
		sigGuardFile,
	}
	if includeTuned {
		files = append(files, "policy-tuned.bin")
	}
	for _, name := range files {
		p := filepath.Join(dir, name)
		_ = os.Remove(p)
		_ = os.Remove(p + ".bak")
	}
}

// resetBypassMemory clears both in-memory bypass state and on-disk caches.
// Used by the manual /policy/reset endpoint and startup auto-reset.
func resetBypassMemory(includeTuned bool) {
	protocol.ResetOnlinePolicy()
	protocol.ResetGenePool()
	protocol.SharedThinker().ResetAll()
	protocol.SharedVMInventor().ResetAll()
	protocol.SharedSignatureGuard().ResetAll()
	tunnel.ResetAutoEvolve()
	tunnel.ResetAutoReset()
	if policyPath := onlinePolicyPath(); policyPath != "" {
		clearBypassMemoryFiles(filepath.Dir(policyPath), includeTuned)
	}
}

// checkAutoResetOnStartup inspects client-stamp.json in policyDir before
// loadOnlinePolicy() runs. It automatically clears stale bypass memory when:
//   1. The client binary was updated or reinstalled (Version or exe size:mtime changed).
//   2. The target server address changed (hosting / key migration).
//
// Normal restarts of the same binary against the same server keep all learned memory.
func checkAutoResetOnStartup(server string) {
	policyPath := onlinePolicyPath()
	if policyPath == "" {
		return
	}
	dir := filepath.Dir(policyPath)
	checkAutoResetInDir(dir, Version, currentExeSignature(), strings.TrimSpace(server))
}

func checkAutoResetInDir(dir, version, exeSig, server string) (cleared bool, reason string) {
	if dir == "" {
		return false, ""
	}
	stampPath := filepath.Join(dir, clientStampFile)
	cur := clientStamp{
		Version: strings.TrimSpace(version),
		ExeSig:  strings.TrimSpace(exeSig),
		Server:  strings.TrimSpace(server),
	}

	var prev clientStamp
	havePrev := false
	if raw, err := os.ReadFile(stampPath); err == nil {
		if json.Unmarshal(raw, &prev) == nil {
			havePrev = true
		}
	}

	if havePrev {
		binaryChanged := (prev.Version != "" && cur.Version != "" && prev.Version != cur.Version) ||
			(prev.ExeSig != "" && cur.ExeSig != "" && prev.ExeSig != cur.ExeSig)
		serverChanged := prev.Server != "" && cur.Server != "" && prev.Server != cur.Server

		switch {
		case binaryChanged:
			reason = fmt.Sprintf("client updated/reinstalled (%s -> %s)", prev.Version, cur.Version)
			stdlog.Printf("[POLICY] %s: auto-clearing bypass memory", reason)
			clearBypassMemoryFiles(dir, true)
			cleared = true
		case serverChanged:
			reason = fmt.Sprintf("server changed (%s -> %s)", prev.Server, cur.Server)
			stdlog.Printf("[POLICY] %s: auto-clearing bypass memory", reason)
			clearBypassMemoryFiles(dir, false)
			cleared = true
		}
	}

	_ = os.MkdirAll(dir, 0700)
	if data, err := json.Marshal(cur); err == nil {
		_ = os.WriteFile(stampPath, data, 0600)
	}
	return cleared, reason
}
