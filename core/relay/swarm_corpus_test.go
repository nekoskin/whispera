package relay

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nekoskin/whispera/core/protocol"
)

func TestRecordSwarmCorpusWritesAnonymizedEntriesAndSkipsProbes(t *testing.T) {
	p := filepath.Join(t.TempDir(), "swarm-corpus.jsonl")
	t.Setenv("WHISPERA_SWARM_CORPUS", p)

	recordSwarmCorpus(protocol.SwarmReport{Bucket: "probe", Steps: 5})
	recordSwarmCorpus(protocol.SwarmReport{Bucket: "", BestGene: "i0/r3"})
	recordSwarmCorpus(protocol.SwarmReport{
		Bucket:   "v4/fix/t12/m22/r2",
		BestGene: "i0/r3/p0ms/s1/t0/m2/x0/q0/e0/d0",
		Steps:    12,
		ArmDeltas: []protocol.SwarmArmDelta{
			{Arm: 20, Bias: 0.42},
		},
	})

	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 1 {
		t.Fatalf("got %d lines, want 1: %q", len(lines), string(raw))
	}
	var got swarmCorpusEntry
	if err := json.Unmarshal([]byte(lines[0]), &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if got.Bucket != "v4/fix/t12/m22/r2" || got.BestGene != "i0/r3/p0ms/s1/t0/m2/x0/q0/e0/d0" || got.Steps != 12 {
		t.Fatalf("unexpected entry: %+v", got)
	}
}
