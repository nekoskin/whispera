package protocol

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/nekoskin/whispera/core/asn_bypass"
)

func TestParseGeneRoundTripExtendedAndLegacy(t *testing.T) {
	legacy, ok := ParseGene("i2/r4/p5ms/s1/t3")
	if !ok {
		t.Fatal("ParseGene failed on legacy string")
	}
	if legacy.Ident != 2 || legacy.Records != 4 || legacy.PauseMs != 5 || legacy.Scramble != 1 || legacy.PhantomTTL != 3 {
		t.Fatalf("unexpected legacy gene: %+v", legacy)
	}
	if legacy.String() != "i2/r4/p5ms/s1/t3" {
		t.Fatalf("legacy String() = %q", legacy.String())
	}

	ext := Gene{
		Ident:     1,
		Records:   2,
		PauseMs:   6,
		SplitMode: asn_bypass.SplitModeMixed,
		SplitPos:  asn_bypass.SplitPosMSSCross,
		DropPQ:    true,
		DropECH:   true,
		PadToMSS:  true,
	}
	parsed, ok := ParseGene(ext.String())
	if !ok {
		t.Fatalf("ParseGene failed on %q", ext.String())
	}
	if parsed != ext {
		t.Fatalf("round-trip mismatch: got %+v want %+v", parsed, ext)
	}
}

func TestGenePoolEvolvesAroundBlockAndPivotsOnNewBlock(t *testing.T) {
	pool := NewGenePool(3)
	pool.SetWireMutations(false)
	netKey := "test-isp/v4/joint"

	var found Gene
	for step := 0; step < 30; step++ {
		g := pool.SelectGuided(netKey, func(arm int) float64 {
			if arm%2 == 0 {
				return 0.7
			}
			return 0.3
		})
		alive := g.SplitMode == asn_bypass.SplitModeTCP && g.SplitPos == asn_bypass.SplitPosMSSCross
		pool.ObserveWithSymptom(netKey, g, alive, 45*time.Millisecond, SymptomHelloSilent, WireHelloDropped)
		if w, ok := pool.HasWinner(netKey); ok {
			found = w
			break
		}
	}
	if found.SplitMode != asn_bypass.SplitModeTCP || found.SplitPos != asn_bypass.SplitPosMSSCross {
		t.Fatalf("expected TCP/MSSCross winner, got %+v", found)
	}

	for i := 0; i < 4; i++ {
		pool.ObserveWithSymptom(netKey, found, true, 40*time.Millisecond, SymptomOK, WireNoSignature)
	}
	pool.ObserveWithSymptom(netKey, found, false, 0, SymptomHelloReset, WireForgedReset)
	if _, ok := pool.HasWinner(netKey); !ok {
		t.Fatal("single transient loss should not evict proven winner")
	}

	pool.ObserveWithSymptom(netKey, found, false, 0, SymptomHelloReset, WireForgedReset)
	if _, ok := pool.HasWinner(netKey); ok {
		t.Fatal("consecutive block failures should clear winner to trigger re-evolution")
	}

	var nextWinner Gene
	for step := 0; step < 60; step++ {
		g := pool.SelectGuided(netKey, nil)
		alive := g.SplitMode == asn_bypass.SplitModeMixed
		pool.ObserveWithSymptom(netKey, g, alive, 60*time.Millisecond, SymptomHelloReset, WireForgedReset)
		if w, ok := pool.HasWinner(netKey); ok {
			nextWinner = w
			break
		}
	}
	if nextWinner.SplitMode != asn_bypass.SplitModeMixed {
		t.Fatalf("expected re-evolution to SplitModeMixed winner, got %+v", nextWinner)
	}

	path := filepath.Join(t.TempDir(), "genes.json")
	if err := pool.Save(path); err != nil {
		t.Fatalf("Save: %v", err)
	}
	reloaded := NewGenePool(3)
	if err := reloaded.Load(path); err != nil {
		t.Fatalf("Load: %v", err)
	}
	persisted, ok := reloaded.HasWinner(netKey)
	if !ok || persisted != nextWinner {
		t.Fatalf("persisted winner mismatch: ok=%v got=%+v want=%+v", ok, persisted, nextWinner)
	}
}
