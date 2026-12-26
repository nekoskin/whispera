package protocol

import (
	"math/rand"
	"path/filepath"
	"testing"
	"time"

	"github.com/nekoskin/whispera/core/asn_bypass"
)

func TestVMGeneratorNet_LoadsEmbeddedWeightsAndGeneratesValidPrograms(t *testing.T) {
	gen := SharedVMGenerator()
	if !gen.Loaded {
		t.Fatal("SharedVMGenerator() did not load embedded vm_gen_weights.bin")
	}
	if gen.ParamCount < 100_000 {
		t.Fatalf("unexpectedly small VMGeneratorNet param count: %d", gen.ParamCount)
	}
	t.Logf("VMGeneratorNet loaded: %d params (%d bytes binary)", gen.ParamCount, len(embeddedVMGenWeights))

	rng := rand.New(rand.NewSource(12345))
	caps := asn_bypass.DefaultCaps()

	// Test under stateful mobile TSPU beliefs
	var feat [VMFeatureDim]float32
	feat[HypStatefulDPI] = 0.78
	feat[HypSignatureDPI] = 0.14
	feat[9] = 0.90  // neural_conf
	feat[13] = 0.60 // consec_fails
	feat[15] = 1.0  // OOB capable

	seen := map[string]bool{}
	for i := 0; i < 20; i++ {
		prog, pred := gen.Generate(feat, caps, 0.85, rng)
		if prog == nil {
			t.Fatalf("Generate returned nil at iter %d", i)
		}
		if err := prog.Validate(caps); err != nil {
			t.Fatalf("generated program failed Validate: %v (%s)", err, prog.Summary())
		}
		if pred < 0 || pred > 1 {
			t.Fatalf("critic prediction out of [0,1]: %v", pred)
		}
		seen[prog.Key()] = true
		if i < 4 {
			t.Logf("  invented[%d]: pred=%.3f %s", i, pred, prog.Summary())
		}
	}
	if len(seen) < 3 {
		t.Fatalf("expected diverse neural inventions (>=3 unique), got %d", len(seen))
	}

	// Verify capability enforcement: when CapOOB is removed, zero OOB opcodes may be emitted.
	noOOBCaps := caps &^ asn_bypass.CapOOB
	feat[15] = 0.0
	for i := 0; i < 25; i++ {
		prog, _ := gen.Generate(feat, noOOBCaps, 0.9, rng)
		if err := prog.Validate(noOOBCaps); err != nil {
			t.Fatalf("no-OOB program failed Validate: %v (%s)", err, prog.Summary())
		}
		for _, op := range prog.Ops {
			if op.Op == asn_bypass.OpSendOOB {
				t.Fatalf("generator emitted OpSendOOB despite CapOOB disabled: %s", prog.Summary())
			}
		}
	}
}

func TestVMInventor_EvolutionMinimizationAndPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "invented-programs.json")
	caps := asn_bypass.DefaultCaps()
	inv := NewVMInventor(path, caps, SharedVMGenerator())

	// 1. Delta minimization strips redundant instructions while preserving the essential bypass core.
	bloated := (&asn_bypass.VMProgram{
		Origin:   "vm-gen",
		Scramble: 1,
		Ops: []asn_bypass.VMInst{
			{Op: asn_bypass.OpSetSndBuf, Arg1: 2},
			{Op: asn_bypass.OpSetRecordVer, Arg1: 1},
			{Op: asn_bypass.OpCutTLS, Anchor: asn_bypass.AnchorByte2},
			{Op: asn_bypass.OpSendOOB, Arg1: 'a'},
			{Op: asn_bypass.OpPause, Arg1: 4},
			{Op: asn_bypass.OpPause, Arg1: 5},
			{Op: asn_bypass.OpFlushRest, Arg1: 0},
		},
	}).Sanitize(caps)

	// Simulated censor defeated by any program containing OpSendOOB + a Cut op.
	censorCheck := func(p *asn_bypass.VMProgram) bool {
		hasOOB, hasCut := false, false
		for _, op := range p.Ops {
			if op.Op == asn_bypass.OpSendOOB {
				hasOOB = true
			}
			if op.Op == asn_bypass.OpCutTLS || op.Op == asn_bypass.OpCutTCP || op.Op == asn_bypass.OpSplitRecordTCP {
				hasCut = true
			}
		}
		return hasOOB && hasCut
	}

	mini := MinimizeVMProgram(bloated, caps, censorCheck)
	if len(mini.Ops) >= len(bloated.Ops) {
		t.Fatalf("expected MinimizeVMProgram to shrink %d ops, got %d (%s)", len(bloated.Ops), len(mini.Ops), mini.Summary())
	}
	if !censorCheck(mini) {
		t.Fatalf("minimized program broke bypass invariant: %s", mini.Summary())
	}
	t.Logf("Minimized %d -> %d ops: %s", len(bloated.Ops), len(mini.Ops), mini.Summary())

	// 2. Observe wins and verify atomic persistence across reload.
	ctx := "test.sni|deadbeef|joint"
	inv.Observe(ctx, mini, true, 95*time.Millisecond)
	inv.Observe(ctx, mini, true, 88*time.Millisecond)
	if err := inv.Save(); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	reloaded := NewVMInventor(path, caps, SharedVMGenerator())
	list := reloaded.ListInventions()
	if len(list) == 0 || list[0].Wins != 2 {
		t.Fatalf("expected persisted invented program with 2 wins, got %+v", list)
	}

	// 3. Genetic mutation & crossover produce valid programs.
	rng := rand.New(rand.NewSource(7))
	mut := MutateVMProgram(mini, caps, rng)
	if err := mut.Validate(caps); err != nil {
		t.Fatalf("MutateVMProgram invalid: %v", err)
	}
	child := CrossoverVMPrograms(bloated, mut, caps, rng)
	if err := child.Validate(caps); err != nil {
		t.Fatalf("CrossoverVMPrograms invalid: %v", err)
	}

	// 4. Thinker integrates VMInventor and can select an autonomous BypassVM program.
	thinker := NewBypassThinker(filepath.Join(dir, "thinker.json"), filepath.Join(dir, "synth.json"))
	recipe, trace := thinker.Think(ThinkEvidence{
		Context:    ctx,
		NeuralDiag: CensorStatelessSNI,
		NeuralConf: 0.92,
		SigRisk:    0.75,
		Presets:    8,
	})
	if trace.CandidatesEvaluated < 10 {
		t.Fatalf("expected rich Beam Search with VMInventor candidates, evaluated=%d", trace.CandidatesEvaluated)
	}
	t.Logf("Thinker chose: %s (origin=%s, eval=%d, E=%.2f)", recipe.Summary(), recipe.Origin, trace.CandidatesEvaluated, trace.ExpectedSurvival)
}
