package tunnel

import (
	"testing"
	"time"

	"github.com/nekoskin/whispera/core/asn_bypass"
)

func TestEvolveTier1SoftSplitsBeforeTier2(t *testing.T) {
	tr := newEvolveTracker()
	const netKey = "sni|net-tier1|joint"

	g1, ok := tr.nextTier1(netKey, 5)
	if !ok || g1.SplitMode != asn_bypass.SplitModeTCP || !g1.DropPQ || g1.Scramble != 0 {
		t.Fatalf("tier1 step 1 = (%+v, %v), want RFC-valid TCP split + drop-PQ", g1, ok)
	}
	g2, ok := tr.nextTier1(netKey, 5)
	if !ok || g2.SplitMode != asn_bypass.SplitModeRecord || g2.Records != 2 || !g2.DropPQ || g2.Scramble != 0 {
		t.Fatalf("tier1 step 2 = (%+v, %v), want RFC-valid 2-record split + drop-PQ", g2, ok)
	}
	if _, ok := tr.nextTier1(netKey, 5); ok {
		t.Fatal("tier1 should hand off to tier2 after 2 soft probes")
	}
}

func TestEvolveAntiBurnBudgetPacesAndCoolsDown(t *testing.T) {
	now := time.Unix(1700000000, 0)
	tr := newEvolveTracker()
	tr.now = func() time.Time { return now }
	const netKey = "sni|net-antiburn|joint"

	for i := 0; i < antiBurnMaxProbes; i++ {
		allowed, pace := tr.admitExplore(netKey)
		if !allowed {
			t.Fatalf("probe %d unexpectedly blocked before budget exhausted", i+1)
		}
		if i == 0 && pace != 0 {
			t.Fatalf("first probe should have 0 pace, got %s", pace)
		}
		if i == 1 && pace != 500*time.Millisecond {
			t.Fatalf("second probe pace = %s, want 500ms", pace)
		}
		if i == 2 && pace != time.Second {
			t.Fatalf("third probe pace = %s, want 1s", pace)
		}
		if i >= 3 && pace != 2*time.Second {
			t.Fatalf("probe %d pace = %s, want 2s cap", i+1, pace)
		}
		now = now.Add(pace)
		tr.noteExploreOutcome(netKey, false)
	}

	// 6th probe must be blocked during 20s anti-burn cooldown.
	if allowed, _ := tr.admitExplore(netKey); allowed {
		t.Fatal("probe after 5 consecutive fails should be blocked by anti-burn cooldown")
	}

	// After 20s cooldown, exploration resumes cleanly.
	now = now.Add(antiBurnCooldown + time.Millisecond)
	if allowed, pace := tr.admitExplore(netKey); !allowed || pace != 0 {
		t.Fatalf("after cooldown expected allowed=true pace=0, got allowed=%v pace=%s", allowed, pace)
	}
}
