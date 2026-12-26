package tunnel

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/nekoskin/whispera/core/protocol"
)

func TestSYNStormGuardAndPreferredDownCap(t *testing.T) {
	var ms modeSelector
	ms.setPreferredDownCap("home-net", 13312)
	if ms.volumeFrozen("home-net") {
		t.Fatal("setPreferredDownCap must not prematurely force volumeFrozen=true")
	}
	if got := ms.downCapFor("home-net"); got != safeDownstreamCap(13312) {
		t.Fatalf("expected preferred downCap=%d, got %d", safeDownstreamCap(13312), got)
	}
	if mode := ms.pick("home-net", true, false); mode != modeReuse {
		t.Fatalf("expected modeReuse before real freeze, got %v", mode)
	}

	m := &Manager{}
	if m.synStormActive() {
		t.Fatal("synStormActive should be false initially")
	}

	// Concurrent direct-dial threshold activates storm guard immediately.
	m.perFlowDialing.Store(maxConcurrentPerFlowDials)
	if !m.synStormActive() {
		t.Fatal("expected synStormActive=true when perFlowDialing hits concurrency cap")
	}
	m.perFlowDialing.Store(0)
	if m.synStormActive() {
		t.Fatal("expected synStormActive=false once concurrent dials drain")
	}

	// Non-timeout errors should not trip the SYN storm guard.
	for i := 0; i < 5; i++ {
		m.noteDirectDialError(errors.New("connection reset by peer"))
	}
	if m.synStormActive() {
		t.Fatal("non-timeout errors should not trigger SYN storm cooldown")
	}

	// Consecutive connect timeouts trip the SYN storm cooldown.
	for i := 0; i < synStormFailThreshold; i++ {
		m.noteDirectDialError(context.DeadlineExceeded)
	}
	if !m.synStormActive() {
		t.Fatal("expected synStormActive=true after consecutive connect timeouts")
	}
	m.noteDirectDialOK()
	if m.synFailStreak.Load() != 0 {
		t.Fatal("noteDirectDialOK did not reset synFailStreak")
	}
}

func TestCleanNetworkBurstWithoutChainHoldAvoidsHoLStall(t *testing.T) {
	g := newHelloGate()
	g.minGap = 10 * time.Millisecond

	// Start 1st hello and simulate it hanging on a dropped TCP SYN (never settles
	// for 500ms). Unguarded concurrent flows on a clean network (n.limit == 0)
	// must NOT head-of-line block waiting for the hanging hello to settle.
	first, err := g.start(context.Background(), "clean-net")
	if err != nil {
		t.Fatalf("first hello failed: %v", err)
	}
	defer g.settle("clean-net", first, protocol.HandshakeLocal, true, helloFingerprint{})

	start := time.Now()
	const burst = 12
	marks := make([]*helloMark, burst)
	for i := 0; i < burst; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		m, err := g.start(ctx, "clean-net")
		cancel()
		if err != nil {
			t.Fatalf("unguarded flow %d blocked behind hanging SYN: %v", i, err)
		}
		marks[i] = m
	}
	elapsed := time.Since(start)
	// 12 hellos paced at 10ms minGap should finish in ~120-400ms, never waiting
	// for 500ms chain breaks or the hanging first hello.
	if elapsed > 800*time.Millisecond {
		t.Fatalf("burst of %d unguarded hellos took too long: %s", burst, elapsed)
	}
	for _, m := range marks {
		g.settle("clean-net", m, protocol.HandshakeOK, false, helloFingerprint{})
	}
}
