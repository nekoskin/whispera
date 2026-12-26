package tunnel

import (
	"testing"
	"time"
)

func TestAutoResetGuard_HelloSilentBurstAndCooldown(t *testing.T) {
	now := time.Unix(1700000000, 0)
	fullResets := 0
	g := &autoResetGuard{
		nowFn:       func() time.Time { return now },
		onFullReset: func(string) { fullResets++ },
	}

	for i := 0; i < autoResetHelloSilentThreshold-1; i++ {
		if g.noteHelloSilent("ctx1") {
			t.Fatalf("reset fired too early at %d", i+1)
		}
		now = now.Add(5 * time.Second)
	}
	if !g.noteHelloSilent("ctx1") || fullResets != 1 {
		t.Fatalf("expected full reset on %dth hello_silent, got %d", autoResetHelloSilentThreshold, fullResets)
	}

	// Second burst within cooldown must NOT fire again.
	for i := 0; i < autoResetHelloSilentThreshold+2; i++ {
		now = now.Add(5 * time.Second)
		if g.noteHelloSilent("ctx1") {
			t.Fatal("full reset fired during cooldown")
		}
	}

	// After cooldown + OK resets streak cleanly.
	now = now.Add(autoResetHelloSilentCooldown + time.Second)
	g.noteOK()
	for i := 0; i < autoResetHelloSilentThreshold-1; i++ {
		if g.noteHelloSilent("ctx1") {
			t.Fatal("unexpected reset before threshold after noteOK")
		}
	}
	if !g.noteHelloSilent("ctx1") || fullResets != 2 {
		t.Fatalf("expected second full reset after cooldown, got %d", fullResets)
	}
}

func TestAutoResetGuard_ConnDeadRequiresDomesticInternet(t *testing.T) {
	now := time.Unix(1700000000, 0)
	softResets := 0
	g := &autoResetGuard{
		nowFn:       func() time.Time { return now },
		onSoftReset: func(string) { softResets++ },
	}

	// Offline (domesticOK=false) must never trigger reset.
	for i := 0; i < autoResetConnDeadThreshold+5; i++ {
		now = now.Add(2 * time.Second)
		if g.noteConnDead("ctx1", false) {
			t.Fatal("conn-dead reset must not fire when user is offline")
		}
	}
	if softResets != 0 {
		t.Fatalf("expected 0 soft resets while offline, got %d", softResets)
	}

	// Online (domesticOK=true) triggers soft rollback at threshold.
	for i := 0; i < autoResetConnDeadThreshold-1; i++ {
		now = now.Add(2 * time.Second)
		if g.noteConnDead("ctx1", true) {
			t.Fatalf("soft reset fired too early at %d", i+1)
		}
	}
	now = now.Add(2 * time.Second)
	if !g.noteConnDead("ctx1", true) || softResets != 1 {
		t.Fatalf("expected soft reset at %dth conn-dead, got %d", autoResetConnDeadThreshold, softResets)
	}
}
