package tunnel

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nekoskin/whispera/core/protocol"
)

func TestCurateDropsJunkAndKeepsNewest(t *testing.T) {
	path := filepath.Join(t.TempDir(), "dials.csv")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprintln(f, dialTraceHeader)
	const firstMs int64 = 1700000000000
	for i := int64(0); i < 4000; i++ {
		fmt.Fprintf(f, "%d,origin|net|joint,%d,0,1,%s,0,%s,0\n", firstMs+i, i%4, dialStageHandshake, protocol.SymptomOK)
		fmt.Fprintf(f, "%d,origin|net|joint,0,%d,0,%s,0,%s,0\n", firstMs+i, dialTraceLocalResult, dialStageHandshake, protocol.SymptomOK)
		fmt.Fprintf(f, "%d,origin|net|joint,1,1,0,%s,0,%s,0\n", firstMs+i, dialStageConnect, protocol.SymptomTCPReset)
	}
	f.Close()
	want := fmt.Sprintf("%d,origin|net|joint,%d,0,1,%s,0,%s,0", firstMs+3999, 3999%4, dialStageHandshake, protocol.SymptomOK)

	const keep = 16 << 10
	if err := curateDialTrace(path, keep); err != nil {
		t.Fatalf("curate: %v", err)
	}
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() > keep+int64(len(dialTraceHeader))+1 {
		t.Errorf("file is %d bytes, allowance is %d", fi.Size(), keep)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	if lines[0] != dialTraceHeader {
		t.Errorf("first line is %q, want the header", lines[0])
	}
	for _, l := range lines[1:] {
		if !dialTraceTrains(strings.Split(l, ",")) {
			t.Fatalf("a non-trainable row survived: %q", l)
		}
	}
	if lines[len(lines)-1] != want {
		t.Errorf("last row is %q, want the newest trainable dial %q", lines[len(lines)-1], want)
	}
}

func TestLiveDeathsAreTrainable(t *testing.T) {
	for _, stage := range []string{dialStageLiveReset, dialStageLiveEnd} {
		row := strings.Split(fmt.Sprintf("1700000000000,origin|net|joint,1,1,0,%s,0,%s,0", stage, protocol.SymptomLiveReset), ",")
		if !dialTraceTrains(row) {
			t.Fatalf("a %s row was dropped, but policyfit reads it as a death after the handshake", stage)
		}
	}
}

func TestDialOutcomeAndSelectionReason(t *testing.T) {
	if got := dialOutcome(dialRow{stage: dialStageConnect, symptom: protocol.SymptomTCPSilent}); got != "conn-dead" {
		t.Fatalf("connect failure outcome = %q, want conn-dead", got)
	}
	if got := dialOutcome(dialRow{stage: dialStageLiveEnd, symptom: protocol.SymptomStall}); got != "live-dead" {
		t.Fatalf("live end outcome = %q, want live-dead", got)
	}
	const ctx = "reason-order-test|net|joint"
	r1, s1 := pickDialReason(ctx, 0)
	if r1 != "first dial" {
		t.Fatalf("first reason = %q, want first dial", r1)
	}
	noteDialSymptom(ctx, s1, protocol.SymptomHelloSilent)
	r2, s2 := pickDialReason(ctx, 0)
	if r2 != "retry (no ServerHello)" {
		t.Fatalf("second reason = %q, want retry (no ServerHello)", r2)
	}
	r3, s3 := pickDialReason(ctx, 1)
	if r3 != "switch from arm 0 (no ServerHello)" {
		t.Fatalf("third reason = %q, want switch from arm 0 (no ServerHello)", r3)
	}
	noteDialSymptom(ctx, s3, protocol.SymptomOK)
	noteDialSymptom(ctx, s2, protocol.SymptomHelloSilent)
	r4, _ := pickDialReason(ctx, 1)
	if r4 != "kept" {
		t.Fatalf("fourth reason = %q, want kept", r4)
	}
	if got := dialRowReason(dialRow{ctx: ctx, arm: 81, stage: dialStageLiveEnd, symptom: protocol.SymptomStall, reason: r2}); got != "live: stall" {
		t.Fatalf("live end reason = %q, want live: stall", got)
	}
}
