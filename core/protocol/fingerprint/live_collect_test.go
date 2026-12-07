package fingerprint

import (
	"encoding/hex"
	"net"
	"testing"

	"github.com/nekoskin/whispera/core/protocol/camo"
	utls "github.com/refraction-networking/utls"
)

func TestClassifyBrowserFamilyMatchesCapturedAndUTLS(t *testing.T) {
	edgeRaw, err := hex.DecodeString(capturedHellos[helloEdge156].record)
	if err != nil {
		t.Fatal(err)
	}
	if got := classifyBrowserFamily(edgeRaw); got != "chromium" {
		t.Fatalf("Edge 156 classified as %q, want chromium", got)
	}
	ffRaw, err := hex.DecodeString(capturedHellos[helloFirefox153].record)
	if err != nil {
		t.Fatal(err)
	}
	if got := classifyBrowserFamily(ffRaw); got != "firefox" {
		t.Fatalf("Firefox 153 classified as %q, want firefox", got)
	}

	c0, c1 := net.Pipe()
	defer c0.Close()
	defer c1.Close()
	u := utls.UClient(c0, &utls.Config{ServerName: "example.com"}, utls.HelloSafari_Auto)
	if err := u.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	if got := classifyBrowserFamily(u.HandshakeState.Hello.Raw); got != "safari" {
		t.Fatalf("Safari_Auto classified as %q, want safari", got)
	}
}

func TestLiveCollectedFingerprintOverridesPresetAndSupportsDropPQ(t *testing.T) {
	collectOnce.Do(initCollect)
	collectMu.Lock()
	saved := make(map[string][]byte, len(liveByFamily))
	for k, v := range liveByFamily {
		saved[k] = v
	}
	liveByFamily = map[string][]byte{}
	collectMu.Unlock()
	defer func() {
		collectMu.Lock()
		liveByFamily = saved
		collectMu.Unlock()
	}()

	if HasLiveFamily(utls.HelloChrome_Auto) {
		t.Fatal("seeds should not populate live browser family map")
	}

	edgeRaw, err := hex.DecodeString(capturedHellos[helloEdge156].record)
	if err != nil {
		t.Fatal(err)
	}
	if err := CollectRawClientHello(edgeRaw); err != nil {
		t.Fatalf("CollectRawClientHello: %v", err)
	}
	if !HasLiveFamily(utls.HelloChrome_Auto) {
		t.Fatal("expected chromium live family after collecting Edge hello")
	}

	spec, err := SpecFor(utls.HelloChrome_Auto)
	if err != nil {
		t.Fatalf("SpecFor: %v", err)
	}
	DropPQKeyShares(spec)

	c0, c1 := net.Pipe()
	defer c0.Close()
	defer c1.Close()
	u := utls.UClient(c0, &utls.Config{
		ServerName:                         "www.microsoft.com",
		InsecureSkipVerify:                 true,
		PreferSkipResumptionOnNilExtension: true,
	}, utls.HelloCustom)
	if err := u.ApplyPreset(spec); err != nil {
		t.Fatalf("ApplyPreset: %v", err)
	}
	if err := u.BuildHandshakeState(); err != nil {
		t.Fatalf("BuildHandshakeState: %v", err)
	}
	if len(camo.ExtractX25519KeyShare(u.HandshakeState.Hello.KeyShares)) == 0 {
		t.Fatal("live collected spec lost X25519 key share after DropPQKeyShares")
	}
	n := len(u.HandshakeState.Hello.Raw)
	if n >= 256 && n <= 511 {
		t.Fatalf("live collected spec after DropPQKeyShares landed in RFC 7685 range: %d bytes", n)
	}
}

func TestLiveCollectedIgnoresNonPQOverwritingPQFamily(t *testing.T) {
	collectOnce.Do(initCollect)
	collectMu.Lock()
	saved := make(map[string][]byte, len(liveByFamily))
	for k, v := range liveByFamily {
		saved[k] = v
	}
	liveByFamily = map[string][]byte{}
	collectMu.Unlock()
	defer func() {
		collectMu.Lock()
		liveByFamily = saved
		collectMu.Unlock()
	}()

	edgeRaw, err := hex.DecodeString(capturedHellos[helloEdge156].record)
	if err != nil {
		t.Fatal(err)
	}
	if err := CollectRawClientHello(edgeRaw); err != nil {
		t.Fatalf("CollectRawClientHello PQ: %v", err)
	}

	c0, c1 := net.Pipe()
	defer c0.Close()
	defer c1.Close()
	u := utls.UClient(c0, &utls.Config{ServerName: "example.com"}, utls.HelloChrome_120)
	if err := u.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	raw := u.HandshakeState.Hello.Raw
	rec := make([]byte, 5+len(raw))
	rec[0], rec[1], rec[2] = 0x16, 0x03, 0x01
	rec[3], rec[4] = byte(len(raw)>>8), byte(len(raw))
	copy(rec[5:], raw)
	if err := CollectRawClientHello(rec); err != nil {
		t.Fatalf("CollectRawClientHello non-PQ: %v", err)
	}

	spec, err := SpecFor(utls.HelloChrome_Auto)
	if err != nil {
		t.Fatalf("SpecFor: %v", err)
	}
	if !specLiveEligible(spec) {
		t.Fatal("non-PQ live hello overwrote chromium PQ family")
	}
}

func TestPadClientHelloToExceedsMSSAfterDropPQ(t *testing.T) {
	spec, err := SpecFor(utls.HelloChrome_Auto)
	if err != nil {
		t.Fatalf("SpecFor: %v", err)
	}
	DropPQKeyShares(spec)
	PadClientHelloTo(spec, 1560)

	c0, c1 := net.Pipe()
	defer c0.Close()
	defer c1.Close()
	u := utls.UClient(c0, &utls.Config{ServerName: "example.com"}, utls.HelloCustom)
	if err := u.ApplyPreset(spec); err != nil {
		t.Fatalf("ApplyPreset: %v", err)
	}
	if err := u.BuildHandshakeState(); err != nil {
		t.Fatalf("BuildHandshakeState: %v", err)
	}
	raw := u.HandshakeState.Hello.Raw
	if len(raw) < 1560 {
		t.Fatalf("padded ClientHello len=%d, want >= 1560", len(raw))
	}
	hasX25519 := false
	for _, ks := range u.HandshakeState.Hello.KeyShares {
		if ks.Group == utls.X25519 && len(ks.Data) == 32 {
			hasX25519 = true
		}
	}
	if !hasX25519 {
		t.Fatal("missing X25519 keyshare after DropPQKeyShares + PadClientHelloTo")
	}
}
