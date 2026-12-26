package protocol

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nekoskin/whispera/core/protocol/fingerprint"
	utls "github.com/refraction-networking/utls"
)

func TestStatePersistenceAtomicBackupAndCompactPolicy(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")

	// 1. Concurrent atomic writes from 16 goroutines must never fail or corrupt JSON.
	var wg sync.WaitGroup
	errs := make(chan error, 160)
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 10; i++ {
				payload, _ := json.Marshal(map[string]int{"g": id, "i": i})
				if err := AtomicWriteFile(path, payload, 0o600); err != nil {
					errs <- err
				}
			}
		}(g)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent AtomicWriteFile error: %v", err)
	}
	var parsed map[string]int
	if err := ReadJSONWithBackup(path, &parsed); err != nil {
		t.Fatalf("ReadJSONWithBackup after concurrent writes: %v", err)
	}

	// 2. Corrupt primary file -> must automatically recover from .bak!
	if err := os.WriteFile(path, []byte("{corrupt truncated"), 0o600); err != nil {
		t.Fatal(err)
	}
	var recovered map[string]int
	if err := ReadJSONWithBackup(path, &recovered); err != nil {
		t.Fatalf("ReadJSONWithBackup failed to recover from .bak: %v", err)
	}

	// 3. onlinePolicy keeps policy-online.json compact and stores tuned weights in policy-tuned.bin.
	polPath := filepath.Join(dir, "policy-online.json")
	o := tunedOnlinePolicy(t)
	if err := o.save(polPath); err != nil {
		t.Fatalf("onlinePolicy.save: %v", err)
	}
	jsonInfo, err := os.Stat(polPath)
	if err != nil {
		t.Fatal(err)
	}
	if jsonInfo.Size() > 512*1024 {
		t.Fatalf("policy-online.json is still bloated: %d bytes (expected compact JSON without text params)", jsonInfo.Size())
	}
	binInfo, err := os.Stat(tunedBinPathFor(polPath))
	if err != nil || binInfo.Size() < 100*1024 {
		t.Fatalf("expected binary policy-tuned.bin alongside policy-online.json: err=%v info=%v", err, binInfo)
	}

	// 4. LoadGenePool preserves Ident > 0 across restart (regression test for SharedGenePool(1) clamp bug).
	genePath := filepath.Join(dir, "genes.json")
	gp := NewGenePool(fingerprint.PresetCount())
	winner := Gene{Ident: min(3, fingerprint.PresetCount()-1), Records: 2, PauseMs: 3, Scramble: 1}
	for i := 0; i < 6; i++ {
		gp.ObserveWithSymptom("sni|net|joint", winner, true, 50*time.Millisecond, SymptomOK, WireNoSignature)
	}
	if err := gp.Save(genePath); err != nil {
		t.Fatal(err)
	}
	if err := LoadGenePool(genePath); err != nil {
		t.Fatal(err)
	}
	if got, ok := SharedGenePool(fingerprint.PresetCount()).HasWinner("sni|net|joint"); !ok || got.Ident != winner.Ident {
		t.Fatalf("LoadGenePool lost/clamped Ident: got=%+v ok=%v want Ident=%d", got, ok, winner.Ident)
	}
}

func makeFakeTLSAppData(payloadLen int) []byte {
	out := make([]byte, 5+payloadLen)
	out[0] = 0x17
	out[1] = 0x03
	out[2] = 0x03
	binary.BigEndian.PutUint16(out[3:5], uint16(payloadLen))
	return out
}

func TestLiveMimicLearnerPassiveProfilingAndSNIPeek(t *testing.T) {
	// 1. Host classification accuracy.
	cases := []struct {
		host string
		port uint16
		want string
	}{
		{"api.openai.com", 443, "live_ai"},
		{"chatgpt.com", 443, "live_ai"},
		{"rr1---sn-test.googlevideo.com", 443, "live_video"},
		{"web.telegram.org", 443, "live_chat"},
		{"medicine.yale.edu", 443, "live_web"},
		{"127.0.0.1", 443, ""},
		{"198.18.0.5", 443, ""},
	}
	for _, tc := range cases {
		if got := ClassifyLiveMimicHost(tc.host, tc.port); got != tc.want {
			t.Fatalf("ClassifyLiveMimicHost(%q, %d) = %q, want %q", tc.host, tc.port, got, tc.want)
		}
	}

	// 2. Passive WrapConn on real net.Pipe synthesizes and persists live_ai profile.
	reg := NewMimicRegistry(filepath.Join(t.TempDir(), "mimics.json"))
	learner := NewLiveMimicLearner(reg)
	learner.minSamples = 40
	learner.minFlows = 2

	rng := rand.New(rand.NewSource(42))
	for flow := 0; flow < 2; flow++ {
		c0, c1 := net.Pipe()
		wrapped := learner.WrapConn(c0, "api.openai.com", 443)
		// Verify NetConn() unwrapping works so buf.RawTCP is preserved.
		if u, ok := wrapped.(interface{ NetConn() net.Conn }); !ok || u.NetConn() != c0 {
			t.Fatal("liveMimicConn must expose underlying NetConn()")
		}
		done := make(chan struct{})
		go func() {
			defer close(done)
			buf := make([]byte, 4096)
			for i := 0; i < 24; i++ {
				_, _ = c1.Read(buf)
			}
		}()
		for i := 0; i < 24; i++ {
			sz := 120 + rng.Intn(140)
			if i%6 == 0 {
				sz = 950 + rng.Intn(400)
			}
			_, _ = wrapped.Write(makeFakeTLSAppData(sz))
			time.Sleep(time.Millisecond)
		}
		<-done
		c0.Close()
		c1.Close()
	}

	spec, ok := reg.Get("live_ai")
	if !ok {
		t.Fatal("expected live_ai profile to be auto-learned and registered")
	}
	if spec.Phase0Min < 64 || spec.Phase1Max <= spec.Phase0Max {
		t.Fatalf("unexpected empirical live_ai spec: %+v", spec)
	}
	if !strings.Contains(spec.Description, "api.openai.com") {
		t.Fatalf("expected honest host attribution in description, got: %q", spec.Description)
	}

	// 3. IP-literal connection on port 443 peeks real ClientHello SNI and classifies into live_ai!
	c0, c1 := net.Pipe()
	defer c0.Close()
	defer c1.Close()
	uc0, uc1 := net.Pipe()
	defer uc0.Close()
	defer uc1.Close()
	u := utls.UClient(uc0, &utls.Config{ServerName: "api.anthropic.com"}, utls.HelloChrome_120)
	if err := u.BuildHandshakeState(); err != nil {
		t.Fatal(err)
	}
	rawHello := u.HandshakeState.Hello.Raw
	rec := make([]byte, 5+len(rawHello))
	rec[0], rec[1], rec[2] = 0x16, 0x03, 0x01
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(rawHello)))
	copy(rec[5:], rawHello)

	wrappedIP := learner.WrapConn(c0, "104.18.32.47", 443)
	go func() {
		_, _ = c1.Write(rec)
		_, _ = c1.Write(makeFakeTLSAppData(220))
	}()
	buf := make([]byte, 4096)
	_, _ = wrappedIP.Read(buf) // peeks SNI=api.anthropic.com
	_, _ = wrappedIP.Read(buf) // records TLS data frame under live_ai
	foundAnthropic := false
	for _, st := range learner.Stats() {
		if st.Category == "live_ai" {
			for _, h := range st.TopHosts {
				if h == "api.anthropic.com" {
					foundAnthropic = true
				}
			}
		}
	}
	if !foundAnthropic {
		t.Fatalf("expected IP-literal connection to peek SNI api.anthropic.com into live_ai, stats=%+v", learner.Stats())
	}
}

func TestSNICloneProfilerAndSignatureGuardAntiSignature(t *testing.T) {
	dir := t.TempDir()
	sniHost := "clone-target.example.org"

	// 1. Store an empirical SNICloneProfile via custom probeFunc and verify persistence + MimicRegistry registration.
	profiler := SharedSNICloneProfiler()
	profiler.SetPath(filepath.Join(dir, "sni-clones.json"))
	prevProbe := profiler.probeFunc
	profiler.probeFunc = func(ctx context.Context, host string) (*SNICloneProfile, error) {
		return &SNICloneProfile{
			Host:           host,
			MimicName:      sniMimicName(host),
			ALPN:           []string{"h2", "http/1.1"},
			NegotiatedALPN: "h2",
			Grammar:        "http2_data",
			TLSVersion:     0x0304,
			Source:         "active_probe",
			MeasuredAt:     time.Now().Unix(),
			Samples:        32,
			SizeP50:        420,
			GapP50Ms:       3.2,
			Spec: MimicProfileSpec{
				Name:            sniMimicName(host),
				Description:     "Measured from " + host,
				Phase0Min:       120,
				Phase0Max:       360,
				Phase0BurstMin:  2,
				Phase0BurstMax:  6,
				Phase0PaceMinMs: 1,
				Phase0PaceMaxMs: 4,
				Phase1Min:       900,
				Phase1Max:       2200,
				Phase1BurstMin:  1,
				Phase1BurstMax:  3,
				Phase1PaceMinMs: 1,
				Phase1PaceMaxMs: 3,
				MaxPad:          256,
			},
		}, nil
	}
	defer func() { profiler.probeFunc = prevProbe }()

	prof, err := profiler.ProbeSync(context.Background(), sniHost)
	if err != nil {
		t.Fatalf("ProbeSync: %v", err)
	}
	if prof.Grammar != "http2_data" || prof.MimicName != sniMimicName(sniHost) {
		t.Fatalf("unexpected SNI clone profile: %+v", prof)
	}
	if mm, custom := ResolveMimic(prof.MimicName, nil); mm != MimicCustom || custom == nil {
		t.Fatalf("cloned SNI mimic %q not registered in MimicRegistry", prof.MimicName)
	}

	// 2. SignatureGuard detects burned JA4 + static outgoing frame length divergence via real FramedConn.
	sg := SharedSignatureGuard()
	sg.SetPath(filepath.Join(dir, "signature-guard.json"))
	ctxKey := sniHost + "|sigtest|joint"
	burnedJA4 := fingerprint.PresetJA4(0)
	if burnedJA4 == "" || !strings.HasPrefix(burnedJA4, "t13") {
		t.Fatalf("PresetJA4(0) returned invalid JA4: %q", burnedJA4)
	}
	for i := 0; i < 3; i++ {
		sg.Observe(ctxKey, sniHost, burnedJA4, "tls_classic", "off", false, SymptomLiveReset, WireCutOff)
	}
	burnedSet := sg.BurnedJA4Set(ctxKey, sniHost)
	if !burnedSet[burnedJA4] {
		t.Fatalf("expected JA4 %s to be marked burned after 3 signature kills", burnedJA4)
	}
	// Verify fingerprint pool rotates away from burnedJA4!
	if freshRaw, freshJA4, ok := fingerprint.PickFreshExcluding(burnedSet, ""); ok && freshJA4 == burnedJA4 {
		t.Fatalf("PickFreshExcluding returned burned JA4 %s (raw len=%d)", freshJA4, len(freshRaw))
	}

	// Feed constant-size outgoing frames through a real FramedConn with SetSNI(sniHost).
	fc0, fc1 := net.Pipe()
	defer fc0.Close()
	defer fc1.Close()
	fc := NewFramedConn(fc0, NewShapeBudget())
	fc.SetSNI(sniHost)
	go func() {
		buf := make([]byte, 32768)
		for {
			if _, err := fc1.Read(buf); err != nil {
				return
			}
		}
	}()
	constPayload := make([]byte, 4096)
	for i := 0; i < 24; i++ {
		if _, err := fc.Write(constPayload); err != nil {
			t.Fatalf("FramedConn.Write: %v", err)
		}
	}
	div, nFrames := sg.DistributionDivergence(sniHost)
	if nFrames < 20 || div < 0.50 {
		t.Fatalf("expected high divergence for constant 4KB frames vs 420B SNI clone, got div=%.2f frames=%d", div, nFrames)
	}

	// 3. BypassThinker responds to SignatureGuard pressure by synthesizing sni-clone-exact / anti-signature recipe!
	st := sg.Status(ctxKey, sniHost)
	if st.Risk < 0.50 {
		t.Fatalf("expected elevated signature risk, got %+v", st)
	}
	thinker := NewBypassThinker("", "")
	ev := ThinkEvidence{
		Context:       ctxKey,
		Presets:       fingerprint.PresetCount(),
		SNI:           sniHost,
		SigRisk:       st.Risk,
		SigDivergence: st.Divergence,
		BurnedJA4s:    len(st.BurnedJA4s),
	}
	var chosen BypassRecipe
	var trace ThoughtTrace
	for step := 0; step < 3; step++ {
		chosen, trace = thinker.Think(ev)
	}
	if trace.TopHypothesis != HypSignatureDPI.String() {
		t.Fatalf("expected Thinker top hypothesis=%s under signature pressure, got %s (%.0f%%)",
			HypSignatureDPI, trace.TopHypothesis, trace.TopProb*100)
	}
	if chosen.Post.Mimic != prof.MimicName && chosen.Post.Mimic != "sni_clone" && chosen.Hello.Scramble < 1 {
		t.Fatalf("expected anti-signature recipe with SNI clone or scramble, got %s", chosen.Summary())
	}
}
