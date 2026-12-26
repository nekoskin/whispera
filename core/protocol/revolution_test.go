package protocol

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"math"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/nekoskin/whispera/core/asn_bypass"
)

func TestPolymorphicGrammarsBidirectionalRoundTrip(t *testing.T) {
	grammars := []WireGrammar{
		GrammarTLSClassic,
		GrammarHTTP2Data,
		GrammarMaskedTLS,
		GrammarBurstWebSocket,
	}
	for _, g := range grammars {
		t.Run(g.String(), func(t *testing.T) {
			c1, c2 := net.Pipe()
			client := NewFramedConn(c1, nil)
			defer client.CloseUnderlying()
			server := NewFramedConn(c2, nil)
			defer server.CloseUnderlying()

			reqData := bytes.Repeat([]byte("client-to-server-poly-"+g.String()+"!"), 180)
			respData := bytes.Repeat([]byte("server-to-client-poly-"+g.String()+"!"), 180)

			srvErr := make(chan error, 1)
			go func() {
				gotReq, err := io.ReadAll(server)
				if err != nil {
					srvErr <- err
					return
				}
				if !bytes.Equal(gotReq, reqData) {
					srvErr <- io.ErrUnexpectedEOF
					return
				}
				if server.Grammar() != g {
					srvErr <- errGrammarBadFrame
					return
				}
				if _, err := server.Write(respData); err != nil {
					srvErr <- err
					return
				}
				srvErr <- server.EndStream()
			}()

			if g != GrammarTLSClassic {
				if err := client.SetGrammar(g); err != nil {
					t.Fatalf("SetGrammar(%s): %v", g, err)
				}
			}
			if _, err := client.Write(reqData); err != nil {
				t.Fatalf("client Write: %v", err)
			}
			if err := client.EndStream(); err != nil {
				t.Fatalf("client EndStream: %v", err)
			}

			gotResp, err := io.ReadAll(client)
			if err != nil {
				t.Fatalf("client ReadAll: %v", err)
			}
			if err := <-srvErr; err != nil {
				t.Fatalf("server error: %v", err)
			}
			if !bytes.Equal(gotResp, respData) {
				t.Fatalf("response mismatch for %s: got %d want %d", g, len(gotResp), len(respData))
			}
		})
	}
}

func TestPolymorphicMidStreamLiveMorphing(t *testing.T) {
	c1, c2 := net.Pipe()
	client := NewFramedConn(c1, nil)
	defer client.CloseUnderlying()
	server := NewFramedConn(c2, nil)
	defer server.CloseUnderlying()

	var expected bytes.Buffer
	seq := []WireGrammar{GrammarHTTP2Data, GrammarMaskedTLS, GrammarBurstWebSocket, GrammarTLSClassic}

	readCh := make(chan []byte, 1)
	errCh := make(chan error, 1)
	go func() {
		data, err := io.ReadAll(server)
		errCh <- err
		readCh <- data
	}()

	for i, g := range seq {
		if err := client.SetGrammar(g); err != nil {
			t.Fatalf("step %d SetGrammar(%s): %v", i, g, err)
		}
		chunk := bytes.Repeat([]byte{byte('a' + i)}, 900)
		expected.Write(chunk)
		if _, err := client.Write(chunk); err != nil {
			t.Fatalf("step %d Write: %v", i, err)
		}
	}
	if err := client.EndStream(); err != nil {
		t.Fatalf("EndStream: %v", err)
	}
	if err := <-errCh; err != nil {
		t.Fatalf("server ReadAll: %v", err)
	}
	got := <-readCh
	if !bytes.Equal(got, expected.Bytes()) {
		t.Fatalf("live morphing mismatch: got %d bytes want %d", len(got), expected.Len())
	}
}

func TestGenerativeMimicryProfilesRoundTrip(t *testing.T) {
	modes := []MimicMode{MimicHLSStreaming, MimicWebRTC, MimicCloudSync}
	for _, m := range modes {
		t.Run(m.String(), func(t *testing.T) {
			c1, c2 := net.Pipe()
			w := NewFramedConn(c1, nil)
			defer w.CloseUnderlying()
			r := NewFramedConn(c2, nil)
			defer r.CloseUnderlying()

			w.SetCamoProfile(CamoProfile{Mimic: m})
			payload := bytes.Repeat([]byte("generative-mimic-stream-"), 350)
			wErr := make(chan error, 1)
			go func() {
				_, err := w.Write(payload)
				if err == nil {
					err = w.EndStream()
				}
				wErr <- err
			}()
			got, err := io.ReadAll(r)
			if err != nil {
				t.Fatalf("ReadAll(%s): %v", m, err)
			}
			if err := <-wErr; err != nil {
				t.Fatalf("Write(%s): %v", m, err)
			}
			if !bytes.Equal(got, payload) {
				t.Fatalf("mimic %s mismatch: got %d want %d", m, len(got), len(payload))
			}
		})
	}

	var msWebRTC, msHLS mimicState
	msWebRTC.setMode(MimicWebRTC)
	msHLS.setMode(MimicHLSStreaming)
	var sumRTC, sumHLS int
	for i := 0; i < 40; i++ {
		n1, _, _ := msWebRTC.plan(32768)
		n2, _, _ := msHLS.plan(32768)
		sumRTC += n1
		sumHLS += n2
	}
	if sumRTC >= sumHLS {
		t.Fatalf("expected WebRTC average frame (%d) < HLS video average frame (%d)", sumRTC/40, sumHLS/40)
	}
}

func TestSwarmHubImmunityAndPoisonProtection(t *testing.T) {
	hub := NewSwarmHub()
	pass := NetPassport{IPv6: false, Mobile: true, ServerTTL: 52, MSS: 1380, BaseRTT: 80 * time.Millisecond}
	bucket := PassportBucket(pass)
	if bucket == "" {
		t.Fatal("empty passport bucket")
	}

	winner := Gene{Ident: 0, Records: 2, PauseMs: 5, SplitMode: asn_bypass.SplitModeTCP, SplitPos: asn_bypass.SplitPosMidSNI}
	var qGood [polEmbd]float64
	qGood[0] = 0.8
	rep1 := SwarmReport{
		FrozenHash: polFrozenFingerprint(),
		Bucket:     bucket,
		QBias:      qGood,
		ArmDeltas:  []SwarmArmDelta{{Arm: 12, Bias: 0.9}},
		BestGene:   winner.String(),
		Diag:       CensorStatelessSNI,
		Steps:      6,
	}
	ab1 := hub.Ingest("client-1", rep1)
	if ab1 == nil || ab1.Contributors != 1 || ab1.BestGene != winner.String() || ab1.Diag != CensorStatelessSNI {
		t.Fatalf("unexpected antibody after client-1: %+v", ab1)
	}

	var qPoison [polEmbd]float64
	qPoison[0] = 999999.0
	qPoison[1] = math.NaN()
	hub.Ingest("poisoner", SwarmReport{
		FrozenHash: polFrozenFingerprint(),
		Bucket:     bucket,
		QBias:      qPoison,
		ArmDeltas:  []SwarmArmDelta{{Arm: 12, Bias: -9999.0}},
		Steps:      10,
	})
	ab2 := hub.Ingest("client-3", SwarmReport{FrozenHash: polFrozenFingerprint(), Bucket: bucket})
	if ab2 == nil || math.IsNaN(ab2.QBias[1]) || math.Abs(ab2.QBias[0]) > swarmClipVal {
		t.Fatalf("poisoner corrupted swarm antibody: %+v", ab2)
	}

	o := newOnlinePolicy()
	ctx := "sni|new-tower|joint"
	if !o.applySwarmAntibody(ctx, ab1) {
		t.Fatal("applySwarmAntibody returned false")
	}
	if o.adapters[ctx] == nil || !o.adapters[ctx].Transferred || o.swarmPeers[ctx] != 1 {
		t.Fatalf("client-3 adapter did not inherit swarm antibody: ad=%+v peers=%d", o.adapters[ctx], o.swarmPeers[ctx])
	}
	if o.adapters[ctx].ArmBias[12] <= 0 {
		t.Fatalf("expected positive ArmBias[12] from swarm antibody, got %.4f", o.adapters[ctx].ArmBias[12])
	}
}

func TestSwarmLoRAAntibodyAndByzantineMedianProtection(t *testing.T) {
	hub := NewSwarmHub()
	pass := NetPassport{IPv6: false, Mobile: false, ServerTTL: 49, MSS: 1460, BaseRTT: 70 * time.Millisecond}
	bucket := PassportBucket(pass)

	// 3 honest peers with consistent LoRA A/B weights + 1 Byzantine poisoner.
	var honestA [polLoRARank][polEmbd]float64
	var honestB [polEmbd][polLoRARank]float64
	honestA[0][0] = 0.4
	honestA[1][2] = -0.3
	honestB[0][0] = 0.6
	honestB[3][1] = 0.5

	for idx, cid := range []string{"honest-1", "honest-2", "honest-3"} {
		a := honestA
		b := honestB
		b[0][0] += float64(idx-1) * 0.05
		hub.Ingest(cid, SwarmReport{
			FrozenHash: polFrozenFingerprint(),
			Bucket:     bucket,
			LoRAA:      a,
			LoRAB:      b,
			HasLoRA:    true,
			ArmDeltas:  []SwarmArmDelta{{Arm: 17, Bias: 0.7}},
			Steps:      8,
		})
	}

	var poisonA [polLoRARank][polEmbd]float64
	var poisonB [polEmbd][polLoRARank]float64
	poisonA[0][0] = -999999.0
	poisonB[0][0] = -999999.0
	poisonB[1][0] = math.NaN()
	hub.Ingest("poisoner", SwarmReport{
		FrozenHash: polFrozenFingerprint(),
		Bucket:     bucket,
		LoRAA:      poisonA,
		LoRAB:      poisonB,
		HasLoRA:    true,
		ArmDeltas:  []SwarmArmDelta{{Arm: 17, Bias: -999999.0}},
		Steps:      20,
	})

	ab := hub.Ingest("fresh-client", SwarmReport{FrozenHash: polFrozenFingerprint(), Bucket: bucket})
	if ab == nil || !ab.HasLoRA || ab.Contributors != 4 {
		t.Fatalf("expected LoRA antibody from 4 contributors, got %+v", ab)
	}
	// Trimmed mean drops the single poisoner extreme: honest value ~0.6 must survive intact.
	if math.IsNaN(ab.LoRAB[1][0]) || math.Abs(ab.LoRAB[0][0]-0.6) > 0.15 {
		t.Fatalf("Byzantine poisoner corrupted LoRA antibody: LoRAB[0][0]=%.4f want ~0.60", ab.LoRAB[0][0])
	}

	// Fresh client inherits LoRA antibody and transformQ reflects it immediately.
	o := newOnlinePolicy()
	ctx := "sni|new-isp|joint"
	if !o.applySwarmAntibody(ctx, ab) {
		t.Fatal("applySwarmAntibody failed")
	}
	ad := o.adapters[ctx]
	if ad == nil || !ad.hasLoRAWeight() {
		t.Fatalf("expected fresh adapter to receive LoRA antibody, got %+v", ad)
	}
	q := make([]float64, polEmbd)
	q[0] = 1.0
	qEff, _ := ad.transformQ(q)
	if math.Abs(qEff[0]-q[0]) < 0.01 {
		t.Fatalf("expected LoRA antibody to transform q[0]: base=%.4f eff=%.4f", q[0], qEff[0])
	}
}

func TestSignedOTABundleVerifyHotReloadAndRejectTamper(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	bundle, err := SignOTABundle(ShippedPolicy(), 2, priv)
	if err != nil {
		t.Fatalf("SignOTABundle: %v", err)
	}
	if len(bundle) == 0 || len(bundle) > 1500<<10 {
		t.Fatalf("unexpected OTA bundle size: %d bytes", len(bundle))
	}

	payload, params, err := VerifyOTABundle(bundle, pub)
	if err != nil || payload.Version != 2 || params == nil {
		t.Fatalf("VerifyOTABundle failed: err=%v payload=%+v", err, payload)
	}
	if _, _, err := VerifyOTABundle(bundle, otherPub); err == nil {
		t.Fatal("VerifyOTABundle accepted wrong public key")
	}

	tampered := append([]byte(nil), bundle...)
	tampered[len(tampered)-1] ^= 0xFF
	if _, _, err := VerifyOTABundle(tampered, pub); err == nil {
		t.Fatal("VerifyOTABundle accepted tampered bundle")
	}

	o := newOnlinePolicy()
	o.NoteDial("sni|home|joint", 4, DialNote{Alive: true})
	savePath := filepath.Join(t.TempDir(), "policy-ota.bin")
	v, err := o.applyOTA(bundle, pub, savePath)
	if err != nil || v != 2 {
		t.Fatalf("applyOTA: v=%d err=%v", v, err)
	}
	if o.otaVersion != 2 || len(o.dials["sni|home|joint"]) != 1 || len(o.adapters) != 0 {
		t.Fatalf("unexpected state after OTA hot-reload: v=%d dials=%d adapters=%d", o.otaVersion, len(o.dials["sni|home|joint"]), len(o.adapters))
	}

	older, err := SignOTABundle(ShippedPolicy(), 1, priv)
	if err != nil {
		t.Fatal(err)
	}
	v2, err := o.applyOTA(older, pub, "")
	if err != nil || v2 != 2 || o.otaVersion != 2 {
		t.Fatalf("OTA downgrade should be ignored: v=%d cur=%d err=%v", v2, o.otaVersion, err)
	}

	store := NewOTAStore()
	sv, err := store.LoadFile(savePath, pub)
	if err != nil || sv != 2 || len(store.RawIfNewer(1)) == 0 || len(store.RawIfNewer(2)) != 0 {
		t.Fatalf("OTAStore reload mismatch: v=%d err=%v", sv, err)
	}
}
