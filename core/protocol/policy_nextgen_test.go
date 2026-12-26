package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"math"
	"path/filepath"
	"testing"
	"time"
)

func TestInt8QuantizedMatVecAccuracy(t *testing.T) {
	m := makeMat(64, 64)
	x := make([]float64, 64)
	for i := range m {
		x[i] = math.Sin(float64(i+1) * 0.37)
		for j := range m[i] {
			m[i][j] = 0.8 * math.Cos(float64((i+1)*(j+2))*0.19)
		}
	}
	want := polApply(x, m)
	qm := quantizeMat(m)
	got := qm.matVec(x)
	maxErr := 0.0
	for i := range want {
		if e := math.Abs(got[i] - want[i]); e > maxErr {
			maxErr = e
		}
	}
	if maxErr > 0.08 {
		t.Fatalf("int8 matVec max error too high: %.5f", maxErr)
	}
}

func TestRawHeaderFeaturesAndConv1DPacketEncoding(t *testing.T) {
	pkts := []WirePacket{
		{Flags: WireSYN, TTL: 128, MSS: 1460, IPID: 1000, DF: true},
		{Inbound: true, Flags: WireSYN | WireACK, TTL: 49, Window: 65160, Gap: 40 * time.Millisecond, IPID: 42000, DF: true},
		{Size: 1278, Flags: 0, TTL: 128, Gap: 5 * time.Millisecond, IPID: 1001, DF: true, IsUDP: true},
		{Inbound: true, Flags: WireRST | WireACK, TTL: 64, Window: 0, Gap: 2 * time.Millisecond, IPID: 0, DF: false},
	}
	rt := ParseWirePackets(EncodeWirePackets(pkts))
	if len(rt) != len(pkts) {
		t.Fatalf("wire packet round-trip len mismatch: %d vs %d", len(rt), len(pkts))
	}
	for i := range pkts {
		if rt[i].IPID != pkts[i].IPID || rt[i].DF != pkts[i].DF || rt[i].IsUDP != pkts[i].IsUDP {
			t.Fatalf("pkt[%d] header round-trip mismatch: got %+v want %+v", i, rt[i], pkts[i])
		}
	}
	feats := packetFeatures(pkts)
	if len(feats) != len(pkts) || len(feats[0]) != polPacketDims {
		t.Fatalf("unexpected packet feature shape: %dx%d want %dx%d", len(feats), len(feats[0]), len(pkts), polPacketDims)
	}
	if feats[2][polPacketDims-1] != 1.0 || feats[3][polPacketDims-2] != 0.0 {
		t.Fatalf("unexpected UDP/DF features: udp=%.1f df=%.1f", feats[2][polPacketDims-1], feats[3][polPacketDims-2])
	}
	enc := ShippedPolicy().p.encodePackets(pkts)
	if len(enc) != polPacketFeat {
		t.Fatalf("encodePackets len=%d want %d", len(enc), polPacketFeat)
	}
}

func TestGenerativePolicySynthesisAndGenePoolIntegration(t *testing.T) {
	h := NewHandshakeStrategy()
	ctx := "gen-policy-test|isp|joint"
	h.NoteJointOnline(ctx, 17, DialNote{Alive: true, Measure: DialMeasure{Connect: 40 * time.Millisecond}})
	g, expRet := h.SynthesizeGene(ctx, polPresets())
	if g.Records < 1 || g.Records > geneMaxRecords {
		t.Fatalf("invalid synthesized records: %+v", g)
	}
	if math.IsNaN(expRet) || expRet < 0 || expRet > 1 {
		t.Fatalf("invalid synthesized return: %.4f", expRet)
	}

	pool := NewGenePool(polPresets())
	pool.SetWireMutations(false)
	picked := pool.SelectWithGuide(ctx, GeneGuide{
		Synthesized: &g,
		ScoreGene: func(cand Gene) float64 {
			if cand == g {
				return 0.99
			}
			return 0.10
		},
	})
	if picked != g {
		t.Fatalf("expected GenePool to pick top-scored neural-synthesized gene %+v, got %+v", g, picked)
	}
}

func TestFederatedSwarmDistillationToSignedOTABundle(t *testing.T) {
	hub := NewSwarmHub()
	pass := NetPassport{IPv6: false, Mobile: false, ServerTTL: 49, MSS: 1460, BaseRTT: 65 * time.Millisecond}
	bucket := PassportBucket(pass)
	fh := polFrozenFingerprint()

	var loraA [polLoRARank][polEmbd]float64
	var loraB [polEmbd][polLoRARank]float64
	loraA[0][0] = 0.5
	loraB[0][0] = 0.8
	for _, cid := range []string{"peer-1", "peer-2", "peer-3"} {
		hub.Ingest(cid, SwarmReport{
			FrozenHash: fh,
			Bucket:     bucket,
			LoRAA:      loraA,
			LoRAB:      loraB,
			HasLoRA:    true,
			ArmDeltas:  []SwarmArmDelta{{Arm: 17, Bias: 1.1}, {Arm: 0, Bias: -1.1}},
			Steps:      10,
		})
	}
	snap := hub.ExportSnapshot(fh)
	if len(snap.Antibodies) != 1 || snap.Antibodies[0].Contributors != 3 {
		t.Fatalf("unexpected exported Swarm snapshot: %+v", snap)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	base := ShippedPolicy()
	baseScores := base.p.armScores(nil, time.Now().UnixMilli(), polArms)

	bundle, rep, err := SignDistilledOTABundle(base, snap, 0.35, 3, priv)
	if err != nil {
		t.Fatalf("SignDistilledOTABundle: %v", err)
	}
	if rep.BucketsUsed != 1 || rep.Contributors != 3 || rep.LoRAsDistill != 1 || rep.ArmsUpdated < 2 {
		t.Fatalf("unexpected distillation report: %+v", rep)
	}
	if len(bundle) == 0 || len(bundle) > 1500<<10 {
		t.Fatalf("unexpected distilled OTA bundle size: %d bytes", len(bundle))
	}

	// Fresh client applies the distilled signed OTA bundle and immediately shifts scores.
	o := newOnlinePolicy()
	ver, err := o.applyOTA(bundle, pub, filepath.Join(t.TempDir(), "policy-ota.bin"))
	if err != nil || ver != 3 {
		t.Fatalf("applyOTA failed: ver=%d err=%v", ver, err)
	}
	distScores := o.live.armScores(nil, time.Now().UnixMilli(), polArms)
	if distScores[17]-distScores[0] <= baseScores[17]-baseScores[0] {
		t.Fatalf("federated distillation did not improve fleet-preferred arm 17 over blocked arm 0: before=%.4f after=%.4f",
			baseScores[17]-baseScores[0], distScores[17]-distScores[0])
	}
}

func TestShippedPolicyPassesRegressionBenchmarkGate(t *testing.T) {
	rep := EvaluatePolicyBenchmark(ShippedPolicy())
	t.Log("\n" + rep.Summary())
	if !rep.Passed {
		t.Fatalf("shipped policy failed regression benchmark gate:\n%s", rep.Summary())
	}
}

func BenchmarkPolicyDecideFull(b *testing.B) {
	f := ShippedPolicy()
	now := time.Now().UnixMilli()
	steps := make([]PolicyStep, 16)
	for i := range steps {
		steps[i] = PolicyStep{
			Arm:     17,
			Outcome: DialAlive,
			AtMs:    now - int64(16-i)*5000,
			Measure: DialMeasure{
				Connect: 70 * time.Millisecond,
				Packets: []WirePacket{
					{Flags: WireSYN, TTL: 128, MSS: 1460, IPID: 100, DF: true},
					{Inbound: true, Flags: WireSYN | WireACK, TTL: 49, Window: 65160, Gap: 70 * time.Millisecond, IPID: 200, DF: true},
					{Size: 131, Flags: WireACK | WirePSH, TTL: 128, Record: 22, RecLen: 126, Hello: 1, IPID: 101, DF: true},
					{Inbound: true, Size: 1440, Flags: WireACK, TTL: 49, Record: 22, RecLen: 122, Hello: 2, Gap: 70 * time.Millisecond, IPID: 201, DF: true},
				},
			},
		}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		f.p.decideFull(steps, nil, now, chainFeatures(0, 0), [polHourDims]float64{}, [polNetDims]float64{}, polArms)
	}
}
