package relay

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nekoskin/whispera/core/protocol"
)

func TestRelaySwarmSyncAndOTAFetchControlStreams(t *testing.T) {
	srv, err := New(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := protocol.SignOTABundle(protocol.ShippedPolicy(), 3, priv)
	if err != nil {
		t.Fatal(err)
	}
	otaFile := filepath.Join(t.TempDir(), "weights.ota")
	if err := os.WriteFile(otaFile, bundle, 0o600); err != nil {
		t.Fatal(err)
	}
	protocol.SetOTAPublicKey(pub)
	defer protocol.SetOTAPublicKey(nil)
	if v, err := srv.LoadOTAFile(otaFile); err != nil || v != 3 {
		t.Fatalf("LoadOTAFile: v=%d err=%v", v, err)
	}

	c1, s1 := net.Pipe()
	done1 := make(chan struct{})
	go func() {
		defer close(done1)
		srv.handleProxyStream(1, "u1", "c1", s1, time.Second, nil, nil)
	}()
	hdr := [3]byte{protocol.ProtoSwarmSync, 0, 0}
	if _, err := c1.Write(hdr[:]); err != nil {
		t.Fatal(err)
	}
	rep := protocol.SwarmReport{
		FrozenHash: "hash-test",
		Bucket:     "v4/mob/t13/m21/r2",
		ArmDeltas:  []protocol.SwarmArmDelta{{Arm: 4, Bias: 0.7}},
		BestGene:   "i0/r2/p5ms/s0/t0/m1/x1/q0/e0/d0",
		Diag:       protocol.CensorStatelessSNI,
		Steps:      5,
	}
	if err := protocol.WriteControlJSON(c1, rep); err != nil {
		t.Fatal(err)
	}
	var reply protocol.SwarmReply
	if err := protocol.ReadControlJSON(c1, 64<<10, &reply); err != nil {
		t.Fatal(err)
	}
	c1.Close()
	<-done1

	if !reply.SupportsGrammar || reply.OTAVersion != 3 || reply.Antibody == nil || reply.Antibody.Contributors != 1 {
		t.Fatalf("unexpected swarm reply: %+v", reply)
	}

	c2, s2 := net.Pipe()
	done2 := make(chan struct{})
	go func() {
		defer close(done2)
		srv.handleProxyStream(2, "u2", "c2", s2, time.Second, nil, nil)
	}()
	var req [7]byte
	req[0] = protocol.ProtoOTAFetch
	binary.BigEndian.PutUint32(req[3:7], 0)
	if _, err := c2.Write(req[:]); err != nil {
		t.Fatal(err)
	}
	gotRaw, err := protocol.ReadControlFrame(c2, 2<<20)
	if err != nil {
		t.Fatal(err)
	}
	c2.Close()
	<-done2

	payload, _, err := protocol.VerifyOTABundle(gotRaw, pub)
	if err != nil || payload.Version != 3 {
		t.Fatalf("fetched OTA bundle invalid: v=%v err=%v", payload, err)
	}
}
