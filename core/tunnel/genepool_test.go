package tunnel

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/nekoskin/whispera/core/asn_bypass"
	"github.com/nekoskin/whispera/core/protocol"
)

type stubBypassDialer struct {
	lastShape asn_bypass.HelloShape
	called    bool
}

func (s *stubBypassDialer) DialTCPWithFragments(context.Context, string, string, int) (net.Conn, error) {
	return nil, nil
}

func (s *stubBypassDialer) DialTCPWithShape(context.Context, string, string, int, int) (net.Conn, error) {
	return nil, nil
}

func (s *stubBypassDialer) DialTCPWithHelloShape(_ context.Context, _, _ string, shape asn_bypass.HelloShape) (net.Conn, error) {
	s.called = true
	s.lastShape = shape
	return nil, nil
}

func (s *stubBypassDialer) DialTCP(context.Context, string, string) (net.Conn, error) {
	return nil, nil
}

func (s *stubBypassDialer) Fragmenting() bool { return true }

func TestAutoEvolveActivatesAfterFailuresAndLocksWinner(t *testing.T) {
	netKey := "unit-auto-evolve-net/joint"
	sharedEvolve.resetNet(netKey)
	defer sharedEvolve.resetNet(netKey)

	dialer := &stubBypassDialer{}
	cfg := &protocol.ClientConfig{}

	if _, used := applyGene(netKey, nil, cfg, dialer, 3, true, true); used {
		t.Fatal("AutoEvolve should stay inactive before consecutive failures")
	}

	sharedEvolve.noteStandard(netKey, false)
	sharedEvolve.noteStandard(netKey, false)
	if _, used := applyGene(netKey, nil, cfg, dialer, 3, true, true); used {
		t.Fatal("AutoEvolve should wait until trigger threshold")
	}

	sharedEvolve.noteStandard(netKey, false)
	g, used := applyGene(netKey, nil, cfg, dialer, 3, true, true)
	if !used {
		t.Fatal("AutoEvolve should engage after 3 consecutive failures")
	}
	if cfg.TCPDialer == nil {
		t.Fatal("applyGene did not configure TCPDialer")
	}
	_, _ = cfg.TCPDialer(context.Background(), "tcp", "127.0.0.1:443")
	if !dialer.called {
		t.Fatal("DialTCPWithHelloShape was not called")
	}
	if dialer.lastShape.SplitMode != g.SplitMode || dialer.lastShape.SplitPos != g.SplitPos || dialer.lastShape.Records != g.Records {
		t.Fatalf("shape mismatch: dialer=%+v gene=%+v", dialer.lastShape, g)
	}

	observeGene(netKey, nil, 3, g, true, 50*time.Millisecond, protocol.SymptomOK, protocol.WireNoSignature)
	if !hasEvolvedWinner(netKey, true) {
		t.Fatal("expected winning evolved gene after successful handshake")
	}

	cfg2 := &protocol.ClientConfig{}
	g2, used2 := applyGene(netKey, nil, cfg2, dialer, 3, true, true)
	if !used2 || g2 != g {
		t.Fatalf("expected locked winner %+v, got used=%v gene=%+v", g, used2, g2)
	}
}
