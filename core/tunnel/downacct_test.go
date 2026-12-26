package tunnel

import (
	"net"
	"testing"
)

func TestDownstreamCapRetiresAHotConnection(t *testing.T) {
	a, _ := net.Pipe()
	defer a.Close()
	d := newDecoyLeaveConn(a)
	if d.acct.down.Add(downstreamCapBytes-1) >= downstreamCapBytes {
		t.Fatal("under the cap the connection should still be reusable")
	}
	if d.acct.down.Add(1) < downstreamCapBytes {
		t.Fatal("at the cap the connection should be retired")
	}
}

func TestTransportModeFollowsWhatWorksAfterAFreeze(t *testing.T) {
	t.Setenv("WHISPERA_TRANSPORT_MODE", "")
	var s modeSelector
	const network = "home"
	if got := s.pick(network, true, true); got != modeReuse {
		t.Fatalf("before any freeze connections are reused, got %s", got)
	}
	s.sawVolumeFreeze(network)
	if got := s.pick(network, true, true); got != modeReuse {
		t.Fatalf("a single freeze must not immediately disable reuse, got %s", got)
	}
	for range modeFreezeQuorum - 1 {
		s.sawVolumeFreeze(network)
	}
	reward := map[transportMode]float64{modeCap: 0.2, modePrewarm: 0.9, modeMux: 0.5}
	play := func(rounds int) map[transportMode]int {
		picks := map[transportMode]int{}
		for range rounds {
			mode := s.pick(network, true, true)
			picks[mode]++
			s.note(network, mode, reward[mode])
		}
		return picks
	}
	if picks := play(modeWindowPlays); picks[modePrewarm] <= picks[modeCap] || picks[modePrewarm] <= picks[modeMux] {
		t.Fatalf("the mode that avoids freezes should be picked most, got %v", picks)
	}
	reward = map[transportMode]float64{modeCap: 0.9, modePrewarm: 0.1, modeMux: 0.1}
	play(modeWindowPlays)
	if picks := play(modeWindowPlays); picks[modeCap] <= picks[modePrewarm] || picks[modeCap] <= picks[modeMux] {
		t.Fatalf("after the censor changes the selector should move to what works now, got %v", picks)
	}
	if got := s.pick(network, false, true); got == modeMux {
		t.Fatal("mux must not be picked while the server refuses it")
	}
}
