package tunnel

import (
	"context"
	stdlog "log"
	"net"
	"os"
	"sync"
	"time"

	"github.com/nekoskin/whispera/core/asn_bypass"
	"github.com/nekoskin/whispera/core/protocol"
	"github.com/nekoskin/whispera/core/protocol/fingerprint"
)

const autoEvolveFailTrigger = 3

var (
	forcedGeneOnce sync.Once
	forcedGeneVal  protocol.Gene
	forcedGeneSet  bool
)

type evolveTracker struct {
	mu          sync.Mutex
	consecFails map[string]int
	active      map[string]bool
	lastWinner  map[string]string
}

var sharedEvolve = &evolveTracker{
	consecFails: map[string]int{},
	active:      map[string]bool{},
	lastWinner:  map[string]string{},
}

func (t *evolveTracker) noteStandard(netKey string, ok bool) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if ok {
		t.consecFails[netKey] = 0
		t.active[netKey] = false
		return
	}
	t.consecFails[netKey]++
}

func (t *evolveTracker) shouldEngage(netKey string, stalled bool, anyAlive bool) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.active[netKey] {
		return true
	}
	if !anyAlive && (stalled || t.consecFails[netKey] >= autoEvolveFailTrigger) {
		t.active[netKey] = true
		stdlog.Printf("[EVOLVE] activated for %s (fails=%d stalled=%v)", netKey, t.consecFails[netKey], stalled)
		return true
	}
	return false
}

func (t *evolveTracker) noteWinner(netKey string, g protocol.Gene, lat time.Duration) {
	s := g.String()
	t.mu.Lock()
	prev := t.lastWinner[netKey]
	if prev != s {
		t.lastWinner[netKey] = s
	}
	t.mu.Unlock()
	if prev != s {
		stdlog.Printf("[EVOLVE] winner %s for %s (%dms)", s, netKey, lat.Milliseconds())
	}
}

func (t *evolveTracker) resetNet(netKey string) {
	t.mu.Lock()
	delete(t.consecFails, netKey)
	delete(t.active, netKey)
	delete(t.lastWinner, netKey)
	t.mu.Unlock()
}

func genePool() *protocol.GenePool {
	return protocol.SharedGenePool(fingerprint.PresetCount())
}

func forcedGene() (protocol.Gene, bool) {
	forcedGeneOnce.Do(func() {
		if g, ok := protocol.ParseGene(os.Getenv("WHISPERA_GENE")); ok {
			forcedGeneVal, forcedGeneSet = g, true
		}
	})
	return forcedGeneVal, forcedGeneSet
}

func autoEvolveEnabled(disabled bool) bool {
	if disabled || os.Getenv("WHISPERA_AUTO_EVOLVE") == "0" {
		return false
	}
	return true
}

func applyIdent(c *protocol.ClientConfig, ident int) {
	c.HelloID = fingerprint.PresetAt(ident)
	c.HelloRaw = nil
}

func applyGene(netKey string, strategy *protocol.HandshakeStrategy, c *protocol.ClientConfig, d tcpBypassDialer, presets int, fragmented bool, autoEvolve bool) (protocol.Gene, bool) {
	if d == nil {
		return protocol.Gene{}, false
	}
	if g, forced := forcedGene(); forced {
		applyGeneToConfig(c, d, g)
		return g, true
	}
	pool := genePool()
	explicit := protocol.GenePoolEnabled()
	engaged := explicit
	if !engaged && autoEvolve {
		if _, hasWin := pool.HasWinner(netKey); hasWin {
			engaged = true
		} else {
			stalled := false
			anyAlive := false
			if strategy != nil {
				stalled, _ = strategy.JointSearchStalled(netKey)
				anyAlive = strategy.JointAnyAlive(netKey, presets, fragmented)
			}
			engaged = sharedEvolve.shouldEngage(netKey, stalled, anyAlive)
		}
	}
	if !engaged {
		return protocol.Gene{}, false
	}
	var scoreArm func(int) float64
	if strategy != nil {
		if scores := strategy.JointScores(netKey); len(scores) > 0 {
			scoreArm = func(arm int) float64 {
				if arm >= 0 && arm < len(scores) {
					return scores[arm]
				}
				return 0.5
			}
		}
	}
	g := pool.SelectGuided(netKey, scoreArm)
	applyGeneToConfig(c, d, g)
	return g, true
}

func applyGeneToConfig(c *protocol.ClientConfig, d tcpBypassDialer, g protocol.Gene) {
	applyIdent(c, g.Ident)
	c.DropPQ = g.DropPQ
	if g.DropECH {
		c.DropECH = true
	}
	c.PadToMSS = g.PadToMSS
	c.TCPDialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
		writeGene(g)
		return d.DialTCPWithHelloShape(ctx, network, addr, asn_bypass.HelloShape{
			SplitMode: g.SplitMode,
			SplitPos:  g.SplitPos,
			Records:   g.Records,
			PauseMs:   g.PauseMs,
		})
	}
}

func writeGene(g protocol.Gene) {
	path := os.Getenv("WHISPERA_GENE_FILE")
	if path == "" {
		return
	}
	tmp := path + ".tmp"
	if os.WriteFile(tmp, []byte(g.String()), 0o644) == nil {
		_ = os.Rename(tmp, path)
	}
}

func observeGene(netKey string, g protocol.Gene, alive bool, latency time.Duration, symptom protocol.Symptom, wire protocol.WireVerdict) {
	if _, forced := forcedGene(); forced {
		return
	}
	live := 0
	if alive {
		live = 1
	}
	stdlog.Printf("[INFO] gene_trace %d,%s,%d", time.Now().UnixMilli(), g, live)
	pool := genePool()
	pool.ObserveWithSymptom(netKey, g, alive, latency, symptom, wire)
	if alive {
		if win, ok := pool.HasWinner(netKey); ok {
			sharedEvolve.noteWinner(netKey, win, latency)
		}
	}
}

func hasEvolvedWinner(netKey string, autoEvolve bool) bool {
	if !autoEvolve && !protocol.GenePoolEnabled() {
		return false
	}
	_, ok := genePool().HasWinner(netKey)
	return ok
}
