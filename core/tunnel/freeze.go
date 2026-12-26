package tunnel

import (
	"context"
	"errors"
	stdlog "log"
	"slices"
	"sync"
	"time"

	"github.com/nekoskin/whispera/core/protocol"
	"github.com/nekoskin/whispera/core/protocol/fingerprint"
)

const (
	helloChainGap         = 400 * time.Millisecond
	helloChainSlack       = 100 * time.Millisecond
	helloChainTracked     = 16
	helloChainSafe        = 3
	helloLimitRelaxChains = 8
	helloLimitRelaxMax    = 128
	helloMinGap           = 60 * time.Millisecond
	helloBurstWindow      = time.Minute
	escalatedFreezeSpan   = 90 * time.Second
	deadProbeGapFirst     = helloChainGap + helloChainSlack
	deadProbeGapMax       = 5 * time.Second
)

type helloFingerprint struct {
	preset int
	dropPQ bool
}

var errHelloNoRoom = errors.New("whispera: no room for another hello to the server right now")

type chainGuardKey struct{}

type chainGuard int

const (
	chainHold chainGuard = iota + 1
	chainOverflow
)

func withChainGuard(ctx context.Context, guard chainGuard) context.Context {
	return context.WithValue(ctx, chainGuardKey{}, guard)
}

func chainGuarded(ctx context.Context) bool {
	_, guarded := ctx.Value(chainGuardKey{}).(chainGuard)
	return guarded
}

type helloChain struct {
	marks   []*helloMark
	counted bool
}

func (c *helloChain) passed() int {
	n := 0
	for _, m := range c.marks {
		if m.settled && m.ok {
			n++
		}
	}
	return n
}

type helloMark struct {
	chain   *helloChain
	seq     uint64
	pos     int
	gap     time.Duration
	settled bool
	ok      bool
	done    chan struct{}
}

type helloNet struct {
	chain       *helloChain
	seq         uint64
	run         int
	last        time.Time
	limit       int
	cleanChains int
	relaxChains int
	suspect     *helloMark
	lastFailed  bool
	dropped     int
	connectFails    int
	lastConnectFail time.Time
	recent      []time.Time
	single      chan struct{}
	held        helloFingerprint
	heldSince   time.Time
	holding     bool
	releasedSeq uint64
}

type helloGate struct {
	mu     sync.Mutex
	nets   map[string]*helloNet
	now    func() time.Time
	minGap time.Duration
}

func newHelloGate() *helloGate {
	return &helloGate{nets: map[string]*helloNet{}, now: time.Now, minGap: helloMinGap}
}

var sharedHellos = newHelloGate()

func (g *helloGate) net(key string) *helloNet {
	n := g.nets[key]
	if n == nil {
		n = &helloNet{single: make(chan struct{}, 1)}
		g.nets[key] = n
	}
	return n
}

func (g *helloGate) dead(key string, anyAlive func() bool) (*helloNet, bool) {
	g.mu.Lock()
	n := g.net(key)
	dropping, failed, connDead := n.dropped > 0, n.lastFailed, n.connectFails  >= 3
	g.mu.Unlock()
	return  n, dropping || connDead || failed && !anyAlive()
}

func (g *helloGate) admit(ctx context.Context, key string, anyAlive func() bool) (func(), error) {
	n, dead := g.dead(key, anyAlive)
	if !dead {
		return func() {}, nil
	}
	select {
	case n.single <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if _, dead = g.dead(key, anyAlive); !dead {
		<-n.single
		return func() {}, nil
	}
	if err := g.awaitProbe(ctx, n, anyAlive); err != nil {
		<-n.single
		return nil, err
	}
	return func() { <-n.single }, nil
}

func (g *helloGate) awaitProbe(ctx context.Context, n *helloNet, anyAlive func() bool) error {
	for {
		alive := anyAlive != nil && anyAlive()
		g.mu.Lock()
		now := g.now()
		at := n.nextProbe(now, alive)
		g.mu.Unlock()
		if !now.Before(at) {
			return nil
		}
		if deadline, ok := ctx.Deadline(); ok && deadline.Before(at) {
			return context.DeadlineExceeded
		}
		t := time.NewTimer(at.Sub(now))
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
}

func (n *helloNet) nextProbe(now time.Time, anyAlive bool) time.Time {

	if n.connectFails >= 3 {
		// Brief blips retry quickly (2s -> 4s -> 8s); sustained tcp_silent (6+ fails)
		// cools down to 15s single-probe so we don't keep resetting sliding-window IP bans
		// while still recovering quickly once a brief route blip clears.
		const connectFailCooldownMax = 15 * time.Second
		gap := 2 * time.Second
		for i := 3; i < n.connectFails && gap < connectFailCooldownMax; i++ {
			gap *= 2
		}
		if gap > connectFailCooldownMax {
			gap = connectFailCooldownMax
		}
		return n.lastConnectFail.Add(gap)
	}

	if n.dropped == 0 {
		return time.Time{}
	}
	gap := deadProbeGapFirst
	maxGap := deadProbeGapMax
	if anyAlive {
		// When proven working arms exist, keep probe pacing short so a few dropped
		// exploration/diagnostic handshakes never stall the whole client for 60s.
		maxGap = 2 * deadProbeGapFirst
	}
	for i := 1; i < n.dropped && gap < maxGap; i++ {
		gap *= 2
	}
	at := n.last.Add(min(gap, maxGap))
	if !anyAlive && n.dropped >= helloChainSafe {
		room := n.burstRoomAt(now)
	if capAt := n.last.Add(deadProbeGapMax); room.After(capAt) {
		room = capAt
	}
	if room.After(at) {
		return room
	}
	}
	return at
}

func (n *helloNet) burstRoomAt(now time.Time) time.Time {
	if n.burstCount(now) < helloChainSafe {
		return now
	}
	return n.recent[0].Add(helloBurstWindow)
}

func (n *helloNet) burstCount(now time.Time) int {
	count := 0
	for _, at := range n.recent {
		if now.Sub(at) < helloBurstWindow {
			count++
		}
	}
	return count
}

func (n *helloNet) noteStart(now time.Time) {
	n.recent = append(n.recent, now)
	if len(n.recent) > helloChainSafe {
		n.recent = slices.Delete(n.recent, 0, len(n.recent)-helloChainSafe)
	}
}

func (g *helloGate) start(ctx context.Context, key string) (*helloMark, error) {
	guard, _ := ctx.Value(chainGuardKey{}).(chainGuard)
	for {
		g.mu.Lock()
		n := g.net(key)
		now := g.now()
		breakAt := n.last.Add(helloChainGap + helloChainSlack)
		spacedAt := n.last.Add(g.minGap)
		pos, gap := n.next(now)
		if pos == 1 {
			n.chain, n.run = &helloChain{}, 0
		}
		limit := n.limit
		if guard != 0 && (limit == 0 || limit > helloChainSafe) {
			limit = helloChainSafe
		}
		paced := n.lastFailed && n.limit == 0 && pos > 1
		capacity := !paced && (limit == 0 || len(n.chain.marks) < limit)
		windowFull := guard == chainOverflow && n.burstCount(now) >= helloChainSafe
		var inFlight *helloMark
		if guard != 0 && pos > 1 && len(n.chain.marks) > 0 {
			if prev := n.chain.marks[len(n.chain.marks)-1]; !prev.settled {
				inFlight = prev
			}
		}
		if capacity && inFlight == nil && !windowFull && !now.Before(spacedAt) {
			n.run++
			n.seq++
			mark := &helloMark{chain: n.chain, seq: n.seq, pos: pos, gap: gap, done: make(chan struct{})}
			if len(n.chain.marks) < helloChainTracked {
				n.chain.marks = append(n.chain.marks, mark)
			}
			n.last = now
			n.noteStart(now)
			g.mu.Unlock()
			return mark, nil
		}
		g.mu.Unlock()
		if guard == chainOverflow && (!capacity || inFlight != nil || windowFull) {
			return nil, errHelloNoRoom
		}
		if capacity && inFlight != nil {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-inFlight.done:
			}
			continue
		}
		wake := breakAt
		if capacity {
			wake = spacedAt
		}
		t := time.NewTimer(wake.Sub(now))
		select {
		case <-ctx.Done():
			t.Stop()
			return nil, ctx.Err()
		case <-t.C:
		}
	}
}

func (n *helloNet) next(now time.Time) (pos int, gap time.Duration) {
	if !n.last.IsZero() {
		gap = now.Sub(n.last)
	}
	if n.chain == nil || !now.Before(n.last.Add(helloChainGap+helloChainSlack)) {
		return 1, gap
	}
	return n.run + 1, gap
}

func (g *helloGate) limited(key string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.net(key).limit > 0
}

func (g *helloGate) sent(key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := g.net(key)
	if now := g.now(); now.After(n.last) {
		n.last = now
	}
}

func (n *helloNet) noteCleanChain(key string, chain *helloChain) {
	if n.limit == 0 || n.suspect != nil || chain.counted || chain.passed() < len(chain.marks) {
		return
	}
	chain.counted = true
	if n.cleanChains++; n.cleanChains < n.relaxChains {
		return
	}
	n.cleanChains = 0
	if n.limit++; n.limit <= helloChainSafe {
		stdlog.Printf("[HELLO] %d clean chains -> raising chain cap to %d", n.relaxChains, n.limit)
		return
	}
	n.limit = 0
	stdlog.Printf("[HELLO] %d clean chains -> chain cap removed", n.relaxChains)
}

func nextRelaxChains(current int) int {
	if current == 0 {
		return helloLimitRelaxChains
	}
	return min(2*current, helloLimitRelaxMax)
}

func (g *helloGate) heldFingerprint(key string) (helloFingerprint, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := g.net(key)
	return n.held, n.holding && g.now().Sub(n.heldSince) < escalatedFreezeSpan
}

func (g *helloGate) droppedCount(key string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.net(key).dropped
}

func (g *helloGate) releaseHold(key string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := g.net(key)
	if !n.holding {
		return
	}
	n.holding = false
	n.dropped = 0
	n.releasedSeq = n.seq
	stdlog.Printf("[HELLO] held fingerprint exhausted while other profiles are alive: unlocking rotation")
}

func (g *helloGate) holdFingerprint(key string, n *helloNet, dropped helloFingerprint) {
	now := g.now()
	if n.holding && now.Sub(n.heldSince) < escalatedFreezeSpan {
		return
	}
	n.held, n.holding, n.heldSince = dropped, true, now
	pq := "PQ"
	if dropped.dropPQ {
		pq = "no-PQ"
	}
	hello := fingerprint.PresetAt(dropped.preset)
	stdlog.Printf("[HELLO] silent drop: holding %s (%s) up to %s", hello.Str(), pq, escalatedFreezeSpan)
}

func (g *helloGate) failed(key string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.net(key).lastFailed
}

func (n *helloNet) clearsSuspect(mark *helloMark) bool {
	if n.suspect == nil || !mark.ok || mark.seq <= n.suspect.seq {
		return false
	}
	if n.limit > 0 {
		return mark.chain.passed() > n.suspect.chain.passed()
	}
	return true
}

func (g *helloGate) settle(key string, mark *helloMark, result protocol.HandshakeResult, connectFailed bool, sent helloFingerprint) {
	g.mu.Lock()
	defer g.mu.Unlock()
	n := g.net(key)
	switch {
	case result == protocol.HandshakeOK:
		if n.holding {
			stdlog.Printf("[HELLO] recovered after %d silent drops: fingerprint unlocked", n.dropped)
		}
		n.lastFailed, n.dropped, n.holding, n.connectFails = false, 0, false, 0
	case connectFailed:
		n.lastFailed = true
		now := g.now()
		if n.connectFails == 0 || now.Sub(n.lastConnectFail) >= 2 * time.Second {
			n.connectFails++
			n.lastConnectFail = now
		}
	case result != protocol.HandshakeLocal:
		n.lastFailed = true
		n.connectFails = 0
	}
	if result == protocol.HandshakeIncomplete {
		if mark == nil || mark.seq > n.releasedSeq {
			n.dropped++
			if n.dropped >= helloChainSafe {
				g.holdFingerprint(key, n, sent)
			}
		}
	}
	if !mark.settled {
		mark.settled = true
		close(mark.done)
	}
	mark.ok = result == protocol.HandshakeOK
	if result != protocol.HandshakeIncomplete {
		if n.clearsSuspect(mark) {
			n.suspect = nil
		}
		if mark.ok {
			n.noteCleanChain(key, mark.chain)
		}
		return
	}
	if n.suspect == nil {
		if mark.chain.passed() > 0 {
			n.suspect = mark
		}
		return
	}
	if mark.seq <= n.suspect.seq {
		return
	}
	limit := n.suspect.chain.passed()
	n.suspect = nil
	if n.limit == 0 || limit < n.limit {
		n.relaxChains = nextRelaxChains(n.relaxChains)
		n.limit, n.cleanChains = limit, 0
		stdlog.Printf("[HELLO] chain cap -> %d (bursts under %s dropped; testing higher after %d clean chains)",
			limit, helloChainGap, n.relaxChains)
	}
}
