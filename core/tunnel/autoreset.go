package tunnel

import (
	stdlog "log"
	"sync"
	"time"

	"github.com/nekoskin/whispera/core/protocol"
)

const (
	autoResetHelloSilentThreshold = 6
	autoResetHelloSilentWindow    = 2 * time.Minute
	autoResetHelloSilentCooldown  = 10 * time.Minute

	autoResetConnDeadThreshold = 10
	autoResetConnDeadWindow    = 3 * time.Minute
	autoResetConnDeadCooldown  = 60 * time.Minute
)

type autoResetGuard struct {
	mu sync.Mutex

	nowFn func() time.Time

	helloSilentCount int
	helloSilentFirst time.Time
	lastFullReset    time.Time

	connDeadCount int
	connDeadFirst time.Time
	lastSoftReset time.Time

	onFullReset func(netKey string)
	onSoftReset func(netKey string)
}

var sharedAutoReset = newAutoResetGuard()

func newAutoResetGuard() *autoResetGuard {
	return &autoResetGuard{
		nowFn: time.Now,
		onFullReset: func(netKey string) {
			protocol.ResetOnlinePolicy()
			protocol.ResetGenePool()
			protocol.SharedThinker().ResetAll()
			protocol.SharedVMInventor().ResetAll()
			protocol.SharedSignatureGuard().ResetAll()
			ResetAutoEvolve()
		},
		onSoftReset: func(netKey string) {
			protocol.ResetGenePool()
			protocol.SharedThinker().ConfigStore().Evict(netKey)
			ResetAutoEvolve()
		},
	}
}

// ResetAutoReset clears the runtime auto-reset streak counters (called on manual reset).
func ResetAutoReset() {
	sharedAutoReset.resetCounters()
}

func (g *autoResetGuard) now() time.Time {
	if g.nowFn != nil {
		return g.nowFn()
	}
	return time.Now()
}

func (g *autoResetGuard) resetCounters() {
	g.mu.Lock()
	g.helloSilentCount = 0
	g.helloSilentFirst = time.Time{}
	g.connDeadCount = 0
	g.connDeadFirst = time.Time{}
	g.mu.Unlock()
}

func (g *autoResetGuard) noteOK() {
	g.mu.Lock()
	g.helloSilentCount = 0
	g.helloSilentFirst = time.Time{}
	g.connDeadCount = 0
	g.connDeadFirst = time.Time{}
	g.mu.Unlock()
}

// noteHelloSilent tracks consecutive TLS ClientHello silent timeouts (TCP
// succeeded, ServerHello never arrived). When a burst hits the threshold
// without any successful handshake, it triggers a full runtime bypass memory
// reset so stale profiles/recipes don't trap the client.
func (g *autoResetGuard) noteHelloSilent(netKey string) bool {
	now := g.now()
	g.mu.Lock()
	if g.helloSilentCount == 0 || now.Sub(g.helloSilentFirst) > autoResetHelloSilentWindow {
		g.helloSilentCount = 1
		g.helloSilentFirst = now
		g.mu.Unlock()
		return false
	}
	g.helloSilentCount++
	if g.helloSilentCount < autoResetHelloSilentThreshold {
		g.mu.Unlock()
		return false
	}
	if !g.lastFullReset.IsZero() && now.Sub(g.lastFullReset) < autoResetHelloSilentCooldown {
		g.mu.Unlock()
		return false
	}
	count := g.helloSilentCount
	g.helloSilentCount = 0
	g.helloSilentFirst = time.Time{}
	g.lastFullReset = now
	fn := g.onFullReset
	g.mu.Unlock()

	stdlog.Printf("[POLICY] %d consecutive TLS hello timeouts (hello_silent) for %s -> auto-clearing bypass memory", count, netKey)
	if fn != nil {
		fn(netKey)
	}
	return true
}

// noteConnDead tracks consecutive TCP connect failures ONLY when local
// domestic internet is confirmed alive (never when the user is offline).
// If a sustained streak occurs, it performs a soft rollback of cached bypass
// recipes (genes + synthesized config) without wiping the full policy model.
func (g *autoResetGuard) noteConnDead(netKey string, domesticOK bool) bool {
	if !domesticOK {
		return false
	}
	now := g.now()
	g.mu.Lock()
	if g.connDeadCount == 0 || now.Sub(g.connDeadFirst) > autoResetConnDeadWindow {
		g.connDeadCount = 1
		g.connDeadFirst = now
		g.mu.Unlock()
		return false
	}
	g.connDeadCount++
	if g.connDeadCount < autoResetConnDeadThreshold {
		g.mu.Unlock()
		return false
	}
	if !g.lastSoftReset.IsZero() && now.Sub(g.lastSoftReset) < autoResetConnDeadCooldown {
		g.mu.Unlock()
		return false
	}
	count := g.connDeadCount
	g.connDeadCount = 0
	g.connDeadFirst = time.Time{}
	g.lastSoftReset = now
	fn := g.onSoftReset
	g.mu.Unlock()

	stdlog.Printf("[POLICY] %d consecutive conn-dead while local internet works for %s -> soft-rolling back bypass recipes", count, netKey)
	if fn != nil {
		fn(netKey)
	}
	return true
}
