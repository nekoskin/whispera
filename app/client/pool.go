package client

import (
	"context"
	"errors"
	stdlog "log"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/nekoskin/whispera/core/protocol"
	"github.com/nekoskin/whispera/core/protocol/quic"
	"github.com/nekoskin/whispera/core/tunnel"
)

const (
	connectAttemptTimeout = 8 * time.Second
	reviveMinInterval     = 3 * time.Second
	reviveBackoffStep     = 2 * time.Second
	reviveBackoffMax      = 10 * time.Second
)

var errNoLiveTunnel = errors.New("no live tunnel")

func networkDown(err error) bool {
	return errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH)
}

type tunnelPool struct {
	restart      func(*TransportEntry, *tunnel.Config) bool
	buildBaseCfg func(*TransportEntry) *tunnel.Config

	mu         sync.Mutex
	fails      int
	lastFail   time.Time
	lastRevive time.Time
	inflight   chan struct{}
}

func newTunnelPool(restart func(*TransportEntry, *tunnel.Config) bool, buildBaseCfg func(*TransportEntry) *tunnel.Config) *tunnelPool {
	return &tunnelPool{restart: restart, buildBaseCfg: buildBaseCfg}
}

func (p *tunnelPool) reviveAllowed() bool {
	if time.Since(p.lastRevive) < reviveMinInterval {
		return false
	}
	if p.fails == 0 {
		return true
	}
	backoff := time.Duration(p.fails) * reviveBackoffStep
	if backoff > reviveBackoffMax {
		backoff = reviveBackoffMax
	}
	return time.Since(p.lastFail) >= backoff
}

func (p *tunnelPool) beginRevive() (chan struct{}, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.inflight != nil {
		return p.inflight, false
	}
	if !p.reviveAllowed() {
		return nil, false
	}
	p.inflight = make(chan struct{})
	return p.inflight, true
}

func (p *tunnelPool) endRevive(done chan struct{}, ok, counted bool) {
	p.mu.Lock()
	p.inflight = nil
	if counted {
		p.lastRevive = time.Now()
		if ok {
			p.fails = 0
		} else {
			p.fails++
			p.lastFail = p.lastRevive
		}
	}
	p.mu.Unlock()
	close(done)
}

func (p *tunnelPool) live() *tunnel.Manager {
	for _, e := range pool.List() {
		e.mu.Lock()
		enabled, mgr := e.Enabled, e.mgr
		e.mu.Unlock()
		if enabled && mgr != nil && mgr.IsConnected() {
			return mgr
		}
	}
	return nil
}

func (p *tunnelPool) revive(ctx context.Context, failed *tunnel.Manager) *tunnel.Manager {
	done, mine := p.beginRevive()
	if !mine {
		if done == nil {
			return nil
		}
		select {
		case <-done:
			if mgr := p.live(); mgr != nil && mgr != failed {
				return mgr
			}
			return nil
		case <-ctx.Done():
			return nil
		}
	}

	attempted := false
	var revived *tunnel.Manager
	for _, e := range pool.List() {
		e.mu.Lock()
		enabled, mgr := e.Enabled, e.mgr
		e.mu.Unlock()
		if !enabled {
			continue
		}
		if mgr != nil && mgr != failed && mgr.IsConnected() {
			revived = mgr
			break
		}
		if !p.restart(e, p.buildBaseCfg(e)) {
			continue
		}
		attempted = true
		e.mu.Lock()
		mgr = e.mgr
		e.mu.Unlock()
		if mgr != nil && mgr.IsConnected() {
			revived = mgr
			break
		}
	}
	p.endRevive(done, revived != nil, attempted)
	return revived
}

func (p *tunnelPool) Ready() <-chan struct{} {
	for _, e := range pool.List() {
		e.mu.Lock()
		enabled, mgr := e.Enabled, e.mgr
		e.mu.Unlock()
		if enabled && mgr != nil {
			return mgr.Ready()
		}
	}
	return nil
}

func (p *tunnelPool) IsConnected() bool {
	if p.live() != nil {
		return true
	}
	for _, e := range pool.List() {
		e.mu.Lock()
		enabled := e.Enabled
		e.mu.Unlock()
		if enabled {
			return true
		}
	}
	return false
}

func (p *tunnelPool) OpenStream(ctx context.Context, proto byte, addr string, port uint16) (net.Conn, error) {
	mgr := p.live()
	if mgr == nil {
		if mgr = p.revive(ctx, nil); mgr == nil {
			return nil, errNoLiveTunnel
		}
		return mgr.OpenStream(ctx, proto, addr, port)
	}
	conn, err := mgr.OpenStream(ctx, proto, addr, port)
	if err == nil || ctx.Err() != nil || networkDown(err) {
		return conn, err
	}
	revived := p.revive(ctx, mgr)
	if revived == nil || revived == mgr {
		return nil, err
	}
	return revived.OpenStream(ctx, proto, addr, port)
}

func (p *tunnelPool) DialStream(ctx context.Context, network, addr string) (net.Conn, error) {
	mgr := p.live()
	if mgr == nil {
		if mgr = p.revive(ctx, nil); mgr == nil {
			return nil, errNoLiveTunnel
		}
		return mgr.DialStream(ctx, network, addr)
	}
	conn, err := mgr.DialStream(ctx, network, addr)
	if err == nil || ctx.Err() != nil || networkDown(err) {
		return conn, err
	}
	revived := p.revive(ctx, mgr)
	if revived == nil || revived == mgr {
		return nil, err
	}
	return revived.DialStream(ctx, network, addr)
}

func (p *tunnelPool) DatagramClient(addr string) (*quic.DatagramClient, bool) {
	mgr := p.live()
	if mgr == nil {
		return nil, false
	}
	return mgr.DatagramClient(addr)
}

func setEntryFailed(e *TransportEntry, err error) {
	e.mu.Lock()
	e.Status = connStatusFailed
	e.Error = err.Error()
	e.mu.Unlock()
}

func restartTransportEntry(ctx context.Context, e *TransportEntry, tunnelCfg *tunnel.Config) bool {
	if ctx.Err() != nil {
		return false
	}
	if !atomic.CompareAndSwapInt32(&e.restarting, 0, 1) {
		return false
	}
	defer atomic.StoreInt32(&e.restarting, 0)

	e.mu.Lock()
	if e.cancel != nil {
		e.cancel()
		e.cancel = nil
	}
	oldMgr := e.mgr
	transport := e.Transport
	e.Status = connStatusConnecting
	e.Error = ""
	e.mu.Unlock()

	stdlog.Printf("[Info] transport/whispera: tunnel %s reconnecting over %s...", e.ID, transport)

	if oldMgr != nil {
		oldMgr.Stop()
	}
	if ctx.Err() != nil {
		return false
	}

	newMgr, err := tunnel.New(tunnelCfg)
	if err != nil {
		stdlog.Printf("[Error] transport/whispera: tunnel %s rebuild failed: %v", e.ID, err)
		setEntryFailed(e, err)
		return true
	}
	if tunnelCfg.BehavioralProfile != "" {
		if err := newMgr.SetBehavioralProfile(tunnelCfg.BehavioralProfile); err != nil {
			stdlog.Printf("tunnel %s set profile %q failed: %v", e.ID, tunnelCfg.BehavioralProfile, err)
		}
	}

	newCtx, newCancel := context.WithCancel(ctx)
	if err := newMgr.Init(newCtx, nil); err != nil {
		stdlog.Printf("[Error] transport/whispera: tunnel %s init failed: %v", e.ID, err)
		newCancel()
		setEntryFailed(e, err)
		return true
	}
	if ctx.Err() != nil {
		newCancel()
		newMgr.Stop()
		return false
	}
	e.mu.Lock()
	e.mgr = newMgr
	e.cancel = newCancel
	e.mu.Unlock()

	connectCtx, cancelConnect := context.WithTimeout(newCtx, connectAttemptTimeout)
	err = newMgr.Connect(connectCtx)
	cancelConnect()

	if err != nil || ctx.Err() != nil {
		if err != nil {
			if protocol.FirewallRefused(err) {
				stdlog.Printf("[Error] transport/whispera: tunnel %s connect failed: %v (local firewall/VPN kill switch refused connection)", e.ID, err)
			} else {
				stdlog.Printf("[Error] transport/whispera: tunnel %s connect failed: %v", e.ID, err)
			}
			setEntryFailed(e, err)
		}
		newCancel()
		newMgr.Stop()
	} else {
		e.mu.Lock()
		e.Status = connStatusConnected
		e.ConnectedAt = time.Now()
		e.mu.Unlock()
	}
	return true
}
