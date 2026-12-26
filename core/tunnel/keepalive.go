package tunnel

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nekoskin/whispera/common/buf"
	"github.com/nekoskin/whispera/core/protocol"
)

const (
	drainWait       = 250 * time.Millisecond
	retireWait      = 2 * time.Second
	reclaimWait     = 100 * time.Millisecond
	fillerWriteWait = 500 * time.Millisecond
	drainLimit      = 64 << 10
	freshFillerGap  = 4 * time.Second
)

type idleSet struct {
	mu      sync.Mutex
	conns   []*parkedConn
	closed  bool
	filling atomic.Bool
	max     int
}

func (s *idleSet) limit() int {
	switch {
	case s.max < 0:
		return 0
	case s.max == 0:
		return DefaultIdleConns
	}
	return s.max
}

func (s *idleSet) setLimit(n int) {
	s.max = -1
	if n > 0 {
		s.max = n
	}
}

type parkedConn struct {
	net.Conn
	alive   chan bool
	fresh   bool
	filled  time.Time
	writeMu sync.Mutex
	taken   bool
}

func (s *idleSet) fillLoop() {
	defer s.filling.Store(false)
	type fillTarget struct {
		c   *parkedConn
		pad int
		now time.Time
	}
	for {
		_, intervalMs, _, _ := protocol.Shape.Filler()
		wait := time.Second
		if intervalMs > 0 {
			wait = protocol.FillerGap(intervalMs)
		}
		time.Sleep(wait)

		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return
		}
		now := time.Now()
		var targets []fillTarget
		for _, c := range s.conns {
			pad, ok := protocol.FillerPad()
			if !ok {
				if !c.fresh || now.Sub(c.filled) < freshFillerGap {
					continue
				}
				pad = 0
			}
			c.filled = now
			targets = append(targets, fillTarget{c: c, pad: pad, now: now})
		}
		s.mu.Unlock()

		for _, t := range targets {
			t.c.writeMu.Lock()
			if !t.c.taken {
				_ = t.c.SetWriteDeadline(t.now.Add(fillerWriteWait))
				_ = protocol.WriteFillerRecord(t.c, t.pad)
				_ = t.c.SetWriteDeadline(time.Time{})
			}
			t.c.writeMu.Unlock()
		}
	}
}

func (s *idleSet) watch(c *parkedConn) {
	var probe [1]byte
	_, err := c.Read(probe[:])
	alive := errors.Is(err, os.ErrDeadlineExceeded)
	c.alive <- alive
	if !alive && s.remove(c) {
		c.Close()
	}
}

func (s *idleSet) remove(c *parkedConn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	i := slices.Index(s.conns, c)
	if i < 0 {
		return false
	}
	s.conns = slices.Delete(s.conns, i, i+1)
	return true
}

func (c *parkedConn) reclaim() bool {
	if err := c.SetReadDeadline(time.Now()); err != nil {
		return false
	}
	t := time.NewTimer(reclaimWait)
	defer t.Stop()
	select {
	case alive := <-c.alive:
		return alive && c.SetReadDeadline(time.Time{}) == nil
	case <-t.C:
		return false
	}
}

func (s *idleSet) take(fits func(net.Conn) bool) net.Conn {
	return s.takeMatching(fits, false)
}

func (s *idleSet) takeFresh(fits func(net.Conn) bool) net.Conn {
	return s.takeMatching(fits, true)
}

func (s *idleSet) takeMatching(fits func(net.Conn) bool, freshOnly bool) net.Conn {
	for {
		s.mu.Lock()
		i := len(s.conns) - 1
		for i >= 0 && ((freshOnly && !s.conns[i].fresh) || !fits(s.conns[i].Conn)) {
			i--
		}
		if i < 0 {
			s.mu.Unlock()
			return nil
		}
		c := s.conns[i]
		s.conns = slices.Delete(s.conns, i, i+1)
		s.mu.Unlock()

		if c.reclaim() {
			c.writeMu.Lock()
			c.taken = true
			c.writeMu.Unlock()
			return c.Conn
		}
		c.writeMu.Lock()
		c.taken = true
		c.writeMu.Unlock()
		c.Close()
	}
}

func (s *idleSet) put(c net.Conn) { s.park(c, false) }

func (s *idleSet) putFresh(c net.Conn) { s.park(c, true) }

func (s *idleSet) room(target int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.closed && len(s.conns) < target
}

func (s *idleSet) park(c net.Conn, fresh bool) {
	if s.filling.CompareAndSwap(false, true) {
		go s.fillLoop()
	}
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		c.Close()
		return
	}
	p := &parkedConn{Conn: c, alive: make(chan bool, 1), fresh: fresh, filled: time.Now()}
	s.conns = append(s.conns, p)
	var evict []*parkedConn
	if over := len(s.conns) - s.limit(); over > 0 {
		evict = append(evict, s.conns[:over]...)
		s.conns = s.conns[over:]
	}
	s.mu.Unlock()
	go s.watch(p)
	for _, e := range evict {
		e.Close()
	}
}

func (s *idleSet) reopen() {
	s.mu.Lock()
	s.closed = false
	s.mu.Unlock()
}

func (s *idleSet) closeAll() {
	s.mu.Lock()
	conns := s.conns
	s.conns = nil
	s.closed = true
	s.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
}

type keepAliveStream struct {
	net.Conn
	up   *protocol.FramedConn
	down *protocol.FramedConn
	m    *Manager
	base net.Conn
	raw  net.Conn
	once sync.Once

	lastRead atomic.Int64
	sawEnd   atomic.Bool
	closed   atomic.Bool

	swapMu     sync.Mutex
	writeMu    sync.Mutex
	readMu     sync.Mutex
	rawActive  atomic.Bool
	pad        *protocol.ShapeBudget
	token      []byte
	ctx        context.Context
	cancel     context.CancelFunc
	resumeDial func(context.Context) (net.Conn, error)

	network   string
	mode      transportMode
	opened    time.Time
	firstRead atomic.Int64
}

func (c *keepAliveStream) LocalAddr() net.Addr                { return c.NetConn().LocalAddr() }
func (c *keepAliveStream) RemoteAddr() net.Addr               { return c.NetConn().RemoteAddr() }
func (c *keepAliveStream) SetDeadline(t time.Time) error      { return c.NetConn().SetDeadline(t) }
func (c *keepAliveStream) SetReadDeadline(t time.Time) error  { return c.NetConn().SetReadDeadline(t) }
func (c *keepAliveStream) SetWriteDeadline(t time.Time) error { return c.NetConn().SetWriteDeadline(t) }

func (c *keepAliveStream) Write(b []byte) (int, error) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	c.swapMu.Lock()
	up := c.up
	c.swapMu.Unlock()
	return up.Write(b)
}

func (c *keepAliveStream) Read(b []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for {
		if c.closed.Load() {
			return 0, net.ErrClosed
		}
		if c.rawActive.Load() {
			src := c.raw
			if src == nil {
				c.swapMu.Lock()
				src = c.base
				c.swapMu.Unlock()
			}
			n, err := src.Read(b)
			if n > 0 {
				now := time.Now().UnixNano()
				c.lastRead.Store(now)
				c.firstRead.CompareAndSwap(0, now)
			}
			if c.closed.Load() && err != nil {
				return n, net.ErrClosed
			}
			return n, err
		}
		c.swapMu.Lock()
		down := c.down
		c.swapMu.Unlock()
		n, err := down.Read(b)
		if n > 0 {
			now := time.Now().UnixNano()
			c.lastRead.Store(now)
			c.firstRead.CompareAndSwap(0, now)
		}
		if c.closed.Load() && err != nil {
			return n, net.ErrClosed
		}
		if errors.Is(err, io.EOF) {
			c.sawEnd.Store(true)
		}
		if errors.Is(err, protocol.ErrMigrate) {
			if merr := c.migrate(); merr != nil {
				return 0, merr
			}
			continue
		}
		if errors.Is(err, protocol.ErrSwitchRaw) {
			c.rawActive.Store(true)
			continue
		}
		return n, err
	}
}

func (c *keepAliveStream) NetConn() net.Conn {
	c.swapMu.Lock()
	defer c.swapMu.Unlock()
	return c.base
}

func (c *keepAliveStream) Levers() (protocol.ConnLevers, bool) { return protocol.LeversOf(c.NetConn()) }

func (c *keepAliveStream) Arm() (int, bool) { return protocol.ArmOf(c.NetConn()) }

func (c *keepAliveStream) silentFor(d time.Duration) bool {
	return !c.sawEnd.Load() && time.Since(time.Unix(0, c.lastRead.Load())) >= d
}

func (c *keepAliveStream) migrate() error {
	if c.resumeDial == nil || len(c.token) == 0 {
		return errors.New("whispera: migrate without a resume dialer")
	}
	conn, err := c.resumeDial(c.ctx)
	if err != nil {
		return err
	}
	hdr := make([]byte, 0, 3+len(c.token))
	hdr = append(hdr, protocol.KeepAliveProtoBit|protocol.MigrateProtoBit, 0x00, 0x00)
	hdr = append(hdr, c.token...)
	if _, err := conn.Write(hdr); err != nil {
		conn.Close()
		return err
	}
	base := newDecoyLeaveConn(conn)
	up := protocol.NewFramedConnFilling(base, c.pad)
	if levers, ok := protocol.LeversOf(conn); ok {
		if c.m != nil {
			c.m.applyStreamCamo(up, levers)
		} else {
			up.ShapeRecords(levers.Shaped)
			if levers.Camo.Active() {
				up.SetCamoProfile(levers.Camo)
			}
		}
	}

	c.writeMu.Lock()
	if c.closed.Load() {
		c.writeMu.Unlock()
		base.Close()
		return net.ErrClosed
	}
	c.swapMu.Lock()
	old := c.base
	oldUp := c.up
	c.swapMu.Unlock()
	_ = oldUp.Migrate()
	c.swapMu.Lock()
	c.Conn, c.base, c.up, c.down = base, base, up, up
	c.swapMu.Unlock()
	c.writeMu.Unlock()
	old.Close()
	return nil
}

func (c *keepAliveStream) SpliceTo(dst net.Conn) (int64, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	var total int64
	for {
		if c.closed.Load() {
			return total, net.ErrClosed
		}
		c.swapMu.Lock()
		down := c.down
		c.swapMu.Unlock()
		n, err := buf.Copy(buf.NewReader(down), buf.NewWriter(dst))
		total += n
		if c.closed.Load() {
			return total, net.ErrClosed
		}
		if errors.Is(err, protocol.ErrMigrate) {
			if merr := c.migrate(); merr != nil {
				return total, merr
			}
			continue
		}
		if !errors.Is(err, protocol.ErrSwitchRaw) {
			return total, err
		}
		c.rawActive.Store(true)
		src := c.raw
		if src == nil {
			src = c.base
		}
		if d, s := buf.RawTCP(dst), buf.RawTCP(src); d != nil && s != nil {
			m, rerr := d.ReadFrom(s)
			return total + m, rerr
		}
		m, rerr := io.Copy(dst, src)
		return total + m, rerr
	}
}

func drainToEnd(base net.Conn, down *protocol.FramedConn) (done, silent bool) {
	if down.StreamDone() {
		return true, false
	}
	if err := base.SetReadDeadline(time.Now().Add(drainWait)); err != nil {
		return false, false
	}
	defer base.SetReadDeadline(time.Time{})

	discard := make([]byte, 16<<10)
	read := 0
	for left := drainLimit; left > 0; {
		n, err := down.Read(discard)
		read += n
		if err != nil {
			done = errors.Is(err, io.EOF) && down.StreamDone()
			return done, !done && read == 0
		}
		left -= n
	}
	return false, false
}

func (c *keepAliveStream) Close() error {
	var err error
	c.once.Do(func() {
		if c.cancel != nil {
			c.cancel()
		}
		quiet := c.silentFor(protocol.StreamStallSilence)
		c.writeMu.Lock()
		c.closed.Store(true)
		c.swapMu.Lock()
		base, up, down := c.base, c.up, c.down
		c.swapMu.Unlock()
		if err = base.SetDeadline(time.Time{}); err == nil {
			err = up.EndStream()
		}
		c.writeMu.Unlock()
		if err != nil || down.SwitchedRaw() || c.rawActive.Load() {
			base.Close()
			return
		}
		// Wake any active reader (buf.Relay) immediately so it releases readMu
		// before drainToEnd touches down or parks base in m.idle.
		_ = base.SetReadDeadline(time.Now())
		hot := false
		if d, ok := base.(*decoyLeaveConn); ok && d.acct != nil {
			capBytes := downstreamCapBytes
			if c.m != nil {
				capBytes = c.m.modes.downCapFor(c.network)
			}
			hot = d.acct.down.Add(down.RxWire()) >= capBytes && (c.mode.capped() || c.m.modes.volumeFrozen(c.network))
		}
		go func() {
			c.readMu.Lock()
			defer c.readMu.Unlock()
			_ = base.SetReadDeadline(time.Time{})
			switch {
			case quiet:
				base.SetReadDeadline(time.Now().Add(drainWait))
			case hot:
				base.SetReadDeadline(time.Now().Add(retireWait))
			}
			ran, isFrozen := false, false
			frozen := func() bool {
				if !ran {
					ran = true
					isFrozen = probeFrozen(base)
				}
				return isFrozen
			}
			c.m.scoreFlow(c.network, c.mode, c.opened, c.firstRead.Load(), quiet, frozen)
			done, silent := drainToEnd(base, down)
			if done && !hot && len(c.token) == 0 {
				c.m.idle.put(base)
				return
			}
			if quiet && silent {
				if frozen() {
					protocol.NoteUnanswered(base)
				} else {
					protocol.NoteStall(base)
				}
			}
			retire(base)
		}()
	})
	return err
}

func retire(c net.Conn) {
	if tc := buf.RawTCP(c); tc != nil && tc.CloseWrite() == nil {
		_ = c.SetReadDeadline(time.Now().Add(retireWait))
		_, _ = io.Copy(io.Discard, io.LimitReader(c, drainLimit))
	}
	c.Close()
}
