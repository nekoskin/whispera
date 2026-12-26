package tunnel

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"math"
	mrand "math/rand"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	singlog "github.com/sagernet/sing/common/logger"

	xmux "github.com/sagernet/sing-mux"
	singM "github.com/sagernet/sing/common/metadata"

	"github.com/nekoskin/whispera/core/protocol"
)

type camoDialer struct{ m *Manager }

func (d camoDialer) DialContext(ctx context.Context, network string, dest singM.Socksaddr) (net.Conn, error) {
	dial := d.m.dial()
	if dial == nil {
		return nil, fmt.Errorf("stream-mux: no whispera dialer")
	}
	c, err := dial(withChainGuard(ctx, chainHold))
	if err != nil {
		return nil, err
	}
	if tc, ok := protocol.NetConnOf(c).(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(20 * time.Second)
	}
	return &muxTransport{Conn: c, m: d.m, opened: time.Now()}, nil
}

const (
	muxRefuseWindow       = 3 * time.Second
	muxRefusalsToFallback = 3
	muxRetryAfterFlows    = 256
	muxRetryDoublings     = 4

	fallbackRetryAfterFlows = 32
	fallbackRetryDoublings  = 4
)

type muxTransport struct {
	net.Conn
	m      *Manager
	opened time.Time
	read   atomic.Int64
	ended  atomic.Bool
}

func (t *muxTransport) Read(p []byte) (int, error) {
	n, err := t.Conn.Read(p)
	if n > 0 {
		t.m.muxLastRead.Store(time.Now().UnixNano())
		if t.read.Add(int64(n)) == int64(n) {
			t.m.noteMuxTransport(false)
		}
	}
	if err != nil && t.ended.CompareAndSwap(false, true) && t.read.Load() == 0 && time.Since(t.opened) < muxRefuseWindow {
		t.m.noteMuxTransport(true)
	}
	return n, err
}

func (t *muxTransport) Close() error {
	t.ended.Store(true)
	return t.Conn.Close()
}

func (t *muxTransport) NetConn() net.Conn { return t.Conn }

func (m *Manager) muxRefused() bool {
	return m.muxRefusedFlows.Load() > 0
}

func (m *Manager) notePerFlowWhileRefused() {
	for {
		left := m.muxRefusedFlows.Load()
		if left <= 0 || m.muxRefusedFlows.CompareAndSwap(left, left-1) {
			return
		}
	}
}

func (m *Manager) useStreamMux() bool {
	if m.config != nil && m.config.EnableHTTPPoll {
		return true
	}
	return !m.muxRefused() && protocol.StreamMuxEnabled()
}

func (m *Manager) muxOverflowOn() bool {
	return os.Getenv("WHISPERA_STREAM_MUX") != "0"
}

func (m *Manager) noteMuxOverflow() {
	if m.muxOverflowed.CompareAndSwap(false, true) {
		stdlog.Printf("[MUX] burst overflow: sharing stream-mux until handshakes pause")
	}
}

func (m *Manager) noteMuxTransport(refused bool) {
	m.muxProven.Store(!refused)
	if !refused {
		m.muxRefusals.Store(0)
		if m.muxRetries.Swap(0) > 0 {
			stdlog.Printf("[MUX] stream-mux working again")
		}
		return
	}
	if m.muxRefused() {
		return
	}
	if m.muxRefusals.Add(1) < muxRefusalsToFallback && m.muxRetries.Load() == 0 {
		return
	}
	flows := int64(muxRetryAfterFlows) << min(m.muxRetries.Load(), muxRetryDoublings)
	if !m.muxRefusedFlows.CompareAndSwap(0, flows) {
		return
	}
	m.muxRetries.Add(1)
	m.muxOverflowed.Store(false)
	m.resetStreamMux()
	m.idle.reopen()
	m.selector.startDatagramLane()
	stdlog.Printf("[MUX] server closed stream-mux unanswered -> using per-flow (retry after %d flows)", flows)
}

func (m *Manager) resetStreamMux() {
	m.smMu.Lock()
	c := m.smClient
	m.smClient = nil
	uc := m.smUDPClient
	m.smUDPClient = nil
	m.smMu.Unlock()
	if c != nil {
		c.Close()
	}
	if uc != nil {
		uc.Close()
	}
}

func (d camoDialer) ListenPacket(ctx context.Context, dest singM.Socksaddr) (net.PacketConn, error) {
	return nil, fmt.Errorf("stream-mux: udp not supported")
}

func (m *Manager) getStreamMuxClient() (*xmux.Client, error) {
	m.smMu.Lock()
	defer m.smMu.Unlock()
	if m.smClient != nil {
		return m.smClient, nil
	}
	c, err := xmux.NewClient(xmux.Options{
		Dialer:         camoDialer{m},
		Logger:         singlog.NOP(),
		Protocol:       "smux",
		MaxConnections: streamMuxConnections,
		MinStreams:     16,
		Padding:        true,
	})
	if err != nil {
		return nil, err
	}
	m.smClient = c
	return c, nil
}

func (m *Manager) getStreamMuxUDPClient() (*xmux.Client, error) {
	m.smMu.Lock()
	defer m.smMu.Unlock()
	if m.smUDPClient != nil {
		return m.smUDPClient, nil
	}
	c, err := xmux.NewClient(xmux.Options{
		Dialer:         camoDialer{m},
		Logger:         singlog.NOP(),
		Protocol:       "smux",
		MaxConnections: 1,
		Padding:        false,
	})
	if err != nil {
		return nil, err
	}
	m.smUDPClient = c
	return c, nil
}

type decoyLeaveConn struct {
	net.Conn
	denyChecked bool
	upLeft      int
	recCap      int
	replicate   bool
	pad         *protocol.ShapeBudget
	acct        *downAcct
}

type downAcct struct{ down atomic.Int64 }

const (
	downstreamCapMin      = 7 << 10
	downstreamCapDefault  = 10 << 10
	downstreamCapMax      = 56 << 10
	downstreamCapHeadroom = 5 << 10
)

var (
	downstreamCapBytes, downstreamCapFixed = downstreamCapConfig()
)

func downstreamCapConfig() (int64, bool) {
	if v := os.Getenv("WHISPERA_DOWNSTREAM_CAP"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return int64(n), true
		}
	}
	return downstreamCapDefault, false
}

func safeDownstreamCap(freezeDown int64) int64 {
	if freezeDown <= 0 {
		return downstreamCapDefault
	}
	budget := freezeDown - downstreamCapHeadroom
	if budget < downstreamCapMin {
		return downstreamCapMin
	}
	if budget > downstreamCapMax {
		return downstreamCapMax
	}
	return budget
}

type transportMode int

const (
	modeReuse transportMode = iota
	modeCap
	modeMux
	modePrewarm
	transportModes
)

var transportModeNames = [transportModes]string{"reuse", "cap", "mux", "prewarm"}

const (
	modeWindowPlays   = 200
	modeWindowAge     = 30 * time.Minute
	modeExplore       = 0.5
	modeLatencyScale  = 2 * time.Second
	modeLatencyWeight = 0.3
	modeProbeWait     = 1500 * time.Millisecond
	modeLeaderMargin  = 0.02
	modeFreezeQuorum  = 3
	modeFreezeWindow  = time.Minute
	modeFreezeTTL     = 5 * time.Minute

	prewarmIdle = time.Minute
	prewarmHold = 125 * time.Second
)

func (t transportMode) String() string { return transportModeNames[t] }

func (t transportMode) capped() bool { return t == modeCap || t == modePrewarm }

func forcedTransportMode() (transportMode, bool) {
	name := os.Getenv("WHISPERA_TRANSPORT_MODE")
	for mode, n := range transportModeNames {
		if name == n {
			return transportMode(mode), true
		}
	}
	return modeReuse, false
}

func modeReward(firstByte time.Duration) float64 {
	return 1 - modeLatencyWeight*math.Min(1, float64(firstByte)/float64(modeLatencyScale))
}

type modePlay struct {
	mode   transportMode
	reward float64
	at     time.Time
}

type networkModes struct {
	frozen     bool
	frozenAt   time.Time
	freezeHits []time.Time
	downCap    int64
	plays      []modePlay
	leader     transportMode
}

func (n *networkModes) isFrozen(now time.Time) bool {
	if !n.frozen {
		return false
	}
	if !n.frozenAt.IsZero() && now.Sub(n.frozenAt) >= modeFreezeTTL {
		n.frozen = false
		n.frozenAt = time.Time{}
		n.freezeHits = nil
		return false
	}
	return true
}

func (n *networkModes) trim(now time.Time) {
	cut := 0
	for cut < len(n.plays) && (len(n.plays)-cut > modeWindowPlays || now.Sub(n.plays[cut].at) > modeWindowAge) {
		cut++
	}
	n.plays = slices.Delete(n.plays, 0, cut)
}

type modeSelector struct {
	mu   sync.Mutex
	nets map[string]*networkModes
}

func (s *modeSelector) networkLocked(network string) *networkModes {
	if s.nets == nil {
		s.nets = map[string]*networkModes{}
	}
	n, ok := s.nets[network]
	if !ok {
		n = &networkModes{leader: modeCap, downCap: downstreamCapBytes}
		s.nets[network] = n
	}
	return n
}

func (s *modeSelector) sawVolumeFreeze(network string) {
	s.sawVolumeFreezeAt(network, 0)
}

func (s *modeSelector) sawVolumeFreezeAt(network string, freezeDown int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.networkLocked(network)
	if !downstreamCapFixed && freezeDown > 0 {
		learned := safeDownstreamCap(freezeDown)
		if n.downCap == 0 || learned < n.downCap {
			n.downCap = learned
		}
	}
	now := time.Now()
	cut := 0
	for cut < len(n.freezeHits) && now.Sub(n.freezeHits[cut]) > modeFreezeWindow {
		cut++
	}
	n.freezeHits = append(n.freezeHits[cut:], now)
	if n.isFrozen(now) {
		n.frozenAt = now
		return
	}
	if len(n.freezeHits) >= modeFreezeQuorum {
		n.frozen = true
		n.frozenAt = now
		stdlog.Printf("[MODE] %s: freeze confirmed (%d hits in %s, last at %d KB) -> cap %d KB, testing cap / prewarm / mux",
			network, len(n.freezeHits), modeFreezeWindow, max(freezeDown, 16<<10)>>10, n.downCap>>10)
	}
}

// setPreferredDownCap records a recipe's learned downstream cap without
// forcing modeCap/per-flow storm before an actual volume freeze is observed.
func (s *modeSelector) setPreferredDownCap(network string, capBytes int64) {
	if downstreamCapFixed || capBytes <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.networkLocked(network)
	learned := safeDownstreamCap(capBytes)
	if n.downCap == 0 || learned < n.downCap {
		n.downCap = learned
	}
}

func (s *modeSelector) proactiveCap(network string, predictedBytes int64) {
	if downstreamCapFixed || predictedBytes <= 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.networkLocked(network)
	learned := safeDownstreamCap(predictedBytes)
	if n.downCap == 0 || learned < n.downCap {
		n.downCap = learned
	}
	if !n.frozen {
		n.frozen = true
		n.frozenAt = time.Now()
		stdlog.Printf("[MODE] %s: predicted freeze at %d KB -> proactive cap %d KB",
			network, predictedBytes>>10, n.downCap>>10)
	}
}

func (s *modeSelector) applyHint(network string, hint protocol.ModeAdvice) {
	if _, forced := forcedTransportMode(); forced || hint.Confidence < 0.72 || hint.Mode == protocol.ModeReuse {
		return
	}
	var target transportMode
	switch hint.Mode {
	case protocol.ModeCap:
		target = modeCap
	case protocol.ModePrewarm:
		target = modePrewarm
	case protocol.ModeMux:
		target = modeMux
	default:
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.networkLocked(network)
	if len(n.plays) == 0 {
		n.leader = target
	}
	if !n.frozen {
		n.frozen = true
		n.frozenAt = time.Now()
	}
}

func (s *modeSelector) downCapFor(network string) int64 {
	if downstreamCapFixed {
		return downstreamCapBytes
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.networkLocked(network)
	if n.downCap > 0 {
		return n.downCap
	}
	return downstreamCapBytes
}

func (s *modeSelector) volumeFrozen(network string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.networkLocked(network).isFrozen(time.Now())
}

func (s *modeSelector) pick(network string, muxOK, prewarmOK bool) transportMode {
	if mode, forced := forcedTransportMode(); forced {
		return mode
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.networkLocked(network)
	now := time.Now()
	if !n.isFrozen(now) {
		return modeReuse
	}
	n.trim(now)
	var sum, count [transportModes]float64
	for _, p := range n.plays {
		sum[p.mode] += p.reward
		count[p.mode]++
	}
	pick, pickScore := modeCap, math.Inf(-1)
	leader, leaderMean := n.leader, -1.0
	if count[n.leader] > 0 {
		leaderMean = sum[n.leader]/count[n.leader] + modeLeaderMargin
	}
	for _, mode := range []transportMode{modeCap, modePrewarm, modeMux} {
		if mode == modeMux && !muxOK || mode == modePrewarm && !prewarmOK {
			continue
		}
		score := math.Inf(1)
		if count[mode] > 0 {
			mean := sum[mode] / count[mode]
			score = mean + modeExplore*math.Sqrt(math.Log(float64(len(n.plays)))/count[mode])
			if mean > leaderMean {
				leader, leaderMean = mode, mean
			}
		}
		if score > pickScore {
			pick, pickScore = mode, score
		}
	}
	if leader != n.leader {
		n.leader = leader
		parts := make([]string, 0, transportModes)
		for _, mode := range []transportMode{modeCap, modePrewarm, modeMux} {
			if count[mode] > 0 {
				parts = append(parts, fmt.Sprintf("%s %.2f (%d)", mode, sum[mode]/count[mode], int(count[mode])))
			}
		}
		stdlog.Printf("[MODE] %s: %s, best is now %s", network, strings.Join(parts, " "), leader)
	}
	return pick
}

func (s *modeSelector) note(network string, mode transportMode, reward float64) {
	if mode == modeReuse {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := s.networkLocked(network)
	now := time.Now()
	if !n.isFrozen(now) {
		return
	}
	n.plays = append(n.plays, modePlay{mode: mode, reward: reward, at: now})
	n.trim(now)
}

func (m *Manager) transportFor(proto byte) (string, transportMode) {
	network := currentNetwork()
	if proto&^protocol.SpliceProtoBit == protoUDP {
		return network, modeReuse
	}
	return network, m.modes.pick(network, !m.muxRefused(), m.prewarmConns > 0)
}

func (m *Manager) scoreFlow(network string, mode transportMode, opened time.Time, firstRead int64, quiet bool, frozen func() bool) {
	switch {
	case mode == modeReuse:
	case quiet:
		if frozen() {
			m.modes.note(network, mode, 0)
		}
	case firstRead > 0:
		m.modes.note(network, mode, modeReward(time.Unix(0, firstRead).Sub(opened)))
	}
}

func probeFrozen(conn net.Conn) bool {
	sent := time.Now()
	if protocol.WriteFillerRecord(conn, 0) != nil {
		return true
	}
	answered, known := sharedWire.answeredBy(conn.LocalAddr(), conn.RemoteAddr(), sent, sent.Add(modeProbeWait))
	return known && !answered
}

type scoredConn struct {
	*decoyLeaveConn
	m         *Manager
	network   string
	mode      transportMode
	opened    time.Time
	firstRead atomic.Int64
	lastRead  atomic.Int64
	sawEnd    atomic.Bool
	once      sync.Once
}

func (m *Manager) scored(conn net.Conn, network string, mode transportMode) net.Conn {
	d, ok := conn.(*decoyLeaveConn)
	if !ok {
		return conn
	}
	c := &scoredConn{decoyLeaveConn: d, m: m, network: network, mode: mode, opened: time.Now()}
	c.lastRead.Store(c.opened.UnixNano())
	return c
}

func (c *scoredConn) Read(b []byte) (int, error) {
	n, err := c.decoyLeaveConn.Read(b)
	if n > 0 {
		now := time.Now().UnixNano()
		c.firstRead.CompareAndSwap(0, now)
		c.lastRead.Store(now)
	}
	if errors.Is(err, io.EOF) {
		c.sawEnd.Store(true)
	}
	return n, err
}

func (c *scoredConn) Close() error {
	c.once.Do(func() {
		quiet := !c.sawEnd.Load() && time.Since(time.Unix(0, c.lastRead.Load())) >= protocol.StreamStallSilence
		if quiet && c.mode == modeReuse && c.m.muxLastRead.Load() > 0 && time.Since(time.Unix(0, c.m.muxLastRead.Load())) >= protocol.StreamStallSilence {
			c.m.resetStreamMux()
		}
		c.m.scoreFlow(c.network, c.mode, c.opened, c.firstRead.Load(), quiet, func() bool {
			stalled := time.Since(time.Unix(0, c.m.muxLastRead.Load())) >= protocol.StreamStallSilence
			if stalled && c.mode == modeMux {
				c.m.resetStreamMux()
			}
			return stalled
		})
	})
	return c.decoyLeaveConn.Close()
}

func (m *Manager) wantPrewarm() {
	m.prewarmWanted.Store(time.Now().UnixNano())
	if m.prewarming.CompareAndSwap(false, true) {
		safeGo("Prewarm", m.prewarmLoop)
	}
	select {
	case m.prewarmKick <- struct{}{}:
	default:
	}
}

func (m *Manager) holdPrewarm() {
	now := time.Now()
	if prev := m.prewarmHeldUntil.Swap(now.Add(prewarmHold).UnixNano()); prev < now.UnixNano() && m.prewarming.Load() {
		stdlog.Printf("[MODE] handshake dropped -> pausing prewarm for %s", prewarmHold)
	}
}

func (m *Manager) prewarmDue() bool {
	now := time.Now().UnixNano()
	return now-m.prewarmWanted.Load() <= int64(prewarmIdle) && now >= m.prewarmHeldUntil.Load() && m.idle.room(m.prewarmConns)
}

func (m *Manager) prewarmLoop() {
	for {
		select {
		case <-m.stopped:
			return
		case <-m.prewarmKick:
		}
		for m.prewarmDue() {
			dial := m.dial()
			if dial == nil {
				break
			}
			conn, err := dial(withChainGuard(m.stopCtx, chainOverflow))
			if err != nil {
				if !errors.Is(err, errHelloNoRoom) {
					m.holdPrewarm()
				}
				break
			}
			m.idle.putFresh(conn)
		}
	}
}

var openingProfile = []int{31, 40, 53, 64, 71, 96, 110, 118, 130}

func drawOpeningSize() int {
	return openingProfile[mrand.Intn(len(openingProfile))]
}

const openingSizeMax = 130

func openingShape() (writes, recCap int, replicate bool) {
	if os.Getenv("WHISPERA_OPENING_RESHAPE") != "1" {
		return 3, 480, false
	}
	return upstreamShapedWrites, openingSizeMax, true
}

func newDecoyLeaveConn(conn net.Conn) *decoyLeaveConn {
	writes, recCap, replicate := openingShape()
	acct := &downAcct{}
	if inner, ok := conn.(*decoyLeaveConn); ok && inner.acct != nil {
		acct = inner.acct
	}
	return &decoyLeaveConn{Conn: conn, upLeft: writes, recCap: recCap, replicate: replicate, pad: protocol.NewShapeBudget(), acct: acct}
}

func (d *decoyLeaveConn) NetConn() net.Conn {
	if nc, ok := d.Conn.(interface{ NetConn() net.Conn }); ok {
		return nc.NetConn()
	}
	return nil
}

func (d *decoyLeaveConn) Levers() (protocol.ConnLevers, bool) { return protocol.LeversOf(d.Conn) }

func (d *decoyLeaveConn) Arm() (int, bool) { return protocol.ArmOf(d.Conn) }

func (d *decoyLeaveConn) Read(b []byte) (int, error) {
	n, err := d.Conn.Read(b)
	if !d.denyChecked && n > 0 {
		d.denyChecked = true
		if msg, ok := protocol.ParseDenial(b[:n]); ok {
			d.Conn.Close()
			return 0, errors.New("whispera: " + msg)
		}
	}
	return n, err
}

func (d *decoyLeaveConn) Write(b []byte) (int, error) {
	return d.writeShaped(b)
}

func (d *decoyLeaveConn) writeShaped(b []byte) (int, error) {
	written := 0
	for len(b) > 0 {
		n := len(b)
		cut := d.upLeft > 0 && n > d.recCap
		if cut {
			if d.replicate {
				n = drawOpeningSize()
			} else {
				n = d.recCap
			}
			if n > len(b) {
				n = len(b)
			}
		}
		c, err := d.Conn.Write(b[:n])
		written += c
		if err != nil {
			return written, err
		}
		if cut {
			d.upLeft--
		}
		b = b[n:]
	}
	return written, nil
}

func (d *decoyLeaveConn) Close() error { return d.Conn.Close() }

type perFlowStream struct {
	*decoyLeaveConn
	lastRead atomic.Int64
	sawEnd   atomic.Bool
}

func newPerFlowStream(base *decoyLeaveConn) *perFlowStream {
	s := &perFlowStream{decoyLeaveConn: base}
	s.lastRead.Store(time.Now().UnixNano())
	return s
}

func (s *perFlowStream) Read(b []byte) (int, error) {
	n, err := s.decoyLeaveConn.Read(b)
	if n > 0 {
		s.lastRead.Store(time.Now().UnixNano())
	}
	if errors.Is(err, io.EOF) {
		s.sawEnd.Store(true)
	}
	return n, err
}

func (s *perFlowStream) Close() error {
	if !s.sawEnd.Load() && time.Since(time.Unix(0, s.lastRead.Load())) >= protocol.StreamStallSilence {
		protocol.NoteStall(s.decoyLeaveConn)
	}
	return s.decoyLeaveConn.Close()
}

func (m *Manager) connectPerFlow(ctx context.Context) error {
	dial := m.dial()
	if dial == nil {
		err := fmt.Errorf("direct: no camo dialer")
		m.setError(err)
		return err
	}
	m.selector.startDatagramLane()
	probe, err := dialWithRetry(ctx, dial)
	if err != nil && !m.connectOverQUIC(ctx) {
		m.setError(err)
		return err
	}
	m.idle.reopen()
	if err == nil {
		if protocol.KeepAliveEnabled() {
			m.idle.put(probe)
		} else {
			probe.Close()
		}
	}

	m.setState(StateConnected)
	m.connMu.Lock()
	m.connectedAt = time.Now()
	m.connMu.Unlock()
	m.kickSwarmSync()
	return nil
}

func (m *Manager) connectOverQUIC(ctx context.Context) bool {
	if errors.Is(ctx.Err(), context.Canceled) {
		return false
	}
	m.noteTCPFailed()
	lane, err := m.selector.quicLane(ctx)
	if err != nil || !lane.Flows() {
		return false
	}
	m.noteTCPDown()
	return true
}

func (m *Manager) liveContext() context.Context {
	if m != nil && m.Module != nil {
		if ctx := m.Context(); ctx != nil {
			return ctx
		}
	}
	return context.Background()
}

func (m *Manager) openStreamPerFlow(ctx context.Context, proto byte, addr string, port uint16, overflow bool, network string, mode transportMode) (net.Conn, error) {
	dial := m.dial()
	if dial == nil {
		return nil, fmt.Errorf("direct: no camo dialer")
	}
	dialCtx := ctx
	if overflow {
		dialCtx = withChainGuard(ctx, chainOverflow)
	}
	wantSplice := proto&protocol.SpliceProtoBit != 0
	proto &^= protocol.SpliceProtoBit
	if proto == protoUDP {
		dialCtx = withUDPFlow(dialCtx)
	}

	keepAlive := protocol.KeepAliveEnabled()

	var conn net.Conn
	reused := false
	if keepAlive && !protocol.MovedOff(ctx) {
		if c := m.idle.take(m.selector.leversFit(proto == protoUDP)); c != nil {
			conn, reused = c, true
		} else if proto == protoUDP {
			if c := m.idle.take(m.selector.leversFit(false)); c != nil {
				conn, reused = c, true
			}
		}
	}
	if conn == nil {
		m.perFlowDialing.Add(1)
		c, err := dialWithRetry(dialCtx, dial)
		m.perFlowDialing.Add(-1)
		if err != nil {
			m.noteDirectDialError(err)
			return nil, fmt.Errorf("direct dial: %w", err)
		}
		m.noteDirectDialOK()
		conn = c
	}

	buildHeader := func(c net.Conn) (net.Conn, bool, []byte, []byte) {
		r := protocol.NetConnOf(c)
		sp := wantSplice && protocol.SpliceEnabled() && r != nil && !protocol.FullFrameEnabled()
		hp := proto
		if keepAlive {
			hp |= protocol.KeepAliveProtoBit
		}
		if sp {
			hp |= protocol.SpliceProtoBit
		}
		var tok []byte
		lev, _ := protocol.LeversOf(c)
		if keepAlive && !sp && proto != protoUDP && (protocol.MigrateEnabled() || lev.Migrate) {
			if t, err := protocol.NewFlowToken(); err == nil {
				tok = t
				hp |= protocol.MigrateProtoBit
			}
		}
		return r, sp, tok, flowHeader(hp, addr, port, tok)
	}

	raw, splice, flowToken, header := buildHeader(conn)
	if reused || splice || !protocol.QueueWrite(conn, header) {
		if _, err := conn.Write(header); err != nil {
			conn.Close()
			if !reused {
				return nil, fmt.Errorf("direct connect header: %w", err)
			}
			fresh, derr := dialWithRetry(dialCtx, dial)
			if derr != nil {
				return nil, fmt.Errorf("direct dial: %w", derr)
			}
			conn = fresh
			raw, splice, flowToken, header = buildHeader(conn)
			if _, err := conn.Write(header); err != nil {
				conn.Close()
				return nil, fmt.Errorf("direct connect header: %w", err)
			}
		}
	}

	if !keepAlive {
		return newPerFlowStream(newDecoyLeaveConn(conn)), nil
	}
	base := newDecoyLeaveConn(conn)
	pad := shapeBudgetOf(base)
	var up *protocol.FramedConn
	if proto == protoUDP {
		if tc, ok := protocol.NetConnOf(conn).(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		up = protocol.NewFramedConn(base, pad)
	} else {
		up = protocol.NewFramedConnFilling(base, pad)
		if levers, ok := protocol.LeversOf(conn); ok {
			m.applyStreamCamo(up, levers)
		}
	}
	down := up
	stream := &keepAliveStream{Conn: base, up: up, down: down, m: m, base: base, network: network, mode: mode, opened: time.Now()}
	stream.lastRead.Store(time.Now().UnixNano())
	if splice {
		stream.down = protocol.NewFramedConn(raw, pad)
		stream.raw = raw
	}
	if len(flowToken) > 0 {
		stream.pad = pad
		stream.token = flowToken
		stream.ctx, stream.cancel = context.WithCancel(m.liveContext())
		arm, chosen := protocol.ArmOf(conn)
		stream.resumeDial = func(ctx context.Context) (net.Conn, error) {
			if c := m.idle.takeFresh(m.selector.leversFit(false)); c != nil {
				if m.prewarmConns > 0 {
					m.wantPrewarm()
				}
				return c, nil
			}
			if chosen {
				ctx = withResumedArm(ctx, arm)
			}
			return dialWithRetry(ctx, dial)
		}
	}
	return stream, nil
}

func flowHeader(proto byte, addr string, port uint16, token []byte) []byte {
	addrBytes := []byte(addr)
	header := make([]byte, 1+2+len(addrBytes)+2+len(token))
	header[0] = proto
	binary.BigEndian.PutUint16(header[1:3], uint16(len(addrBytes)))
	copy(header[3:], addrBytes)
	binary.BigEndian.PutUint16(header[3+len(addrBytes):], port)
	copy(header[3+len(addrBytes)+2:], token)
	return header
}

func (m *Manager) openStreamQUIC(ctx context.Context, proto byte, addr string, port uint16) (net.Conn, error) {
	lane, err := m.selector.quicLane(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := lane.OpenFlow(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := conn.Write(flowHeader(proto&^protocol.SpliceProtoBit, addr, port, nil)); err != nil {
		conn.Close()
		return nil, fmt.Errorf("QUIC flow header: %w", err)
	}
	return conn, nil
}

type fallback struct {
	active  atomic.Bool
	failed  atomic.Bool
	retries atomic.Int32
	flows   atomic.Int64
}

func (f *fallback) primaryWorks() bool {
	f.failed.Store(false)
	if !f.active.Swap(false) {
		return false
	}
	f.retries.Store(0)
	return true
}

func (f *fallback) engage() bool {
	if f.active.Swap(true) {
		return false
	}
	f.flows.Store(0)
	return true
}

func (f *fallback) flow() bool { return f.active.Load() && f.flows.Add(-1) == 0 }

func (f *fallback) armRetry() int64 {
	flows := int64(fallbackRetryAfterFlows) << min(f.retries.Add(1)-1, fallbackRetryDoublings)
	f.flows.Store(flows)
	return flows
}

func (m *Manager) retryPrimary(ctx context.Context, f *fallback, failed string) {
	dial := m.dial()
	if dial == nil {
		return
	}
	conn, err := dial(ctx)
	if err == nil {
		if protocol.KeepAliveEnabled() {
			m.idle.put(conn)
		} else {
			conn.Close()
		}
		return
	}
	stdlog.Printf(failed, err, f.armRetry())
}

func (m *Manager) noteFlow() {
	if m.overQUIC.flow() {
		safeGo("TCPRetry", m.retryTCP)
	}
	if m.overIPv6.flow() {
		safeGo("IPv4Retry", m.retryIPv4)
	}
}

func (m *Manager) retryTCP() {
	m.retryPrimary(m.stopCtx, &m.overQUIC, "[WARN] a handshake to the server over TCP failed again (%v), so flows stay on QUIC and TCP is tried again after %d more flows")
}

func (m *Manager) retryIPv4() {
	m.retryPrimary(withServerIPv6(m.stopCtx, false), &m.overIPv6, "[WARN] the server's IPv4 address still does not answer (%v), so dials stay on IPv6 and IPv4 is tried again after %d more flows")
}

func (m *Manager) noteServerAnswered(overIPv6 bool) {
	if !overIPv6 && m.overIPv6.primaryWorks() {
		stdlog.Printf("[INFO] the server answers at its IPv4 address again, so dials go back to IPv4")
	}
	if m.overQUIC.primaryWorks() {
		stdlog.Printf("[INFO] a handshake to the server over TCP worked again, so new flows leave QUIC for TCP")
	}
}

func (m *Manager) noteConnectSilent(overIPv6 bool) bool {
	if !m.ipv6Switchable() {
		return false
	}
	if overIPv6 {
		if m.overIPv6.active.Swap(false) {
			stdlog.Printf("[WARN] the server does not answer at its IPv6 address either, so dials go back to IPv4")
		}
		return false
	}
	if !m.overIPv6.engage() {
		return true
	}
	m.dropServerConns()
	stdlog.Printf("[WARN] connects to the server's IPv4 address get no answer, so dials go to its IPv6 address %s and IPv4 is tried again after %d flows", m.config.WhisperaIPv6, m.overIPv6.armRetry())
	return true
}

func (m *Manager) dropServerConns() {
	m.idle.closeAll()
	m.idle.reopen()
	m.resetStreamMux()
}

type serverIPv6Key struct{}

func withServerIPv6(ctx context.Context, on bool) context.Context {
	return context.WithValue(ctx, serverIPv6Key{}, on)
}

func (m *Manager) serverIPv6() string { return strings.Trim(m.config.WhisperaIPv6, "[]") }

func (m *Manager) ipv6Switchable() bool {
	return m.serverIPv6() != "" && m.config.IPv6Fallback && !m.config.IPv6Only
}

func (m *Manager) dialsIPv6(ctx context.Context) bool {
	if m.serverIPv6() == "" {
		if m.config.IPv6Only && !m.ipv6Missing.Swap(true) {
			stdlog.Printf("[WARN] IPv6 only is on, but the key has no IPv6 address for the server (whispera_ipv6), so it is dialed at the address the key gives")
		}
		return false
	}
	if on, ok := ctx.Value(serverIPv6Key{}).(bool); ok {
		return on
	}
	return m.config.IPv6Only || m.config.IPv6Fallback && m.overIPv6.active.Load()
}

func (m *Manager) onIPv6(addr string) string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return net.JoinHostPort(m.serverIPv6(), port)
}

func (m *Manager) quicAddr() string {
	if m.dialsIPv6(context.Background()) {
		return m.onIPv6(m.config.WhisperaQUICAddr)
	}
	return m.config.WhisperaQUICAddr
}

func (m *Manager) noteDialFailed(overIPv6, connectFailed, deadNet bool) {
	if connectFailed && m.noteConnectSilent(overIPv6) {
		return
	}
	if connectFailed || deadNet {
		m.noteTCPFailed()
	}
}

func (m *Manager) noteTCPFailed() {
	m.overQUIC.failed.Store(true)
	m.selector.startDatagramLane()
	if lane := m.selector.currentLane(); lane != nil && lane.Flows() {
		m.noteTCPDown()
	}
}

func (m *Manager) noteQUICLaneUp(lane *protocol.QUICLane) {
	if !lane.Flows() {
		if !m.quicNoFlows.Swap(true) {
			stdlog.Printf("[WARN] the server does not carry TCP flows over QUIC, so they have nowhere to go while TCP to it is dead")
		}
		return
	}
	m.quicNoFlows.Store(false)
	if m.overQUIC.failed.Load() {
		m.noteTCPDown()
	}
}

func (m *Manager) noteTCPDown() {
	if !m.overQUIC.engage() {
		return
	}
	stdlog.Printf("[WARN] a handshake to the server over TCP failed while QUIC to it works, so flows ride QUIC streams until a TCP handshake works again")
	safeGo("TCPRetry", m.retryTCP)
}

const (
	flowDialAttempts = 5
	flowDialBackoff  = helloChainGap + helloChainSlack
)

func dialWithRetry(ctx context.Context, dial func(context.Context) (net.Conn, error)) (net.Conn, error) {
	var err error
	for attempt := 0; attempt < flowDialAttempts; attempt++ {
		started := time.Now()
		var conn net.Conn
		if conn, err = dial(ctx); err == nil {
			return conn, nil
		}
		if ctx.Err() != nil || errors.Is(err, errHelloNoRoom) || attempt == flowDialAttempts-1 {
			return nil, err
		}
		if !sleepUntil(ctx, started.Add(flowRetryPause(attempt))) {
			return nil, err
		}
	}
	return nil, err
}

func flowRetryPause(attempt int) time.Duration {
	pause := flowDialBackoff << attempt
	return pause + time.Duration(mrand.Int63n(int64(pause/4)+1))
}

func sleepUntil(ctx context.Context, deadline time.Time) bool {
	pause := time.Until(deadline)
	if pause <= 0 {
		return true
	}
	t := time.NewTimer(pause)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

const upstreamShapedWrites = 24

func (m *Manager) connectStreamMux(ctx context.Context) error {
	if _, err := m.getStreamMuxClient(); err != nil {
		m.setError(err)
		return err
	}
	dial := m.dial()
	if dial == nil {
		err := fmt.Errorf("stream-mux: no whispera dialer")
		m.setError(err)
		return err
	}
	probe, err := dialWithRetry(ctx, dial)
	if err != nil {
		m.setError(err)
		return err
	}
	probe.Close()

	m.setState(StateConnected)
	m.connMu.Lock()
	m.connectedAt = time.Now()
	m.connMu.Unlock()
	log.Warn("stream-mux mode active (h2mux) — yamux pool bypassed")
	return nil
}

func (m *Manager) openStreamMux(ctx context.Context, proto byte, addr string, port uint16) (net.Conn, error) {
	var (
		c   *xmux.Client
		err error
	)
	if proto&^protocol.SpliceProtoBit == protoUDP {
		c, err = m.getStreamMuxUDPClient()
	} else {
		c, err = m.getStreamMuxClient()
	}
	if err != nil {
		return nil, err
	}
	conn, err := c.DialContext(ctx, "tcp", singM.ParseSocksaddrHostPort(addr, port))
	if err != nil {
		return nil, fmt.Errorf("stream-mux dial: %w", err)
	}
	if _, err := conn.Write([]byte{proto &^ protocol.SpliceProtoBit}); err != nil {
		conn.Close()
		return nil, fmt.Errorf("stream-mux proto write: %w", err)
	}
	return newDecoyLeaveConn(conn), nil
}

func shapeBudgetOf(c net.Conn) *protocol.ShapeBudget {
	if d, ok := c.(*decoyLeaveConn); ok {
		return d.pad
	}
	return protocol.NewShapeBudget()
}

const streamMuxConnections = 4

func (m *Manager) OpenStream(ctx context.Context, proto byte, addr string, port uint16) (net.Conn, error) {
	m.noteFlow()
	if m.overQUIC.active.Load() {
		if conn, err := m.openStreamQUIC(ctx, proto, addr, port); err == nil {
			return conn, nil
		}
	}
	conn, err := m.openStreamTCP(ctx, proto, addr, port)
	if err == nil || ctx.Err() != nil || !m.overQUIC.failed.Load() {
		return conn, err
	}
	quicConn, qerr := m.openStreamQUIC(ctx, proto, addr, port)
	if qerr != nil {
		return nil, err
	}
	m.noteTCPDown()
	return quicConn, nil
}

const (
	maxConcurrentPerFlowDials = 4
	synStormFailThreshold     = 3
	synStormCooldown          = 20 * time.Second
)

func isConnectTimeoutErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "i/o timeout") || strings.Contains(s, "deadline exceeded")
}

func isConnectRefusedErr(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "connection refused") || strings.Contains(s, "actively refused")
}

func (m *Manager) noteDirectDialOK() {
	m.synFailStreak.Store(0)
	if m.synStormUntil.Load() > 0 && time.Now().UnixNano() >= m.synStormUntil.Load() {
		m.synStormUntil.Store(0)
		m.synStormLogged.Store(false)
	}
}

func (m *Manager) noteDirectDialError(err error) {
	if !isConnectTimeoutErr(err) {
		return
	}
	if m.synFailStreak.Add(1) >= synStormFailThreshold {
		until := time.Now().Add(synStormCooldown).UnixNano()
		m.synStormUntil.Store(until)
		if m.muxOverflowOn() && !m.muxRefused() && m.synStormLogged.CompareAndSwap(false, true) {
			stdlog.Printf("[MUX] SYN storm guard: %d consecutive direct-dial timeouts -> sharing stream-mux for %s",
				synStormFailThreshold, synStormCooldown)
		}
	}
}

func (m *Manager) synStormActive() bool {
	if m.perFlowDialing.Load() >= maxConcurrentPerFlowDials {
		return true
	}
	until := m.synStormUntil.Load()
	if until == 0 {
		return false
	}
	if time.Now().UnixNano() < until {
		return true
	}
	m.synStormUntil.Store(0)
	m.synStormLogged.Store(false)
	return false
}

func (m *Manager) openStreamTCP(ctx context.Context, proto byte, addr string, port uint16) (net.Conn, error) {
	if m.useStreamMux() {
		return m.openStreamMux(ctx, proto, addr, port)
	}
	network, mode := m.transportFor(proto)
	held := withChainGuard(ctx, chainHold)
	reopenPerFlow := func(reopenCtx context.Context) (net.Conn, error) {
		if m.synStormActive() || m.perFlowDialing.Load() >= 2 {
			return nil, errHelloNoRoom
		}
		return m.openStreamPerFlow(reopenCtx, proto, addr, port, false, network, mode)
	}
	if mode == modeMux || (mode == modeReuse && m.muxOverflowOn() && !m.muxRefused()) {
		if conn, err := m.openStreamMux(held, proto, addr, port); err == nil {
			scored := m.scored(conn, network, mode)
			if m.muxProven.Load() {
				return scored, nil
			}
			return newReplayConn(m.liveContext(), scored, reopenPerFlow), nil
		} else if ctx.Err() != nil || isConnectRefusedErr(err) {
			return nil, err
		}
		if mode == modeMux {
			mode = modeCap
		}
	}
	// Protect against SYN-flood / rate-limit: if too many direct dials are already
	// in flight or consecutive TCP connect timeouts were seen, divert burst to stream-mux
	// even when mode.capped() is active.
	if m.muxOverflowOn() && !m.muxRefused() && m.synStormActive() {
		m.noteMuxOverflow()
		if conn, err := m.openStreamMux(held, proto, addr, port); err == nil {
			if m.muxProven.Load() {
				return conn, nil
			}
			return newReplayConn(m.liveContext(), conn, reopenPerFlow), nil
		} else if ctx.Err() != nil || isConnectRefusedErr(err) {
			return nil, err
		}
	}
	if mode == modePrewarm {
		m.wantPrewarm()
	}
	// When stream-mux overflow is unavailable (disabled, refused by server, or volume-capped),
	// run per-flow unguarded so clean networks (n.limit == 0) are not serialized to 1 handshake
	// at a time / 3 per 500ms; helloGate still enforces helloMinGap and automatically learns
	// n.limit if a burst-freeze censor drops rapid chains.
	if !m.muxOverflowOn() || mode.capped() || m.muxRefused() {
		conn, err := m.openStreamPerFlow(ctx, proto, addr, port, false, network, mode)
		if err == nil {
			m.notePerFlowWhileRefused()
		}
		return conn, err
	}
	conn, err := m.openStreamPerFlow(held, proto, addr, port, true, network, mode)
	if err == nil {
		m.notePerFlowWhileRefused()
	}
	if !errors.Is(err, errHelloNoRoom) {
		return conn, err
	}
	m.noteMuxOverflow()
	if m.muxProven.Load() {
		return m.openStreamMux(held, proto, addr, port)
	}
	conn, err = m.openStreamMux(held, proto, addr, port)
	if err != nil {
		if ctx.Err() != nil {
			return nil, err
		}
		return reopenPerFlow(ctx)
	}
	return newReplayConn(m.liveContext(), conn, reopenPerFlow), nil
}

const muxReplayLimit = 64 << 10

type replayConn struct {
	mu       sync.Mutex
	conn     net.Conn
	reopen   func(context.Context) (net.Conn, error)
	sent     []byte
	answered atomic.Bool
	ctx      context.Context
	cancel   context.CancelFunc
}

func newReplayConn(parent context.Context, conn net.Conn, reopen func(context.Context) (net.Conn, error)) *replayConn {
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancel(parent)
	return &replayConn{conn: conn, reopen: reopen, ctx: ctx, cancel: cancel}
}

func (c *replayConn) current() net.Conn {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn
}

func (c *replayConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	if c.reopen != nil && !c.answered.Load() {
		if len(c.sent)+len(b) <= muxReplayLimit {
			c.sent = append(c.sent, b...)
		} else {
			c.reopen, c.sent = nil, nil
		}
	}
	conn := c.conn
	c.mu.Unlock()
	n, err := conn.Write(b)
	if err != nil && c.replay(conn) {
		return len(b), nil
	}
	return n, err
}

func (c *replayConn) Read(b []byte) (int, error) {
	conn := c.current()
	n, err := conn.Read(b)
	if n > 0 {
		if !c.answered.Swap(true) {
			c.mu.Lock()
			c.reopen, c.sent = nil, nil
			c.mu.Unlock()
		}
		return n, err
	}
	if err != nil && c.replay(conn) {
		return c.Read(b)
	}
	return n, err
}

func (c *replayConn) replay(failed net.Conn) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.conn != failed {
		return true
	}
	if c.reopen == nil || c.answered.Load() {
		return false
	}
	reopen := c.reopen
	c.reopen = nil
	ctx := c.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	fresh, err := reopen(ctx)
	if err != nil {
		return false
	}
	if _, err := fresh.Write(c.sent); err != nil {
		fresh.Close()
		return false
	}
	failed.Close()
	c.conn, c.sent = fresh, nil
	stdlog.Printf("[MUX] unanswered stream-mux flow retried on per-flow")
	return true
}

func (c *replayConn) Close() error {
	if c.cancel != nil {
		c.cancel()
	}
	return c.current().Close()
}
func (c *replayConn) LocalAddr() net.Addr                { return c.current().LocalAddr() }
func (c *replayConn) RemoteAddr() net.Addr               { return c.current().RemoteAddr() }
func (c *replayConn) SetDeadline(t time.Time) error      { return c.current().SetDeadline(t) }
func (c *replayConn) SetReadDeadline(t time.Time) error  { return c.current().SetReadDeadline(t) }
func (c *replayConn) SetWriteDeadline(t time.Time) error { return c.current().SetWriteDeadline(t) }

const (
	protoTCP = 0x06
	protoUDP = 0x11
)

func (m *Manager) dial() func(context.Context) (net.Conn, error) { return m.selector.dial() }

func (m *Manager) GetState() TunnelState { return m.sm.Get() }
