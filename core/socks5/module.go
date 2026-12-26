package socks5

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	mrand "math/rand"
	"net"
	"os"
	"runtime/debug"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nekoskin/whispera/common/buf"
	"github.com/nekoskin/whispera/common/runtime/base"
	"github.com/nekoskin/whispera/core/protocol"
	"github.com/nekoskin/whispera/core/protocol/quic"
)

const (
	ModuleName    = "socks5"
	ModuleVersion = "2.0.0"
)

type Config struct {
	ListenAddr string
	Debug      bool
	MTU        int

	BypassFunc func(addr string, port uint16) bool

	BypassDecision func(addr string, port uint16) (direct, byCountry bool)

	BypassAddrDirect func(ip net.IP) bool

	BypassResolver *net.Resolver

	RealResolver func(ctx context.Context, host string) ([]net.IP, error)

	BlockFunc func(addr string, port uint16) bool

	BlockTorrents bool

	UDPHold       time.Duration
	UDPHoldAlways bool
	UDPHoldFrozen bool
}

type Module struct {
	*base.Module
	config   *Config
	server   *SOCKS5Server
	tunnel   TunnelManager
	mu       sync.RWMutex
	running  int32
	authUser string
	authPass string
	tunnelCh chan struct{}
	resolve  *resolveCache

	frozenUDP sync.Map
}

type TunnelManager interface {
	IsConnected() bool
	Ready() <-chan struct{}
	OpenStream(ctx context.Context, proto byte, addr string, port uint16) (net.Conn, error)
	DialStream(ctx context.Context, network, addr string) (net.Conn, error)
	DatagramClient(addr string) (*quic.DatagramClient, bool)
}

func New(cfg *Config) (*Module, error) {
	if cfg == nil {
		cfg = &Config{
			ListenAddr: "127.0.0.1:10800",
		}
	}
	if cfg.MTU <= 0 || cfg.MTU > 65535 {
		cfg.MTU = 65535
	}
	return &Module{
		Module:  base.NewModule(ModuleName, ModuleVersion, nil),
		config:  cfg,
		resolve: newResolveCache(directResolveTTL),
	}, nil
}

func (m *Module) Start() error {
	if err := m.Module.Start(); err != nil {
		return err
	}

	m.server = NewSOCKS5Server(m.config.ListenAddr, m.handleConnection)
	if m.authUser != "" {
		m.server.SetAuthHandler(func(u, p string) bool {
			userOK := subtle.ConstantTimeCompare([]byte(u), []byte(m.authUser)) == 1
			passOK := subtle.ConstantTimeCompare([]byte(p), []byte(m.authPass)) == 1
			return userOK && passOK
		})
	}
	m.server.SetUDPRelayHandler(m.handleUDPRelay)

	atomic.StoreInt32(&m.running, 1)

	go func() {
		backoff := 100 * time.Millisecond
		for {
			if atomic.LoadInt32(&m.running) == 0 {
				return
			}
			func() {
				defer func() {
					if r := recover(); r != nil {
						stdlog.Printf("[Error] proxy/socks5: PANIC in Listener: %v\n%s", r, debug.Stack())
					}
				}()
				if err := m.server.ListenAndServe(); err != nil {
					if atomic.LoadInt32(&m.running) == 1 {
						stdlog.Printf("[SOCKS5] server error: %v (restarting in %v)", err, backoff)
					}
				}
			}()
			time.Sleep(backoff)
			if backoff < 3*time.Second {
				backoff *= 2
				if backoff > 3*time.Second {
					backoff = 3 * time.Second
				}
			}
		}
	}()

	m.SetHealthy(true, "SOCKS5 server running")
	return nil
}

func (m *Module) Stop() error {
	atomic.StoreInt32(&m.running, 0)
	m.mu.Lock()
	srv := m.server
	m.mu.Unlock()
	if srv != nil {
		srv.Close()
	}
	return m.Module.Stop()
}

func (m *Module) SetAuthHandler(username, password string) {
	m.authUser = username
	m.authPass = password
}

const (
	tunnelWait        = 5 * time.Second
	tunnelRetryWait   = 50 * time.Millisecond
	torrentSniffWait  = 300 * time.Millisecond
	streamDialTimeout = 10 * time.Second
)

func (m *Module) tunnelSignal() <-chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tunnelCh == nil {
		m.tunnelCh = make(chan struct{})
	}
	return m.tunnelCh
}

func (m *Module) SetTunnel(tunnel TunnelManager) {
	m.mu.Lock()
	m.tunnel = tunnel
	if m.tunnelCh != nil {
		select {
		case <-m.tunnelCh:
		default:
			close(m.tunnelCh)
		}
	}
	m.mu.Unlock()
}

func isTorrentPort(port uint16) bool {
	switch port {
	case 6969, 51413:
		return true
	}
	return port >= 6881 && port <= 6889
}

func torrentTagEnabled() bool { return os.Getenv("WHISPERA_TORRENT_TAG") != "0" }

const btHandshakeLen = 20

func isBitTorrent(prefix []byte) bool {
	return len(prefix) >= btHandshakeLen && prefix[0] == 0x13 &&
		string(prefix[1:btHandshakeLen]) == "BitTorrent protocol"
}

func sniffPrefix(c net.Conn, n int, wait time.Duration) []byte {
	c.SetReadDeadline(time.Now().Add(wait))
	buf := make([]byte, n)
	got, _ := io.ReadFull(c, buf)
	c.SetReadDeadline(time.Time{})
	return buf[:got]
}

const tlsSniffWait = 150 * time.Millisecond

func sniffTLSHello(c net.Conn) (prefix []byte, isTLS, ok bool) {
	c.SetReadDeadline(time.Now().Add(tlsSniffWait))
	hdr := make([]byte, 3)
	n, err := io.ReadFull(c, hdr)
	c.SetReadDeadline(time.Time{})
	if err != nil {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return hdr[:n], false, true
		}
		if n == 0 {
			return nil, false, false
		}
		return hdr[:n], false, true
	}
	prefix = hdr[:n]
	return prefix, hdr[0] == 0x16 && hdr[1] == 0x03, true
}

func connRemote(c net.Conn) string {
	if c != nil && c.RemoteAddr() != nil {
		return c.RemoteAddr().String()
	}
	return "127.0.0.1:0"
}

func (m *Module) logDial(src, outbound, network, host string, port uint16, since time.Time, err error) {
	if err != nil {
		took := time.Since(since).Round(time.Millisecond)
		stdlog.Printf("[Error] proxy/socks5: %s rejected %s:%s:%d [socks5 -> %s] %v (%s)", src, network, host, port, outbound, err, took)
		return
	}
	stdlog.Printf("%s accepted %s:%s:%d [socks5 -> %s]", src, network, host, port, outbound)
}

func (m *Module) handleConnection(clientConn net.Conn, targetAddr string, targetPort uint16) error {
	_, err := m.route(clientConn, targetAddr, targetPort)
	return err
}

type countReader struct {
	r io.Reader
	n int64
}

func (c *countReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

func (c *countReader) SpliceTo(dst net.Conn) (int64, error) {
	if s, ok := c.r.(interface{ SpliceTo(net.Conn) (int64, error) }); ok {
		n, err := s.SpliceTo(dst)
		c.n += n
		return n, err
	}
	return buf.Copy(buf.NewReader(c), buf.NewWriter(dst))
}

func (m *Module) route(clientConn net.Conn, targetAddr string, targetPort uint16) (string, error) {
	defer func() {
		if r := recover(); r != nil {
			stdlog.Printf("[Error] proxy/socks5: PANIC in handleConnection: %v\n%s", r, debug.Stack())
		}
	}()

	if m.config.BlockTorrents && isTorrentPort(targetPort) {
		stdlog.Printf("%s rejected tcp:%s:%d [socks5 -> block] torrent port", connRemote(clientConn), targetAddr, targetPort)
		return "", nil
	}
	if m.config.BlockFunc != nil && m.config.BlockFunc(targetAddr, targetPort) {
		stdlog.Printf("%s rejected tcp:%s:%d [socks5 -> block] rule", connRemote(clientConn), targetAddr, targetPort)
		return "", nil
	}

	if direct, dialIP := m.bypassRoute(targetAddr, targetPort); direct {
		return "", m.dialDirect(clientConn, dialIP, targetAddr, targetPort)
	}

	m.mu.RLock()
	tunnel := m.tunnel
	m.mu.RUnlock()

	if tunnel == nil || !tunnel.IsConnected() {
		deadline := time.NewTimer(tunnelWait)
		defer deadline.Stop()
		for tunnel == nil || !tunnel.IsConnected() {
			wait := m.tunnelSignal()
			if tunnel != nil {
				wait = tunnel.Ready()
			}
			if wait == nil {
				c := make(chan struct{})
				time.AfterFunc(tunnelRetryWait, func() { close(c) })
				wait = c
			}
			select {
			case <-deadline.C:
				stdlog.Printf("[Error] proxy/socks5: %s rejected tcp:%s:%d [socks5 -> proxy] tunnel not ready", connRemote(clientConn), targetAddr, targetPort)
				return "", fmt.Errorf("tunnel not ready")
			case <-wait:
			}
			m.mu.RLock()
			tunnel = m.tunnel
			m.mu.RUnlock()
		}
	}

	if tcpConn, ok := clientConn.(*net.TCPConn); ok {
		tcpConn.SetNoDelay(true)
	}

	ctx, cancel := context.WithTimeout(context.Background(), streamDialTimeout)
	defer cancel()

	proto := byte(0x06)
	var replay []byte
	if targetPort == 443 && protocol.SpliceEnabled() {
		hello, isTLS, ok := sniffTLSHello(clientConn)
		if !ok {
			return "", nil
		}
		replay = hello
		if isTLS {
			proto |= protocol.SpliceProtoBit
		}
	} else if torrentTagEnabled() && targetPort != 80 && targetPort != 443 {
		replay = sniffPrefix(clientConn, btHandshakeLen, torrentSniffWait)
		if isBitTorrent(replay) {
			proto |= protocol.TorrentProtoBit
		}
	}

	dialStarted := time.Now()
	stream, err := tunnel.OpenStream(ctx, proto, targetAddr, targetPort)
	m.logDial(connRemote(clientConn), "proxy", "tcp", targetAddr, targetPort, dialStarted, err)
	if err != nil {
		return "", fmt.Errorf("relay connect: %w", err)
	}
	defer stream.Close()

	clientConn = protocol.WrapLiveMimicConn(clientConn, targetAddr, targetPort)

	var src io.Reader = clientConn
	if len(replay) > 0 {
		src = io.MultiReader(bytes.NewReader(replay), clientConn)
	}
	if targetPort == 443 && CollectHook != nil {
		src = &collectPeekReader{Reader: src}
	}

	spliced := proto&protocol.SpliceProtoBit != 0
	counter := &countReader{r: stream}
	var down io.Reader
	if spliced {
		down = counter
	}

	buf.Relay(clientConn, stream, src, down)

	if spliced {
		protocol.MessageSpliceResult(counter.n > 0)
	}

	return "", nil
}

func fakeIP(ip net.IP) bool {
	v4 := ip.To4()
	return v4 != nil && v4[0] == 198 && (v4[1] == 18 || v4[1] == 19)
}

const directResolveTTL = 60 * time.Second

const maxResolveEntries = 4096

type resolveEntry struct {
	ip  net.IP
	exp time.Time
}

type resolveCache struct {
	mu  sync.RWMutex
	m   map[string]resolveEntry
	ttl time.Duration
}

func newResolveCache(ttl time.Duration) *resolveCache {
	return &resolveCache{m: make(map[string]resolveEntry), ttl: ttl}
}

func (c *resolveCache) get(host string) (net.IP, bool) {
	c.mu.RLock()
	e, ok := c.m[host]
	c.mu.RUnlock()
	if !ok || time.Now().After(e.exp) {
		return nil, false
	}
	return e.ip, true
}

func (c *resolveCache) put(host string, ip net.IP) {
	c.mu.Lock()
	if len(c.m) >= maxResolveEntries {
		c.m = make(map[string]resolveEntry)
	}
	c.m[host] = resolveEntry{ip: ip, exp: time.Now().Add(c.ttl)}
	c.mu.Unlock()
}

func (m *Module) directIP(ctx context.Context, host string) net.IP {
	if lit := net.ParseIP(host); lit != nil {
		return lit
	}
	if ip, ok := m.resolve.get(host); ok {
		return ip
	}
	ip := m.resolveDirect(ctx, host)
	if ip != nil && fakeIP(ip) && m.config.RealResolver != nil {
		if ips, err := m.config.RealResolver(ctx, host); err == nil && len(ips) > 0 {
			ip = ips[0]
		}
	}
	if ip != nil && !fakeIP(ip) {
		m.resolve.put(host, ip)
	}
	return ip
}

func (m *Module) resolveDirect(ctx context.Context, host string) net.IP {
	if m.config.BypassResolver != nil {
		if ips, err := m.config.BypassResolver.LookupIPAddr(ctx, host); err == nil && len(ips) > 0 {
			return ips[0].IP
		}
	}
	return nil
}

const directIdleTimeout = 120 * time.Second

type readerFunc func(p []byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func relayWithIdle(a, b net.Conn, idle time.Duration) {
	relayWithIdleReaders(a, b, a, b, idle)
}

func relayWithIdleReaders(a, b net.Conn, aSrc, bSrc io.Reader, idle time.Duration) {
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	track := func(r io.Reader) io.Reader {
		return readerFunc(func(p []byte) (int, error) {
			n, err := r.Read(p)
			if n > 0 {
				last.Store(time.Now().UnixNano())
			}
			return n, err
		})
	}

	stop := make(chan struct{})
	go func() {
		t := time.NewTicker(idle / 4)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				if time.Since(time.Unix(0, last.Load())) >= idle {
					a.Close()
					b.Close()
					return
				}
			}
		}
	}()

	buf.Relay(a, b, track(aSrc), track(bSrc))
	close(stop)
}

func (m *Module) bypassRoute(host string, port uint16) (direct bool, dialIP net.IP) {
	bypass, byCountry := false, false
	switch {
	case m.config.BypassDecision != nil:
		bypass, byCountry = m.config.BypassDecision(host, port)
	case m.config.BypassFunc != nil:
		bypass = m.config.BypassFunc(host, port)
	}
	if !bypass {
		return false, nil
	}
	ip := m.directIP(context.Background(), host)
	if ip == nil || fakeIP(ip) {
		return false, nil
	}
	if byCountry && m.config.BypassAddrDirect != nil && !m.config.BypassAddrDirect(ip) {
		return false, nil
	}
	return true, ip
}

func (m *Module) dialDirect(clientConn net.Conn, ip net.IP, host string, port uint16) error {
	ctx := context.Background()
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
	d := net.Dialer{Timeout: 10 * time.Second}
	started := time.Now()
	upstream, err := d.DialContext(ctx, "tcp", addr)
	m.logDial(connRemote(clientConn), "direct", "tcp", host, port, started, err)
	if err != nil {
		return fmt.Errorf("direct dial %s: %w", addr, err)
	}
	defer upstream.Close()
	clientConn = protocol.WrapLiveMimicConn(clientConn, host, port)
	var aSrc io.Reader = clientConn
	if port == 443 && CollectHook != nil {
		aSrc = &collectPeekReader{Reader: aSrc}
	}
	relayWithIdleReaders(clientConn, upstream, aSrc, upstream, directIdleTimeout)
	return nil
}

type targetKey struct {
	host string
	port uint16
}

func (k targetKey) String() string { return fmt.Sprintf("%s:%d", k.host, k.port) }

var udpFramePool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, 2048)
		return &b
	},
}

const (
	udpUnansweredSends   = 16
	udpMissedReplies     = 25
	udpReplyGapSmoothing = 8
	udpSilenceFloor      = 500 * time.Millisecond
	udpBatchBytes        = 1200
)

type udpStream struct {
	net.Conn
	lastReply  atomic.Int64
	replyGap   atomic.Int64
	unanswered atomic.Int64
	movedAt    atomic.Int64
	lateReply  atomic.Bool

	hold     time.Duration
	batchMu  sync.Mutex
	batch    []byte
	batchErr error
	flush    *time.Timer
}

func (s *udpStream) send(frame []byte) error {
	if s.hold <= 0 {
		_, err := s.Write(frame)
		return err
	}
	s.batchMu.Lock()
	defer s.batchMu.Unlock()
	if err := s.batchErr; err != nil {
		return err
	}
	s.batch = append(s.batch, frame...)
	if len(s.batch) >= udpBatchBytes {
		return s.flushLocked()
	}
	if s.flush == nil {
		s.flush = time.AfterFunc(time.Duration(mrand.Int63n(int64(s.hold))+1), s.flushDue)
	}
	return nil
}

func (s *udpStream) Close() error {
	s.batchMu.Lock()
	if s.flush != nil {
		s.flush.Stop()
		s.flush = nil
	}
	s.batch = nil
	s.batchErr = net.ErrClosed
	s.batchMu.Unlock()
	if s.Conn != nil {
		return s.Conn.Close()
	}
	return nil
}

func (s *udpStream) flushDue() {
	s.batchMu.Lock()
	defer s.batchMu.Unlock()
	if s.batchErr != nil {
		return
	}
	s.batchErr = s.flushLocked()
}

func (s *udpStream) flushLocked() error {
	if s.flush != nil {
		s.flush.Stop()
		s.flush = nil
	}
	if len(s.batch) == 0 {
		return nil
	}
	_, err := s.Write(s.batch)
	s.batch = s.batch[:0]
	return err
}

func (s *udpStream) replied() {
	now := time.Now().UnixNano()
	if last := s.lastReply.Swap(now); last != 0 {
		gap := now - last
		if avg := s.replyGap.Load(); avg != 0 {
			gap = avg + (gap-avg)/udpReplyGapSmoothing
		}
		s.replyGap.Store(gap)
	}
	s.unanswered.Store(0)
	if s.movedAt.Load() != 0 {
		s.lateReply.Store(true)
	}
}

func (s *udpStream) silence() time.Duration {
	wait := time.Duration(s.replyGap.Load()) * udpMissedReplies
	return min(max(wait, udpSilenceFloor), protocol.StreamStallSilence)
}

func (s *udpStream) sent() bool {
	last := s.lastReply.Load()
	if last == 0 {
		return false
	}
	return s.unanswered.Add(1) >= udpUnansweredSends && time.Since(time.Unix(0, last)) >= s.silence()
}

type udpRelay struct {
	module     *Module
	udpConn    *net.UDPConn
	clientAddr *net.UDPAddr
	ctx        context.Context
	cancel     context.CancelFunc

	mu        sync.RWMutex
	closed    bool
	streams   map[targetKey]*udpStream
	dialing   map[targetKey]bool
	movedOff  map[targetKey]net.Conn
	rtTargets map[targetKey]func()
	lane      *quic.DatagramClient
	pending map[targetKey][][]byte
}

func (r *udpRelay) closeAll() {
	r.cancel()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.closed = true
	for _, s := range r.streams {
		s.Close()
	}
	for k, c := range r.movedOff {
		if c != nil {
			c.Close()
		}
		delete(r.movedOff, k)
	}
	for _, unregister := range r.rtTargets {
		unregister()
	}
}

func (r *udpRelay) switchLane(t TunnelManager, host string) {
	if t == nil {
		return
	}
	lane, _ := t.DatagramClient(host)
	if lane == r.lane {
		return
	}
	for key, unregister := range r.rtTargets {
		unregister()
		delete(r.rtTargets, key)
	}
	r.lane = lane
}

func (r *udpRelay) dialTarget(t TunnelManager, key targetKey, host string, port uint16, movedOff net.Conn, packet []byte) {
	dialStarted := time.Now()
	ctx, cancel := context.WithTimeout(protocol.WithMovedOff(r.ctx, movedOff), streamDialTimeout)
	conn, err := t.OpenStream(ctx, 0x11, host, port)
	cancel()
	src := "127.0.0.1:0"
	if r.clientAddr != nil {
		src = r.clientAddr.String()
	}
	if err != nil {
		r.mu.Lock()
		delete(r.pending, key)
		delete(r.dialing, key)
		r.mu.Unlock()
		if r.ctx.Err() == nil {
			r.module.logDial(src, "proxy", "udp", host, port, dialStarted, err)
		}
		return
	}
	r.module.logDial(src, "proxy", "udp", host, port, dialStarted, nil)

	stream := &udpStream{Conn: conn}
	if cfg := r.module.config; cfg.UDPHoldAlways {
		stream.hold = cfg.UDPHold
	}

	r.mu.Lock()
	delete(r.dialing, key)
	queued := r.pending[key]
	delete(r.pending, key)
	if r.closed {
		r.mu.Unlock()
		conn.Close()
		return
	}
	if existing, ok := r.streams[key]; ok {
		r.mu.Unlock()
		conn.Close()
		r.sendStream(key, existing, packet)
		for _, q := range queued {
			r.sendStream(key, existing, q)
		}
		return
	}
	r.streams[key] = stream
	r.mu.Unlock()

	go pumpUDPStreamReplies(stream, r.udpConn, r.clientAddr, host, port, func() {
		r.retireStream(key, stream)
	})
	r.sendStream(key, stream, packet)
	for _, q := range queued {
			r.sendStream(key, stream, q)
		}
}

func (r *udpRelay) moveStream(key targetKey, stream *udpStream) {
	stdlog.Printf("[SOCKS5-UDP] %s: no reply for %s over %d datagrams (replies came every %s), moving the flow to a new connection",
		key, stream.silence(), stream.unanswered.Load(), time.Duration(stream.replyGap.Load()).Round(time.Millisecond))
	stream.movedAt.Store(time.Now().UnixNano())
	r.mu.Lock()
	if r.streams[key] == stream {
		delete(r.streams, key)
		r.movedOff[key] = stream.Conn
	}
	r.mu.Unlock()
	r.module.frozenUDP.Store(key, struct{}{})
	if err := stream.SetReadDeadline(time.Now().Add(protocol.StreamStallSilence)); err != nil {
		r.retireStream(key, stream)
	}
}

func (r *udpRelay) retireStream(key targetKey, stream *udpStream) {
	if moved := stream.movedAt.Load(); moved != 0 {
		silent := time.Since(time.Unix(0, moved)).Round(time.Millisecond)
		switch {
		case stream.lateReply.Load():
			r.module.frozenUDP.Delete(key)
			stdlog.Printf("[SOCKS5-UDP] %s: replies came back on the old connection after the move, so it was a hiccup, not a freeze", key)
		case protocol.NoteUnanswered(stream.Conn):
			stdlog.Printf("[SOCKS5-UDP] %s: the old connection stayed silent %s after the move, reported as frozen", key, silent)
		default:
			stdlog.Printf("[SOCKS5-UDP] %s: the old connection stayed silent %s after the move, but has no liveness watcher to report it to", key, silent)
		}
	}
	r.dropStream(key, stream)
}

func (r *udpRelay) dropStream(key targetKey, stream *udpStream) {
	r.mu.Lock()
	if r.streams[key] == stream {
		delete(r.streams, key)
	}
	r.mu.Unlock()
	stream.Close()
}

func (r *udpRelay) forward(host string, port uint16, payload []byte) {
	key := targetKey{host: host, port: port}

	r.module.mu.RLock()
	t := r.module.tunnel
	r.module.mu.RUnlock()

	r.mu.RLock()
	stream, viaStream := r.streams[key]
	_, viaRT := r.rtTargets[key]
	lane := r.lane
	r.mu.RUnlock()

	sameLane := true
	if t != nil {
		current, _ := t.DatagramClient(host)
		sameLane = current == lane
	}

	if sameLane {
		if viaStream {
			r.sendStream(key, stream, payload)
			return
		}
		if viaRT {
			r.sendDatagram(lane, key, host, port, payload)
			return
		}
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.switchLane(t, host)
	if stream, ok := r.streams[key]; ok {
		r.mu.Unlock()
		r.sendStream(key, stream, payload)
		return
	}
	if _, ok := r.rtTargets[key]; ok {
		lane = r.lane
		r.mu.Unlock()
		r.sendDatagram(lane, key, host, port, payload)
		return
	}
	if t == nil || !t.IsConnected() {
		r.mu.Unlock()
		return
	}
	if r.lane != nil {
		ch, unregister := r.lane.RegisterTarget(host, port)
		r.rtTargets[key] = unregister
		lane = r.lane
		r.mu.Unlock()
		go pumpRTDatagramReplies(ch, r.udpConn, r.clientAddr, host, port)
		r.sendDatagram(lane, key, host, port, payload)
		return
	}
	if r.dialing[key] {
		if len(r.pending[key]) < 32 {
			r.pending[key] = append(r.pending[key], append([]byte(nil), payload...))
}
		r.mu.Unlock()
		return
	}
	r.dialing[key] = true
	movedOff := r.movedOff[key]
	delete(r.movedOff, key)
	r.mu.Unlock()

	packet := append([]byte(nil), payload...)
	go r.dialTarget(t, key, host, port, movedOff, packet)
}

func (r *udpRelay) sendDatagram(lane *quic.DatagramClient, key targetKey, host string, port uint16, payload []byte) {
	if lane == nil {
		return
	}
	if err := lane.SendUDP(host, port, payload); err != nil {
		stdlog.Printf("[SOCKS5-UDP] rt datagram send %s: %v", key, err)
	}
}

func (r *udpRelay) sendStream(key targetKey, stream *udpStream, payload []byte) {
	bp := udpFramePool.Get().(*[]byte)
	frame := (*bp)[:0]
	frame = append(frame, byte(len(payload)>>8), byte(len(payload)))
	frame = append(frame, payload...)
	err := stream.send(frame)
	*bp = frame
	udpFramePool.Put(bp)
	if err != nil {
		r.dropStream(key, stream)
		return
	}
}

func (m *Module) handleUDPRelay(udpConn *net.UDPConn, tcpConn net.Conn) {
	defer udpConn.Close()
	defer tcpConn.Close()

	ctx, cancel := context.WithCancel(context.Background())
	r := &udpRelay{
		module:    m,
		udpConn:   udpConn,
		ctx:       ctx,
		cancel:    cancel,
		streams:   make(map[targetKey]*udpStream),
		dialing:   make(map[targetKey]bool),
		movedOff:  make(map[targetKey]net.Conn),
		rtTargets: make(map[targetKey]func()),
		pending: make(map[targetKey][][]byte),
	}
	defer r.closeAll()

	go func() {
		oneByte := make([]byte, 1)
		for {
			if _, err := tcpConn.Read(oneByte); err != nil {
				udpConn.Close()
				return
			}
		}
	}()

	buf := make([]byte, 65535)
	for {
		n, addr, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if r.clientAddr == nil {
			r.clientAddr = addr
		}
		if n < 4 || buf[2] != 0 {
			continue
		}
		dstHost, dstPort, payload, err := parseUDPHeader(buf[:n])
		if err != nil {
			stdlog.Printf("[SOCKS5-UDP] bad header: %v", err)
			continue
		}
		r.forward(dstHost, dstPort, payload)
	}
}
func pumpRTDatagramReplies(ch <-chan []byte, udpConn *net.UDPConn, clientAddr *net.UDPAddr, dstHost string, dstPort uint16) {
	hdr := replyHeader(dstHost, dstPort)
	for respPayload := range ch {
		if clientAddr != nil {
			sendUDPReply(udpConn, clientAddr, hdr, respPayload)
		}
	}
}

func pumpUDPStreamReplies(stream *udpStream, udpConn *net.UDPConn, clientAddr *net.UDPAddr, dstHost string, dstPort uint16, cleanup func()) {
	defer cleanup()
	defer func() {
		if r := recover(); r != nil {
			stdlog.Printf("[Error] proxy/socks5: PANIC in UDP stream reader: %v\n%s", r, debug.Stack())
		}
	}()

	replyHdr := replyHeader(dstHost, dstPort)
	sizeBuf := make([]byte, 2)
	respBuf := make([]byte, 2048)
	for {
		if _, err := io.ReadFull(stream, sizeBuf); err != nil {
			return
		}
		sz := int(binary.BigEndian.Uint16(sizeBuf))
		if sz == 0 {
			return
		}
		if sz > len(respBuf) {
			respBuf = make([]byte, sz)
		}
		if _, err := io.ReadFull(stream, respBuf[:sz]); err != nil {
			return
		}
		stream.replied()
		if clientAddr != nil {
			sendUDPReply(udpConn, clientAddr, replyHdr, respBuf[:sz])
		}
	}
}

func sendUDPReply(udpConn *net.UDPConn, clientAddr *net.UDPAddr, hdr, payload []byte) {
	bp := udpFramePool.Get().(*[]byte)
	reply := (*bp)[:0]
	reply = append(reply, hdr...)
	reply = append(reply, payload...)
	udpConn.WriteToUDP(reply, clientAddr)
	*bp = reply
	udpFramePool.Put(bp)
}

func parseUDPHeader(data []byte) (host string, port uint16, payload []byte, err error) {
	if len(data) < 4 {
		return "", 0, nil, fmt.Errorf("packet too short (%d bytes)", len(data))
	}
	atyp := data[3]
	var offset int
	switch atyp {
	case 0x01:
		if len(data) < 10 {
			return "", 0, nil, fmt.Errorf("IPv4 packet too short")
		}
		host = net.IP(data[4:8]).String()
		port = binary.BigEndian.Uint16(data[8:10])
		offset = 10
	case 0x04:
		if len(data) < 22 {
			return "", 0, nil, fmt.Errorf("IPv6 packet too short")
		}
		host = net.IP(data[4:20]).String()
		port = binary.BigEndian.Uint16(data[20:22])
		offset = 22
	case 0x03:
		if len(data) < 5 {
			return "", 0, nil, fmt.Errorf("domain packet too short")
		}
		dl := int(data[4])
		if len(data) < 5+dl+2 {
			return "", 0, nil, fmt.Errorf("domain packet too short")
		}
		host = string(data[5 : 5+dl])
		port = binary.BigEndian.Uint16(data[5+dl : 5+dl+2])
		offset = 5 + dl + 2
	default:
		return "", 0, nil, fmt.Errorf("unsupported ATYP 0x%02x", atyp)
	}
	return host, port, data[offset:], nil
}

func replyHeader(host string, port uint16) []byte {
	var hdr []byte
	ip := net.ParseIP(host)
	if ip4 := ip.To4(); ip4 != nil {
		hdr = make([]byte, 10)
		hdr[3] = 0x01
		copy(hdr[4:8], ip4)
		binary.BigEndian.PutUint16(hdr[8:10], port)
	} else if ip6 := ip.To16(); ip6 != nil {
		hdr = make([]byte, 22)
		hdr[3] = 0x04
		copy(hdr[4:20], ip6)
		binary.BigEndian.PutUint16(hdr[20:22], port)
	} else {
		hdr = make([]byte, 5+len(host)+2)
		hdr[3] = 0x03
		hdr[4] = byte(len(host))
		copy(hdr[5:], host)
		binary.BigEndian.PutUint16(hdr[5+len(host):], port)
	}
	return hdr
}
