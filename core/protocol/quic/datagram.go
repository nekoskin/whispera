package quic

import (
	"context"
	"encoding/binary"
	"net"
	"runtime/debug"
	"strconv"
	"sync"
	"time"

	quicgo "github.com/quic-go/quic-go"
)

const (
	fecK                 = 10
	fecM                 = 4
	datagramMaxProtected = 1100
	fecSweepEvery        = 10 * time.Millisecond
	udpTargetIdle        = 2 * time.Minute
	targetDialTimeout    = 5 * time.Second
)

var fecBlockWait = 30 * time.Millisecond

const (
	markerFEC byte = 0xFF
	markerRaw byte = 0xFE
)

// addrLen is an upper bound on the encoded address: type, length, the host
// itself and the port. An IP needs less, a name exactly this.
func addrLen(host string) int { return 2 + len(host) + 2 }

func encodeAddr(host string, port uint16) []byte {
	return appendAddr(nil, host, port)
}

// appendAddr writes into a caller-owned buffer to avoid a per-datagram alloc.
func appendAddr(b []byte, host string, port uint16) []byte {
	if ip := parseIPFast(host); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			b = append(b, 0x01)
			b = append(b, ip4...)
		} else {
			b = append(b, 0x04)
			b = append(b, ip.To16()...)
		}
	} else {
		b = append(b, 0x03, byte(len(host)))
		b = append(b, []byte(host)...)
	}
	return binary.BigEndian.AppendUint16(b, port)
}

// parseIPFast keeps net.ParseIP away from host names: on anything that is not
// an address it builds an error value that is thrown away at once.
func parseIPFast(host string) net.IP {
	digits, colon := false, false
	for i := 0; i < len(host); i++ {
		switch c := host[i]; {
		case c == ':':
			colon = true
		case c == '.':
		case c >= '0' && c <= '9':
			digits = true
		case (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'):
			if !colon {
				return nil
			}
		default:
			return nil
		}
	}
	if !digits && !colon {
		return nil
	}
	return net.ParseIP(host)
}

func decodeAddr(b []byte) (host string, port uint16, rest []byte, ok bool) {
	if len(b) < 1 {
		return "", 0, nil, false
	}
	switch b[0] {
	case 0x01:
		if len(b) < 7 {
			return "", 0, nil, false
		}
		return net.IP(b[1:5]).String(), binary.BigEndian.Uint16(b[5:7]), b[7:], true
	case 0x04:
		if len(b) < 19 {
			return "", 0, nil, false
		}
		return net.IP(b[1:17]).String(), binary.BigEndian.Uint16(b[17:19]), b[19:], true
	case 0x03:
		if len(b) < 2 {
			return "", 0, nil, false
		}
		l := int(b[1])
		// A zero-length name used to pass as a valid address. Downstream that
		// becomes a target keyed on "", a registered reply pump and a dial to
		// nowhere -- all from one crafted datagram.
		if l == 0 || len(b) < 2+l+2 {
			return "", 0, nil, false
		}
		return string(b[2 : 2+l]), binary.BigEndian.Uint16(b[2+l : 4+l]), b[4+l:], true
	default:
		return "", 0, nil, false
	}
}

type fecSender struct {
	mu         sync.Mutex
	enc        *FECEncoder
	blockStart uint32
	cnt        int
	lastAt     time.Time
}

func newRTFECSender() *fecSender {
	return &fecSender{enc: NewFECEncoder(fecK, fecM)}
}

func (s *fecSender) flushLocked() [][]byte {
	if s.cnt == 0 {
		return nil
	}
	var pkts [][]byte
	for s.cnt < fecK {
		seq := s.blockStart + uint32(s.cnt)
		pkts = append(pkts, s.enc.EncodeFEC(nil, seq, 0))
		s.cnt++
	}
	parityBase := s.blockStart + uint32(fecK)
	pkts = append(pkts, s.enc.GetParityPackets(parityBase, 0)...)
	s.blockStart += uint32(fecK + fecM)
	s.cnt = 0
	return pkts
}

func (s *fecSender) encode(payload []byte) [][]byte {
	if len(payload) > datagramMaxProtected || s.enc == nil {
		return [][]byte{append([]byte{markerRaw}, payload...)}
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	var pkts [][]byte
	if s.cnt > 0 && time.Since(s.lastAt) >= fecBlockWait {
		pkts = s.flushLocked()
	}
	s.lastAt = time.Now()

	seq := s.blockStart + uint32(s.cnt)
	pkts = append(pkts, s.enc.EncodeFEC(payload, seq, 0))
	s.cnt++
	if s.cnt == fecK {
		parityBase := s.blockStart + uint32(fecK)
		pkts = append(pkts, s.enc.GetParityPackets(parityBase, 0)...)
		s.blockStart += uint32(fecK + fecM)
		s.cnt = 0
	}
	return pkts
}

type fecReceiver struct {
	mu       sync.Mutex
	dec      *FECDecoder
	received map[uint32][]byte
	firstAt  map[uint32]time.Time
	pending  chan struct{}
}

func newRTFECReceiver() *fecReceiver {
	return &fecReceiver{
		dec:      NewFECDecoder(fecK, fecM),
		received: make(map[uint32][]byte),
		firstAt:  make(map[uint32]time.Time),
		pending:  make(chan struct{}, 1),
	}
}

func (r *fecReceiver) ingest(packet []byte) {
	if len(packet) < 9 || packet[0] != markerFEC {
		return
	}
	seq := binary.BigEndian.Uint32(packet[1:5])
	blockSize := uint32(fecK + fecM)
	blockStart := (seq / blockSize) * blockSize
	posInBlock := seq - blockStart

	r.mu.Lock()
	fresh := false
	if _, ok := r.firstAt[blockStart]; !ok {
		r.firstAt[blockStart] = time.Now()
		fresh = true
	}
	if posInBlock < uint32(fecK) {
		dataLen := binary.BigEndian.Uint16(packet[7:9])
		if int(dataLen)+9 <= len(packet) {
			r.received[seq] = append([]byte{}, packet[9:9+int(dataLen)]...)
		}
	}
	r.mu.Unlock()

	if fresh {
		select {
		case r.pending <- struct{}{}:
		default:
		}
	}

	r.dec.DecodeFEC(packet, seq)
}

func (r *fecReceiver) sweep(deliver func([]byte)) bool {
	var due []uint32

	r.mu.Lock()
	now := time.Now()
	for bs, t := range r.firstAt {
		have := 0
		for i := uint32(0); i < uint32(fecK); i++ {
			if _, ok := r.received[bs+i]; ok {
				have++
			}
		}
		if have == fecK || now.Sub(t) >= fecBlockWait {
			due = append(due, bs)
		}
	}
	for _, bs := range due {
		delete(r.firstAt, bs)
	}
	left := len(r.firstAt) > 0
	r.mu.Unlock()

	for _, bs := range due {
		r.deliverBlock(bs, deliver)
	}
	return left
}

func (r *fecReceiver) deliverBlock(blockStart uint32, deliver func([]byte)) {
	r.mu.Lock()
	missing := false
	for i := uint32(0); i < uint32(fecK); i++ {
		if _, ok := r.received[blockStart+i]; !ok {
			missing = true
			break
		}
	}
	r.mu.Unlock()

	if missing {
		recovered := r.dec.Reconstruct(blockStart, fecK, fecM)
		r.mu.Lock()
		ri := 0
		for i := uint32(0); i < uint32(fecK); i++ {
			if _, ok := r.received[blockStart+i]; !ok && ri < len(recovered) {
				r.received[blockStart+i] = recovered[ri]
				ri++
			}
		}
		r.mu.Unlock()
	}

	r.mu.Lock()
	payloads := make([][]byte, 0, fecK)
	for i := uint32(0); i < uint32(fecK); i++ {
		if p, ok := r.received[blockStart+i]; ok && len(p) > 0 {
			payloads = append(payloads, p)
		}
		delete(r.received, blockStart+i)
	}
	for i := uint32(fecK); i < uint32(fecK+fecM); i++ {
		delete(r.received, blockStart+i)
	}
	r.mu.Unlock()

	r.dec.Forget(blockStart, fecK, fecM)

	for _, p := range payloads {
		deliver(p)
	}
}

func processIncoming(packet []byte, recv *fecReceiver, deliver func([]byte)) {
	if len(packet) == 0 {
		return
	}
	switch packet[0] {
	case markerRaw:
		deliver(append([]byte{}, packet[1:]...))
	case markerFEC:
		recv.ingest(packet)
	}
}

type DatagramClient struct {
	conn     *quicgo.Conn
	sender   *fecSender
	receiver *fecReceiver
	cancel   context.CancelFunc

	mu      sync.Mutex
	closed  bool
	targets map[string]map[chan []byte]struct{}
}

func NewDatagramClient(conn *quicgo.Conn) *DatagramClient {
	ctx, cancel := context.WithCancel(context.Background())
	c := &DatagramClient{
		conn:     conn,
		sender:   newRTFECSender(),
		receiver: newRTFECReceiver(),
		cancel:   cancel,
		targets:  make(map[string]map[chan []byte]struct{}),
	}
	go c.receiveLoop(ctx)
	go c.sweepLoop(ctx)
	return c
}

func (c *DatagramClient) deliver(payload []byte) {
	host, port, data, ok := decodeAddr(payload)
	if !ok {
		return
	}
	key := net.JoinHostPort(host, strconv.Itoa(int(port)))
	c.mu.Lock()
	for ch := range c.targets[key] {
		select {
		case ch <- data:
		default:
			traceLog.Warnw("datagram client channel full", "target", key)
		}
	}
	c.mu.Unlock()
}

func (c *DatagramClient) receiveLoop(ctx context.Context) {
	for {
		data, err := c.conn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		processIncoming(data, c.receiver, c.deliver)
	}
}

func (c *DatagramClient) sweepLoop(ctx context.Context) {
	t := time.NewTimer(fecSweepEvery)
	defer t.Stop()
	if !t.Stop() {
		<-t.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.receiver.pending:
		}
		for {
			t.Reset(fecSweepEvery)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			if !c.receiver.sweep(c.deliver) {
				break
			}
		}
	}
}

func (c *DatagramClient) SendUDP(host string, port uint16, payload []byte) error {
	full := make([]byte, 0, addrLen(host)+len(payload))
	full = appendAddr(full, host, port)
	full = append(full, payload...)

	for _, pkt := range c.sender.encode(full) {
		if err := c.conn.SendDatagram(pkt); err != nil {
			return err
		}
	}
	return nil
}

func (c *DatagramClient) RegisterTarget(host string, port uint16) (<-chan []byte, func()) {
	key := net.JoinHostPort(host, strconv.Itoa(int(port)))
	ch := make(chan []byte, 64)
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		close(ch)
		return ch, func() {}
	}
	subs := c.targets[key]
	if subs == nil {
		subs = make(map[chan []byte]struct{})
		c.targets[key] = subs
	}
	subs[ch] = struct{}{}
	c.mu.Unlock()
	var once sync.Once
	unregister := func() {
		once.Do(func() {
			c.mu.Lock()
			if subs := c.targets[key]; subs != nil {
				if _, ok := subs[ch]; ok {
					delete(subs, ch)
					if len(subs) == 0 {
						delete(c.targets, key)
					}
					close(ch)
				}
			}
			c.mu.Unlock()
		})
	}
	return ch, unregister
}

func (c *DatagramClient) Close() {
	c.mu.Lock()
	if !c.closed {
		c.closed = true
		for key, subs := range c.targets {
			for ch := range subs {
				close(ch)
			}
			delete(c.targets, key)
		}
	}
	c.mu.Unlock()
	c.cancel()
}

type serverSession struct {
	conn     *quicgo.Conn
	dialer   *net.Dialer
	sender   *fecSender
	receiver *fecReceiver
	cancel   context.CancelFunc

	mu      sync.Mutex
	targets map[string]net.Conn
}

func newServerSession(conn *quicgo.Conn, dialer *net.Dialer) *serverSession {
	ctx, cancel := context.WithCancel(context.Background())
	s := &serverSession{
		conn:     conn,
		dialer:   dialer,
		sender:   newRTFECSender(),
		receiver: newRTFECReceiver(),
		cancel:   cancel,
		targets:  make(map[string]net.Conn),
	}
	go s.receiveLoop(ctx)
	go s.sweepLoop(ctx)
	return s
}

func (s *serverSession) receiveLoop(ctx context.Context) {
	for {
		data, err := s.conn.ReceiveDatagram(ctx)
		if err != nil {
			return
		}
		processIncoming(data, s.receiver, s.handlePayload)
	}
}

func (s *serverSession) sweepLoop(ctx context.Context) {
	t := time.NewTimer(fecSweepEvery)
	defer t.Stop()
	if !t.Stop() {
		<-t.C
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.receiver.pending:
		}
		for {
			t.Reset(fecSweepEvery)
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			if !s.receiver.sweep(s.handlePayload) {
				break
			}
		}
	}
}

func (s *serverSession) handlePayload(payload []byte) {
	host, port, udpPayload, ok := decodeAddr(payload)
	if !ok {
		return
	}
	key := net.JoinHostPort(host, strconv.Itoa(int(port)))

	s.mu.Lock()
	uc, exists := s.targets[key]
	s.mu.Unlock()

	if !exists {
		// Dialing happens outside the lock: for a name it resolves first, and
		// holding the session lock through that stalls every other datagram on
		// this session — on the lane that exists for latency.
		ctx, cancel := context.WithTimeout(context.Background(), targetDialTimeout)
		fresh, err := s.dialer.DialContext(ctx, "udp", key)
		cancel()
		if err != nil {
			traceLog.Infow("datagram target dial failed", "target", key, "err", err.Error())
			return
		}

		s.mu.Lock()
		if existing, raced := s.targets[key]; raced {
			s.mu.Unlock()
			fresh.Close()
			uc = existing
		} else {
			s.targets[key] = fresh
			s.mu.Unlock()
			uc = fresh
			traceLog.Infow("datagram dialing target", "target", key)
			go s.pumpTargetResponses(fresh, key, host, port)
		}
	}
	_, _ = uc.Write(udpPayload)
}

func (s *serverSession) pumpTargetResponses(uc net.Conn, key, host string, port uint16) {
	defer func() {
		if r := recover(); r != nil {
			traceLog.Errorf("PANIC in quic target pump: %v\n%s", r, debug.Stack())
		}
	}()
	defer func() {
		s.mu.Lock()
		delete(s.targets, key)
		s.mu.Unlock()
		uc.Close()
	}()
	buf := make([]byte, 65535)
	for {
		_ = uc.SetReadDeadline(time.Now().Add(udpTargetIdle))
		n, err := uc.Read(buf)
		if n > 0 {
			payload := append(encodeAddr(host, port), buf[:n]...)
			for _, pkt := range s.sender.encode(payload) {
				if serr := s.conn.SendDatagram(pkt); serr != nil {
					traceLog.Warnw("datagram target send failed", "target", key, "err", serr.Error())
				}
			}
		}
		if err != nil {
			return
		}
	}
}

func (s *serverSession) Close() {
	s.cancel()
	s.mu.Lock()
	for _, uc := range s.targets {
		uc.Close()
	}
	s.mu.Unlock()
}

type connCtxKey struct{}

var ConnContextKey = connCtxKey{}

var (
	sessionsMu sync.Mutex
	sessions   = make(map[string]*serverSession)
)

func RegisterDatagramConn(sessionID []byte, conn *quicgo.Conn, dialer *net.Dialer) {
	if conn == nil || len(sessionID) == 0 {
		return
	}
	if dialer == nil {
		dialer = &net.Dialer{}
	}
	key := string(sessionID)
	sessionsMu.Lock()
	old := sessions[key]
	sess := newServerSession(conn, dialer)
	sessions[key] = sess
	sessionsMu.Unlock()
	if old != nil {
		old.Close()
	}
	traceLog.Infow("datagram session registered", "remote", conn.RemoteAddr().String())

	go func() {
		<-conn.Context().Done()
		sessionsMu.Lock()
		if sessions[key] == sess {
			delete(sessions, key)
		}
		sessionsMu.Unlock()
		sess.Close()
	}()
}
