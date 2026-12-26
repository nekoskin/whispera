package asn_bypass

import (
	"context"
	"encoding/binary"
	"math/rand"
	"net"
	"sync"
	"syscall"
	"time"
)

const defaultFragSize = 40

const defaultMaxHelloRecords = 8

const (
	SplitModeRecord = 0
	SplitModeTCP    = 1
	SplitModeMixed  = 2
)

const (
	SplitPosAuto     = 0
	SplitPosMidSNI   = 1
	SplitPosEarly    = 2
	SplitPosMSSCross = 3
	SplitPosLate     = 4
)

type HelloShape struct {
	SplitMode        int
	SplitPos         int
	Records          int
	PauseMs          int
	CutPoints        []int
	PauseScheduleMs  []int
	FirstChunkBytes  int
	TCPPerChunk      bool
	SplitJitterBytes int        // per-dial random byte jitter around cut offsets (±N bytes)
	PauseJitterMs    int        // per-dial random timing jitter around PauseMs (±N ms)
	VM               *VMProgram // optional BypassVM bytecode program (executes when non-nil)
}

type Config struct {
	EnableTLSFragmentation bool
	TCPSplitOnly           bool
	TLSFragmentSize        int
	FragmentDelayMinMs     int
	FragmentDelayMaxMs     int
	MaxFragments           int
	MaxHelloRecords        int
	Control                func(network, address string, c syscall.RawConn) error
}

type fragmentPlan struct {
	size            int
	maxRecords      int
	cap             int
	delayMin        int
	delayMax        int
	splitMode       int
	splitPos        int
	cutPoints       []int
	pauseSchedule   []int
	firstChunkBytes int
	tcpPerChunk     bool
	splitJitter     int
	pauseJitter     int
	vm              *VMProgram
}

type Dialer struct {
	config *Config
}

func NewDialer(cfg *Config) *Dialer {
	if cfg == nil {
		cfg = &Config{EnableTLSFragmentation: true}
	}
	return &Dialer{config: cfg}
}

type firstWriteFragConn struct {
	net.Conn
	plan fragmentPlan
	done bool
	mu   sync.Mutex
}

func (d *Dialer) Fragmenting() bool { return d.config.EnableTLSFragmentation }

func (d *Dialer) DialTCP(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.DialTCPWithFragments(ctx, network, addr, 0)
}

// DialTCPWithFragments dials with a per-connection hello budget; zero keeps the
// configured default.
func (d *Dialer) DialTCPWithFragments(ctx context.Context, network, addr string, maxRecords int) (net.Conn, error) {
	conn, err := d.dialDirect(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if !d.config.EnableTLSFragmentation {
		return conn, nil
	}
	p := d.plan()
	if maxRecords > 0 {
		p.maxRecords = maxRecords
	}
	return &firstWriteFragConn{Conn: conn, plan: p}, nil
}

func (d *Dialer) DialTCPWithShape(ctx context.Context, network, addr string, records, pauseMs int) (net.Conn, error) {
	conn, err := d.dialDirect(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if !d.config.EnableTLSFragmentation {
		return conn, nil
	}
	p := d.plan()
	if records > 0 {
		p.maxRecords = records
	}
	if pauseMs >= 0 {
		p.delayMin, p.delayMax = pauseMs, pauseMs
	}
	return &firstWriteFragConn{Conn: conn, plan: p}, nil
}

func (d *Dialer) DialTCPWithHelloShape(ctx context.Context, network, addr string, shape HelloShape) (net.Conn, error) {
	conn, err := d.dialDirect(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	if shape.VM == nil && shape.Records == 1 && shape.SplitMode < SplitModeMixed && len(shape.CutPoints) == 0 && shape.FirstChunkBytes == 0 {
		return conn, nil
	}
	p := d.plan()
	p.splitMode = shape.SplitMode
	p.splitPos = shape.SplitPos
	p.cap = 0
	if shape.Records > 0 {
		p.maxRecords = shape.Records
	}
	if shape.PauseMs >= 0 {
		lo := shape.PauseMs - shape.PauseJitterMs
		if lo < 0 {
			lo = 0
		}
		hi := shape.PauseMs + shape.PauseJitterMs
		if hi > 80 {
			hi = 80
		}
		p.delayMin, p.delayMax = lo, hi
	}
	if len(shape.CutPoints) > 0 {
		p.cutPoints = append([]int(nil), shape.CutPoints...)
	}
	if len(shape.PauseScheduleMs) > 0 {
		p.pauseSchedule = append([]int(nil), shape.PauseScheduleMs...)
	}
	p.firstChunkBytes = shape.FirstChunkBytes
	p.tcpPerChunk = shape.TCPPerChunk
	p.splitJitter = shape.SplitJitterBytes
	p.pauseJitter = shape.PauseJitterMs
	if shape.VM != nil {
		p.vm = shape.VM.Clone()
		p.splitMode = SplitModeVM
	}
	return &firstWriteFragConn{Conn: conn, plan: p}, nil
}

func (d *Dialer) plan() fragmentPlan {
	mode := SplitModeRecord
	if d.config.TCPSplitOnly {
		mode = SplitModeTCP
	}
	p := fragmentPlan{
		size:       d.config.TLSFragmentSize,
		maxRecords: d.config.MaxFragments,
		cap:        d.config.MaxHelloRecords,
		delayMin:   d.config.FragmentDelayMinMs,
		delayMax:   d.config.FragmentDelayMaxMs,
		splitMode:  mode,
		splitPos:   SplitPosAuto,
	}
	if p.size <= 0 {
		p.size = defaultFragSize
	}
	if p.maxRecords <= 0 {
		p.maxRecords = 4 + rand.Intn(defaultMaxHelloRecords-3)
	}
	return p
}

func (c *firstWriteFragConn) NetConn() net.Conn { return c.Conn }

func (c *firstWriteFragConn) Write(b []byte) (int, error) {
	c.mu.Lock()
	if c.done {
		c.mu.Unlock()
		return c.Conn.Write(b)
	}
	c.done = true
	var err error
	switch c.plan.splitMode {
	case SplitModeTCP:
		err = writeTCPSplitTLSRecord(c.Conn, b, c.plan)
	case SplitModeMixed:
		err = writeMixedSplitTLSRecord(c.Conn, b, c.plan)
	case SplitModeTinyFirst:
		err = writeTinyFirstTLSRecord(c.Conn, b, c.plan)
	case SplitModeMultiCut:
		err = writeMultiCutTLSRecord(c.Conn, b, c.plan)
	case SplitModeRecordCascade:
		err = writeRecordCascadeTLSRecord(c.Conn, b, c.plan)
	case SplitModeVM:
		if c.plan.vm != nil {
			_, err = c.plan.vm.Execute(c.Conn, b, DefaultCaps())
		} else {
			err = writeFragmentedTLSRecord(c.Conn, b, c.plan)
		}
	default:
		err = writeFragmentedTLSRecord(c.Conn, b, c.plan)
	}
	c.mu.Unlock()
	if err != nil {
		return 0, err
	}
	return len(b), nil
}

func sniSplitOffset(payload []byte) int {
	if len(payload) < 39 || payload[0] != 0x01 {
		return -1
	}
	p := 38
	p += 1 + int(payload[p])
	if p+2 > len(payload) {
		return -1
	}
	p += 2 + int(binary.BigEndian.Uint16(payload[p:]))
	if p+1 > len(payload) {
		return -1
	}
	p += 1 + int(payload[p])
	if p+2 > len(payload) {
		return -1
	}
	end := p + 2 + int(binary.BigEndian.Uint16(payload[p:]))
	p += 2
	if end > len(payload) {
		end = len(payload)
	}
	for p+4 <= end {
		typ := binary.BigEndian.Uint16(payload[p:])
		size := int(binary.BigEndian.Uint16(payload[p+2:]))
		body := p + 4
		if body+size > end {
			return -1
		}
		if typ == 0 {
			if size < 5 {
				return -1
			}
			nameLen := int(binary.BigEndian.Uint16(payload[body+3:]))
			name := body + 5
			if nameLen < 2 || name+nameLen > len(payload) {
				return -1
			}
			return name + nameLen/2
		}
		p = body + size
	}
	return -1
}

func pickFirstSplitChunk(totalLen, sniOffset, splitPos, maxParts, mssThreshold, defaultChunk int) int {
	if totalLen <= 1 {
		return totalLen
	}
	switch splitPos {
	case SplitPosEarly:
		c := 2 + rand.Intn(7)
		if c >= totalLen {
			return 1
		}
		return c
	case SplitPosMidSNI:
		if sniOffset > 0 && sniOffset < totalLen {
			return sniOffset
		}
	case SplitPosMSSCross:
		if totalLen > mssThreshold+20 {
			if sniOffset >= mssThreshold && sniOffset < totalLen {
				return sniOffset
			}
			if sniOffset > 0 && totalLen-sniOffset >= mssThreshold {
				return sniOffset
			}
			maxFirst := totalLen - mssThreshold
			minFirst := min(40, maxFirst)
			return minFirst + rand.Intn(maxFirst-minFirst+1)
		}
		if sniOffset > 0 && sniOffset < totalLen {
			return sniOffset
		}
	case SplitPosLate:
		c := totalLen - (24 + rand.Intn(48))
		if sniOffset > c && sniOffset < totalLen-4 {
			c = sniOffset
		}
		if c < 1 {
			c = totalLen / 2
		}
		if c >= totalLen {
			c = totalLen - 1
		}
		return c
	default:
		if maxParts == 2 && totalLen > mssThreshold+40 {
			if sniOffset >= mssThreshold && sniOffset < totalLen {
				return sniOffset
			}
			if sniOffset > 0 && totalLen-sniOffset >= mssThreshold {
				return sniOffset
			}
			maxFirst := totalLen - mssThreshold
			minFirst := min(40, maxFirst)
			return minFirst + rand.Intn(maxFirst-minFirst+1)
		}
	}
	return defaultChunk
}

func buildTLSRecord(contentType, majorVer, minorVer byte, body []byte) []byte {
	record := make([]byte, 5+len(body))
	record[0] = contentType
	record[1] = majorVer
	record[2] = minorVer
	record[3] = byte(len(body) >> 8)
	record[4] = byte(len(body))
	copy(record[5:], body)
	return record
}

func writeFragmentedTLSRecord(conn net.Conn, data []byte, plan fragmentPlan) error {
	if len(data) < 6 || data[0] != 0x16 {
		_, err := conn.Write(data)
		return err
	}
	contentType := data[0]
	majorVer := data[1]
	minorVer := data[2]
	payload := data[5:]

	maxRecords := plan.maxRecords
	if maxRecords < 1 {
		maxRecords = defaultMaxHelloRecords
	}
	if plan.cap > 0 && maxRecords > plan.cap {
		maxRecords = plan.cap
	}
	base := plan.size
	if base < 8 {
		base = 8
	}
	if min := (len(payload) + maxRecords - 1) / maxRecords; base < min {
		base = min
	}
	lo, hi := base/2, base+base/2
	if lo < 8 {
		lo = 8
	}

	const mssRecordThreshold = 1460

	split := sniSplitOffset(payload)
	sent, count := 0, 0

	for len(payload) > 0 {
		chunk := lo + rand.Intn(hi-lo+1)
		if chunk > len(payload) {
			chunk = len(payload)
		}
		if count == 0 && maxRecords > 1 && (plan.splitPos != SplitPosAuto || (maxRecords == 2 && len(payload) > mssRecordThreshold+40)) {
			chunk = pickFirstSplitChunk(len(payload), split, plan.splitPos, maxRecords, mssRecordThreshold, chunk)
		} else if split > sent && count+1 < maxRecords && (split-sent < chunk || count+2 == maxRecords) && split-sent < len(payload) && split-sent <= 16384 {
			chunk = split - sent
		}
		if count+1 < maxRecords && plan.splitJitter > 0 && len(payload) > 4 {
			chunk = jitterOffset(chunk, 1, len(payload)-1, plan.splitJitter)
		}
		if count+1 >= maxRecords {
			chunk = len(payload)
		}
		record := buildTLSRecord(contentType, majorVer, minorVer, payload[:chunk])
		payload = payload[chunk:]
		sent += chunk
		count++
		if _, err := conn.Write(record); err != nil {
			return err
		}
		if len(payload) > 0 {
			fragmentPause(plan.delayMin, plan.delayMax)
		}
	}
	return nil
}

func writeTCPSplitTLSRecord(conn net.Conn, data []byte, plan fragmentPlan) error {
	if len(data) < 6 || data[0] != 0x16 {
		_, err := conn.Write(data)
		return err
	}
	maxSegments := plan.maxRecords
	if maxSegments < 1 {
		maxSegments = defaultMaxHelloRecords
	}
	if plan.cap > 0 && maxSegments > plan.cap {
		maxSegments = plan.cap
	}
	if maxSegments <= 1 {
		_, err := conn.Write(data)
		return err
	}

	const mssSegmentThreshold = 1460

	base := plan.size
	if base < 8 {
		base = 8
	}
	if minSize := (len(data) + maxSegments - 1) / maxSegments; base < minSize {
		base = minSize
	}
	lo, hi := base/2, base+base/2
	if lo < 8 {
		lo = 8
	}

	split := -1
	if s := sniSplitOffset(data[5:]); s > 0 {
		split = 5 + s
	}

	rest := data
	sent, count := 0, 0
	for len(rest) > 0 {
		chunk := lo + rand.Intn(hi-lo+1)
		if chunk > len(rest) {
			chunk = len(rest)
		}
		if count == 0 && (plan.splitPos != SplitPosAuto || (maxSegments == 2 && len(rest) > mssSegmentThreshold+40)) {
			chunk = pickFirstSplitChunk(len(rest), split, plan.splitPos, maxSegments, mssSegmentThreshold, chunk)
		} else if split > sent && count+1 < maxSegments && (split-sent < chunk || count+2 == maxSegments) && split-sent < len(rest) {
			chunk = split - sent
		}
		if count+1 < maxSegments && plan.splitJitter > 0 && len(rest) > 4 {
			chunk = jitterOffset(chunk, 1, len(rest)-1, plan.splitJitter)
		}
		if count+1 >= maxSegments {
			chunk = len(rest)
		}
		if _, err := conn.Write(rest[:chunk]); err != nil {
			return err
		}
		rest = rest[chunk:]
		sent += chunk
		count++
		if len(rest) > 0 {
			fragmentPause(plan.delayMin, plan.delayMax)
		}
	}
	return nil
}

func writeMixedSplitTLSRecord(conn net.Conn, data []byte, plan fragmentPlan) error {
	if len(data) < 6 || data[0] != 0x16 {
		_, err := conn.Write(data)
		return err
	}
	contentType := data[0]
	majorVer := data[1]
	minorVer := data[2]
	payload := data[5:]
	if len(payload) < 4 {
		_, err := conn.Write(data)
		return err
	}

	const mssThreshold = 1460
	split := sniSplitOffset(payload)
	defaultCut := len(payload) / 2
	if split > 0 && split < len(payload) {
		defaultCut = split
	}
	cut := pickFirstSplitChunk(len(payload), split, plan.splitPos, 2, mssThreshold, defaultCut)
	if plan.splitJitter > 0 && len(payload) > 4 {
		cut = jitterOffset(cut, 1, len(payload)-1, plan.splitJitter)
	}
	if cut < 1 || cut >= len(payload) {
		cut = len(payload) / 2
	}

	rec1 := buildTLSRecord(contentType, majorVer, minorVer, payload[:cut])
	rec2 := buildTLSRecord(contentType, majorVer, minorVer, payload[cut:])

	splitFirst := len(rec1) >= len(rec2) && len(rec1) > 16
	splitSecond := (!splitFirst || plan.maxRecords >= 3) && len(rec2) > 16

	writeSplit := func(rec []byte, doSplit bool) error {
		if !doSplit {
			_, err := conn.Write(rec)
			return err
		}
		tcpCut := min(len(rec)/2, 48)
		if plan.splitJitter > 0 && len(rec) > 8 {
			tcpCut = jitterOffset(tcpCut, 3, len(rec)-3, min(plan.splitJitter, 16))
		}
		if tcpCut < 3 {
			tcpCut = len(rec) / 2
		}
		if _, err := conn.Write(rec[:tcpCut]); err != nil {
			return err
		}
		fragmentPause(plan.delayMin, plan.delayMax)
		_, err := conn.Write(rec[tcpCut:])
		return err
	}

	if err := writeSplit(rec1, splitFirst); err != nil {
		return err
	}
	fragmentPause(plan.delayMin, plan.delayMax)
	return writeSplit(rec2, splitSecond)
}

func fragmentPause(minMs, maxMs int) {
	if maxMs <= 0 {
		return
	}
	if minMs < 0 {
		minMs = 0
	}
	if minMs > maxMs {
		minMs = maxMs
	}
	wait := minMs
	if maxMs > minMs {
		wait += rand.Intn(maxMs - minMs + 1)
	}
	if wait > 0 {
		time.Sleep(time.Duration(wait) * time.Millisecond)
	}
}

func directNetwork(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if ip := net.ParseIP(host); err == nil && ip != nil && ip.To4() == nil {
		return "tcp6"
	}
	return "tcp4"
}

func (d *Dialer) dialDirect(ctx context.Context, _, addr string) (net.Conn, error) {
	conn, err := (&net.Dialer{
		KeepAlive: 30 * time.Second,
		Control:   d.config.Control,
	}).DialContext(ctx, directNetwork(addr), addr)

	if err != nil {
		return nil, err
	}

	if tcpConn, ok := conn.(*net.TCPConn); ok {
		_ = tcpConn.SetNoDelay(true)
		_ = tcpConn.SetKeepAlive(true)
		_ = tcpConn.SetKeepAlivePeriod(15 * time.Second)
	}

	return conn, nil
}
