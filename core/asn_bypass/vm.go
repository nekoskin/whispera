package asn_bypass

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// SplitModeVM executes an arbitrary validated BypassVM bytecode program on the
// initial ClientHello wire write.
const SplitModeVM = 6

// VMCaps declares which privilege/layer capabilities are available on the host.
// L4/L5 + MSG_OOB + socket options work without root on Android, Windows, and Linux.
// CapL3Raw is reserved for future WinDivert/NFQUEUE packet-injection backends.
type VMCaps uint32

const (
	CapL4L5    VMCaps = 1 << 0
	CapOOB     VMCaps = 1 << 1
	CapSockOpt VMCaps = 1 << 2
	CapL3Raw   VMCaps = 1 << 3
)

// DefaultCaps returns the capabilities safely available everywhere without root.
func DefaultCaps() VMCaps {
	return CapL4L5 | CapOOB | CapSockOpt
}

// VMOpcode identifies an atomic wire-evasion operation executable by BypassVM.
type VMOpcode uint8

const (
	OpNop            VMOpcode = 0  // no-op
	OpSetRecordVer   VMOpcode = 1  // set TLS record legacy_record_version (Arg1: 0=keep, 1=0x0301, 2=0x0302, 3=0x0303, 4=0x0300)
	OpSetSndBuf      VMOpcode = 2  // set SO_SNDBUF on socket (Arg1: 1=4KB, 2=8KB, 3=16KB, 4=32KB)
	OpCutTLS         VMOpcode = 3  // emit payload[cursor:target] as its own TLS record (Anchor + signed Arg1 offset)
	OpCutTCP         VMOpcode = 4  // emit payload[cursor:target] via single TLS record sliced at TCP boundary (raw stream mode)
	OpSplitRecordTCP VMOpcode = 5  // wrap payload[cursor:target] in TLS record, then split THAT record across 2 TCP writes (Arg2: split pos)
	OpSendOOB        VMOpcode = 6  // transmit 1 decoy TCP URG byte via MSG_OOB (Arg1: byte value, e.g. 'a' or 0x00)
	OpPause          VMOpcode = 7  // sleep Arg1 milliseconds (0..40ms, subject to total 120ms sandbox cap)
	OpJitter         VMOpcode = 8  // enable per-dial polymorphic jitter (Arg1: ±bytes 0..16, Arg2: ±ms 0..8)
	OpMicroBurst     VMOpcode = 9  // slice payload[cursor:target] into Arg1 (2..6) small TLS records with Arg2 ms gaps
	OpTCPTinyHeader  VMOpcode = 10 // split the 5-byte TLS record header of the next record across 2 TCP writes (Arg1: 1..4 header bytes first)
	OpFlushRest      VMOpcode = 11 // flush remaining payload (Arg1: 0=single TLS rec, 1=2 TCP segments, 2=2 TLS records)
	OpFakeTTL        VMOpcode = 12 // reserved L3 raw-socket opcode (requires CapL3Raw; rejected on L4/L5)
	VMOpcodeCount    VMOpcode = 13
)

var vmOpcodeNames = [VMOpcodeCount]string{
	"nop",
	"ver",
	"sndbuf",
	"rec",
	"tcp",
	"casc",
	"oob",
	"pause",
	"jit",
	"burst",
	"tinyhdr",
	"flush",
	"fakettl",
}

func (op VMOpcode) String() string {
	if int(op) < len(vmOpcodeNames) {
		return vmOpcodeNames[op]
	}
	return fmt.Sprintf("op%d", op)
}

// RequiresCap returns the capability bit required to execute this opcode honestly.
func (op VMOpcode) RequiresCap() VMCaps {
	switch op {
	case OpSendOOB:
		return CapOOB
	case OpSetSndBuf:
		return CapSockOpt
	case OpFakeTTL:
		return CapL3Raw
	default:
		return CapL4L5
	}
}

// VMAnchor is a symbolic byte anchor inside a TLS ClientHello payload.
type VMAnchor uint8

const (
	AnchorAuto      VMAnchor = 0  // default midpoint of remaining payload
	AnchorByte1     VMAnchor = 1  // offset 1 (1-byte record / byte-1 split)
	AnchorByte2     VMAnchor = 2  // offset 2
	AnchorHeader    VMAnchor = 3  // right after 4-byte handshake header (offset 4)
	AnchorBeforeSNI VMAnchor = 4  // 1 byte before SNI hostname
	AnchorSNIFirst  VMAnchor = 5  // 1 byte into SNI hostname
	AnchorSNIMid    VMAnchor = 6  // middle of SNI hostname
	AnchorSNILast   VMAnchor = 7  // 1 byte before end of SNI hostname
	AnchorAfterSNI  VMAnchor = 8  // right after SNI hostname
	AnchorExtMid    VMAnchor = 9  // midpoint between SNI end and ClientHello end
	AnchorMSS       VMAnchor = 10 // cross 1440-byte MSS boundary (or 75% if smaller)
	AnchorTail      VMAnchor = 11 // 24 bytes before end of payload
	VMAnchorCount   VMAnchor = 12
)

var vmAnchorNames = [VMAnchorCount]string{
	"auto", "b1", "b2", "hdr", "pre_sni", "sni1", "sni_mid", "sni_end", "post_sni", "ext_mid", "mss", "tail",
}

func (a VMAnchor) String() string {
	if int(a) < len(vmAnchorNames) {
		return vmAnchorNames[a]
	}
	return fmt.Sprintf("a%d", a)
}

// VMInst is one bytecode instruction in a BypassVM program.
type VMInst struct {
	Op     VMOpcode `json:"op"`
	Anchor VMAnchor `json:"a,omitempty"`
	Arg1   int      `json:"x,omitempty"`
	Arg2   int      `json:"y,omitempty"`
}

func (in VMInst) String() string {
	switch in.Op {
	case OpSetRecordVer:
		vers := [...]string{"keep", "0301", "0302", "0303", "0300"}
		v := "keep"
		if in.Arg1 >= 0 && in.Arg1 < len(vers) {
			v = vers[in.Arg1]
		}
		return "ver:" + v
	case OpSetSndBuf:
		return fmt.Sprintf("sndbuf:%dK", sndBufKB(in.Arg1))
	case OpCutTLS, OpCutTCP, OpSplitRecordTCP:
		if in.Arg1 != 0 {
			return fmt.Sprintf("%s@%s%+d", in.Op, in.Anchor, in.Arg1)
		}
		return fmt.Sprintf("%s@%s", in.Op, in.Anchor)
	case OpSendOOB:
		return fmt.Sprintf("oob:0x%02x", byte(in.Arg1))
	case OpPause:
		return fmt.Sprintf("p%dms", in.Arg1)
	case OpJitter:
		return fmt.Sprintf("jit:%dB/%dms", in.Arg1, in.Arg2)
	case OpMicroBurst:
		return fmt.Sprintf("burst:%dx@%s/%dms", in.Arg1, in.Anchor, in.Arg2)
	case OpTCPTinyHeader:
		return fmt.Sprintf("tinyhdr:%dB", in.Arg1)
	case OpFlushRest:
		return fmt.Sprintf("flush:%d", in.Arg1)
	default:
		return in.Op.String()
	}
}

// VMProgram is a complete, sandboxed, self-contained bypass program invented
// or mutated by the neural generator / genetic evolver.
type VMProgram struct {
	Version   int      `json:"version"`
	ID        string   `json:"id,omitempty"`
	Origin    string   `json:"origin,omitempty"` // vm-gen|vm-mutated|vm-crossover|vm-minimized|vm-archetype
	Ops       []VMInst `json:"ops"`
	Scramble  int      `json:"scramble,omitempty"`   // 0..3 ClientHello extension layout
	DropPQ    bool     `json:"drop_pq,omitempty"`
	DropECH   bool     `json:"drop_ech,omitempty"`
	PadTarget int      `json:"pad_target,omitempty"` // 0 or 1480..1700
	Ident     int      `json:"ident,omitempty"`      // preset index hint
}

const (
	VMMaxOps        = 12
	VMMaxTotalPause = 120 // ms hard sandbox ceiling
	VMMaxRecords    = 24
)

// VMExecTrace records honest wire-execution counters from running a VMProgram.
type VMExecTrace struct {
	TCPWrites    int
	TLSRecords   int
	OOBSent      int
	OOBAttempted int
	TotalPauseMs int
	BytesIn      int
	BytesSent    int
	RecordVer    uint16
}

func (p *VMProgram) Clone() *VMProgram {
	if p == nil {
		return nil
	}
	cp := *p
	cp.Ops = append([]VMInst(nil), p.Ops...)
	return &cp
}

func (p *VMProgram) Key() string {
	if p == nil {
		return ""
	}
	b, _ := json.Marshal(struct {
		Ops       []VMInst `json:"ops"`
		Scramble  int      `json:"scr"`
		DropPQ    bool     `json:"pq"`
		DropECH   bool     `json:"ech"`
		PadTarget int      `json:"pad"`
	}{p.Ops, p.Scramble, p.DropPQ, p.DropECH, p.PadTarget})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

func (p *VMProgram) EnsureID() {
	if p == nil {
		return
	}
	if p.Version == 0 {
		p.Version = 1
	}
	if p.ID == "" {
		p.ID = "vm-" + p.Key()
	}
}

func (p *VMProgram) Summary() string {
	if p == nil || len(p.Ops) == 0 {
		return "vm[empty]"
	}
	parts := make([]string, 0, len(p.Ops)+3)
	for _, op := range p.Ops {
		if op.Op == OpNop {
			continue
		}
		parts = append(parts, op.String())
	}
	if p.Scramble > 0 {
		parts = append(parts, fmt.Sprintf("scr%d", p.Scramble))
	}
	if p.DropPQ {
		parts = append(parts, "noPQ")
	}
	if p.PadTarget >= 1460 {
		parts = append(parts, fmt.Sprintf("pad%d", p.PadTarget))
	}
	return "vm[" + strings.Join(parts, "|") + "]"
}

// Validate checks sandbox safety bounds and ensures every opcode is permitted
// under the host capability mask (no fake/unimplemented opcodes allowed).
func (p *VMProgram) Validate(caps VMCaps) error {
	if p == nil {
		return errors.New("asn_bypass: nil VMProgram")
	}
	if len(p.Ops) == 0 {
		return errors.New("asn_bypass: empty VMProgram")
	}
	if len(p.Ops) > VMMaxOps {
		return fmt.Errorf("asn_bypass: VMProgram exceeds max %d ops (%d)", VMMaxOps, len(p.Ops))
	}
	totalPause := 0
	oobCount := 0
	for i, inst := range p.Ops {
		if inst.Op >= VMOpcodeCount {
			return fmt.Errorf("asn_bypass: op[%d] invalid opcode %d", i, inst.Op)
		}
		req := inst.Op.RequiresCap()
		if caps&req == 0 {
			return fmt.Errorf("asn_bypass: op[%d] %s requires capability 0x%x (host caps=0x%x)", i, inst.Op, uint32(req), uint32(caps))
		}
		if inst.Anchor >= VMAnchorCount {
			return fmt.Errorf("asn_bypass: op[%d] invalid anchor %d", i, inst.Anchor)
		}
		if inst.Op == OpPause {
			if inst.Arg1 < 0 || inst.Arg1 > 60 {
				return fmt.Errorf("asn_bypass: op[%d] pause out of range (%d)", i, inst.Arg1)
			}
			totalPause += inst.Arg1
		}
		if inst.Op == OpSendOOB {
			oobCount++
			if oobCount > 2 {
				return errors.New("asn_bypass: VMProgram allows at most 2 OOB injections")
			}
		}
	}
	if totalPause > VMMaxTotalPause {
		return fmt.Errorf("asn_bypass: total pause %dms exceeds %dms sandbox limit", totalPause, VMMaxTotalPause)
	}
	return nil
}

// Sanitize clamps parameters into safe sandbox ranges and strips unsupported opcodes.
func (p *VMProgram) Sanitize(caps VMCaps) *VMProgram {
	if p == nil {
		return nil
	}
	cp := p.Clone()
	cp.Version = 1
	if cp.Scramble < 0 {
		cp.Scramble = 0
	}
	if cp.Scramble > 3 {
		cp.Scramble = 3
	}
	if cp.PadTarget < 0 {
		cp.PadTarget = 0
	}
	if cp.PadTarget > 0 && cp.PadTarget < 1460 {
		cp.PadTarget = 1480
	}
	if cp.PadTarget > 1700 {
		cp.PadTarget = 1700
	}

	cleaned := make([]VMInst, 0, min(len(cp.Ops), VMMaxOps))
	totalPause := 0
	oobCount := 0
	for _, in := range cp.Ops {
		if len(cleaned) >= VMMaxOps {
			break
		}
		if in.Op == OpNop || in.Op >= VMOpcodeCount {
			continue
		}
		if caps&in.Op.RequiresCap() == 0 {
			continue
		}
		if in.Anchor >= VMAnchorCount {
			in.Anchor = AnchorAuto
		}
		switch in.Op {
		case OpSetRecordVer:
			if in.Arg1 < 0 || in.Arg1 > 4 {
				in.Arg1 = 1
			}
		case OpSetSndBuf:
			if in.Arg1 < 1 || in.Arg1 > 4 {
				in.Arg1 = 2
			}
		case OpCutTLS, OpCutTCP, OpSplitRecordTCP:
			if in.Arg1 < -16 {
				in.Arg1 = -16
			}
			if in.Arg1 > 16 {
				in.Arg1 = 16
			}
			if in.Op == OpSplitRecordTCP && (in.Arg2 < 1 || in.Arg2 > 24) {
				in.Arg2 = 3
			}
		case OpSendOOB:
			if oobCount >= 2 {
				continue
			}
			oobCount++
			if in.Arg1 == 0 {
				in.Arg1 = 'a'
			}
		case OpPause:
			if in.Arg1 < 1 {
				in.Arg1 = 1
			}
			if in.Arg1 > 40 {
				in.Arg1 = 40
			}
			if totalPause+in.Arg1 > VMMaxTotalPause {
				in.Arg1 = VMMaxTotalPause - totalPause
			}
			if in.Arg1 <= 0 {
				continue
			}
			totalPause += in.Arg1
		case OpJitter:
			if in.Arg1 < 0 {
				in.Arg1 = 0
			}
			if in.Arg1 > 16 {
				in.Arg1 = 16
			}
			if in.Arg2 < 0 {
				in.Arg2 = 0
			}
			if in.Arg2 > 8 {
				in.Arg2 = 8
			}
		case OpMicroBurst:
			if in.Arg1 < 2 {
				in.Arg1 = 2
			}
			if in.Arg1 > 6 {
				in.Arg1 = 6
			}
			if in.Arg2 < 0 {
				in.Arg2 = 0
			}
			if in.Arg2 > 10 {
				in.Arg2 = 10
			}
		case OpTCPTinyHeader:
			if in.Arg1 < 1 || in.Arg1 > 4 {
				in.Arg1 = 2
			}
		case OpFlushRest:
			if in.Arg1 < 0 || in.Arg1 > 2 {
				in.Arg1 = 0
			}
			// Flush always belongs at the end; strip duplicate/premature mid-program flushes.
			continue
		}
		cleaned = append(cleaned, in)
	}
	if len(cleaned) == 0 {
		cleaned = []VMInst{{Op: OpCutTLS, Anchor: AnchorSNIMid}}
	}
	// Preserve final flush instruction if present in input (and within VMMaxOps).
	for i := len(cp.Ops) - 1; i >= 0; i-- {
		if cp.Ops[i].Op == OpFlushRest {
			arg := cp.Ops[i].Arg1
			if arg < 0 || arg > 2 {
				arg = 0
			}
			if len(cleaned) >= VMMaxOps {
				cleaned = cleaned[:VMMaxOps-1]
			}
			cleaned = append(cleaned, VMInst{Op: OpFlushRest, Arg1: arg})
			break
		}
	}
	cp.Ops = cleaned
	cp.ID = ""
	cp.EnsureID()
	return cp
}

func sndBufKB(arg int) int {
	switch arg {
	case 1:
		return 4
	case 2:
		return 8
	case 3:
		return 16
	case 4:
		return 32
	default:
		return 8
	}
}

func resolveVMAnchor(payload []byte, sniStart, sniEnd, cursor int, anchor VMAnchor, offset int, jitterBytes int) int {
	total := len(payload)
	if cursor >= total {
		return total
	}
	rem := total - cursor
	var pos int
	switch anchor {
	case AnchorByte1:
		pos = 1
	case AnchorByte2:
		pos = 2
	case AnchorHeader:
		pos = 4
	case AnchorBeforeSNI:
		if sniStart > 2 {
			pos = sniStart - 1
		} else {
			pos = min(32, total/4)
		}
	case AnchorSNIFirst:
		if sniStart > 0 && sniStart+1 < sniEnd {
			pos = sniStart + 1
		} else {
			pos = cursor + max(1, rem/3)
		}
	case AnchorSNIMid:
		if sniStart > 0 && sniEnd > sniStart+1 {
			pos = (sniStart + sniEnd) / 2
		} else {
			pos = cursor + max(1, rem/2)
		}
	case AnchorSNILast:
		if sniStart > 0 && sniEnd > sniStart+2 {
			pos = sniEnd - 1
		} else {
			pos = cursor + max(1, rem*2/3)
		}
	case AnchorAfterSNI:
		if sniEnd > 0 && sniEnd < total {
			pos = sniEnd
		} else {
			pos = cursor + max(1, rem*2/3)
		}
	case AnchorExtMid:
		if sniEnd > 0 && sniEnd+4 < total {
			pos = (sniEnd + total) / 2
		} else {
			pos = cursor + max(1, rem*3/4)
		}
	case AnchorMSS:
		const mss = 1440
		if total > mss+16 {
			pos = mss
		} else {
			pos = total * 3 / 4
		}
	case AnchorTail:
		if total > 32 {
			pos = total - 24
		} else {
			pos = total - 1
		}
	default: // AnchorAuto
		pos = cursor + max(1, rem/2)
	}

	pos += offset
	if jitterBytes > 0 && total > cursor+2 {
		pos = jitterOffset(pos, cursor+1, total-1, jitterBytes)
	}
	if pos <= cursor {
		pos = cursor + 1
	}
	if pos > total {
		pos = total
	}
	return pos
}

// Execute runs the validated BypassVM program against the initial TLS ClientHello
// record `data` on `conn`. It guarantees 100% of the original ClientHello payload
// bytes are delivered intact as valid TLS handshake records, never truncating or
// corrupting the stream.
func (p *VMProgram) Execute(conn net.Conn, data []byte, caps VMCaps) (VMExecTrace, error) {
	var tr VMExecTrace
	tr.BytesIn = len(data)
	if len(data) < 6 || data[0] != 0x16 || p == nil || len(p.Ops) == 0 {
		n, err := conn.Write(data)
		tr.TCPWrites = 1
		tr.TLSRecords = 1
		tr.BytesSent = n
		return tr, err
	}

	ct := data[0]
	maj := data[1]
	minV := data[2]
	tr.RecordVer = uint16(maj)<<8 | uint16(minV)

	// Note: utls passes a single TLS record [ct, maj, minV, lenHi, lenLo, payload...].
	// Verify record length matches data so we never corrupt multi-record writes.
	recLen := int(data[3])<<8 | int(data[4])
	if 5+recLen != len(data) {
		n, err := conn.Write(data)
		tr.TCPWrites = 1
		tr.TLSRecords = 1
		tr.BytesSent = n
		return tr, err
	}
	payload := data[5:]
	total := len(payload)
	sniStart, sniEnd := sniSpan(payload)

	cursor := 0
	jitterBytes := 0
	jitterMs := 0
	tinyHeaderCut := 0 // if >0, split next TLS record's 5-byte header at this byte count
	totalPauseMs := 0
	recordsEmitted := 0
	sndBufTouched := false

	// Always restore a generous send buffer after handshake so bulk throughput isn't capped.
	defer func() {
		if sndBufTouched {
			_ = setSendBuf(conn, 131072)
		}
	}()

	writeTCP := func(chunk []byte) error {
		if len(chunk) == 0 {
			return nil
		}
		n, err := conn.Write(chunk)
		tr.TCPWrites++
		tr.BytesSent += n
		return err
	}

	sleepSafe := func(ms int) {
		if ms <= 0 && jitterMs <= 0 {
			return
		}
		actual := ms
		if jitterMs > 0 {
			actual = jitterOffset(actual, 0, 60, jitterMs)
		}
		if actual <= 0 {
			return
		}
		if totalPauseMs+actual > VMMaxTotalPause {
			actual = VMMaxTotalPause - totalPauseMs
		}
		if actual <= 0 {
			return
		}
		time.Sleep(time.Duration(actual) * time.Millisecond)
		totalPauseMs += actual
		tr.TotalPauseMs = totalPauseMs
	}

	emitRecord := func(seg []byte, tcpSplitAt int) error {
		if len(seg) == 0 {
			return nil
		}
		rec := buildTLSRecord(ct, maj, minV, seg)
		tr.TLSRecords++
		recordsEmitted++

		if tinyHeaderCut > 0 && tinyHeaderCut < 5 && len(rec) > tinyHeaderCut {
			cut := tinyHeaderCut
			tinyHeaderCut = 0
			if err := writeTCP(rec[:cut]); err != nil {
				return err
			}
			sleepSafe(1)
			rec = rec[cut:]
		}
		if tcpSplitAt > 0 && tcpSplitAt < len(rec) {
			if err := writeTCP(rec[:tcpSplitAt]); err != nil {
				return err
			}
			sleepSafe(1)
			return writeTCP(rec[tcpSplitAt:])
		}
		return writeTCP(rec)
	}

	// Track whether we've entered raw-TCP-slice mode on a single unsplit TLS record.
	rawMode := false
	rawWire := data
	rawCursor := 0

	ensureRawWire := func() {
		if !rawMode && cursor == 0 {
			rawMode = true
			rawWire = buildTLSRecord(ct, maj, minV, payload)
			tr.TLSRecords = 1
			recordsEmitted = 1
			rawCursor = 0
		}
	}

	for _, inst := range p.Ops {
		if caps&inst.Op.RequiresCap() == 0 {
			continue
		}
		switch inst.Op {
		case OpNop:
			continue

		case OpSetRecordVer:
			switch inst.Arg1 {
			case 1:
				maj, minV = 0x03, 0x01
			case 2:
				maj, minV = 0x03, 0x02
			case 3:
				maj, minV = 0x03, 0x03
			case 4:
				maj, minV = 0x03, 0x00
			}
			tr.RecordVer = uint16(maj)<<8 | uint16(minV)

		case OpSetSndBuf:
			if err := setSendBuf(conn, sndBufKB(inst.Arg1)*1024); err == nil {
				sndBufTouched = true
			}

		case OpJitter:
			jitterBytes = clampVM(inst.Arg1, 0, 16)
			jitterMs = clampVM(inst.Arg2, 0, 8)

		case OpTCPTinyHeader:
			tinyHeaderCut = clampVM(inst.Arg1, 1, 4)

		case OpPause:
			sleepSafe(clampVM(inst.Arg1, 0, 40))

		case OpSendOOB:
			// Only send OOB once some bytes of ClientHello have already been written
			// (OOB before any data has no framing context to desync).
			if cursor > 0 || rawCursor > 0 {
				tr.OOBAttempted++
				oobVal := byte(inst.Arg1)
				if oobVal == 0 {
					oobVal = 'a'
				}
				if err := sendOOBByte(conn, oobVal); err == nil {
					tr.OOBSent++
				}
			}

		case OpCutTLS:
			if rawMode || cursor >= total || recordsEmitted+1 >= VMMaxRecords {
				continue
			}
			target := resolveVMAnchor(payload, sniStart, sniEnd, cursor, inst.Anchor, inst.Arg1, jitterBytes)
			if target <= cursor {
				continue
			}
			if err := emitRecord(payload[cursor:target], 0); err != nil {
				return tr, err
			}
			cursor = target

		case OpCutTCP:
			if cursor == 0 && !rawMode {
				ensureRawWire()
			}
			if rawMode {
				if rawCursor >= len(rawWire) {
					continue
				}
				pCursor := max(0, rawCursor-5)
				pTarget := resolveVMAnchor(payload, sniStart, sniEnd, pCursor, inst.Anchor, inst.Arg1, jitterBytes)
				wTarget := 5 + pTarget
				if wTarget <= rawCursor {
					wTarget = min(len(rawWire), rawCursor+1)
				}
				if wTarget > len(rawWire) {
					wTarget = len(rawWire)
				}
				if err := writeTCP(rawWire[rawCursor:wTarget]); err != nil {
					return tr, err
				}
				rawCursor = wTarget
				cursor = min(total, max(0, rawCursor-5))
			} else if cursor < total && recordsEmitted+1 < VMMaxRecords {
				// Already in multi-record mode: emit TLS record sliced across 2 TCP segments.
				target := resolveVMAnchor(payload, sniStart, sniEnd, cursor, inst.Anchor, inst.Arg1, jitterBytes)
				if target > cursor {
					seg := payload[cursor:target]
					tcpCut := max(1, min(len(seg)/2+3, len(seg)+4))
					if err := emitRecord(seg, tcpCut); err != nil {
						return tr, err
					}
					cursor = target
				}
			}

		case OpSplitRecordTCP:
			if rawMode || cursor >= total || recordsEmitted+1 >= VMMaxRecords {
				continue
			}
			target := resolveVMAnchor(payload, sniStart, sniEnd, cursor, inst.Anchor, inst.Arg1, jitterBytes)
			if target <= cursor {
				continue
			}
			seg := payload[cursor:target]
			tcpCut := inst.Arg2
			if tcpCut <= 0 {
				tcpCut = 3 // cut right inside the 5-byte TLS record header
			}
			if tcpCut >= 5+len(seg) {
				tcpCut = (5 + len(seg)) / 2
			}
			if err := emitRecord(seg, tcpCut); err != nil {
				return tr, err
			}
			cursor = target

		case OpMicroBurst:
			if rawMode || cursor >= total {
				continue
			}
			target := resolveVMAnchor(payload, sniStart, sniEnd, cursor, inst.Anchor, 0, jitterBytes)
			if target <= cursor {
				continue
			}
			nParts := clampVM(inst.Arg1, 2, 6)
			gapMs := clampVM(inst.Arg2, 0, 10)
			if recordsEmitted+nParts >= VMMaxRecords {
				nParts = max(1, VMMaxRecords-recordsEmitted-1)
			}
			span := target - cursor
			if nParts > span {
				nParts = span
			}
			step := span / nParts
			for i := 0; i < nParts && cursor < target; i++ {
				end := cursor + step
				if i == nParts-1 || end > target {
					end = target
				}
				if err := emitRecord(payload[cursor:end], 0); err != nil {
					return tr, err
				}
				cursor = end
				if i+1 < nParts && gapMs > 0 {
					sleepSafe(gapMs)
				}
			}

		case OpFlushRest:
			if rawMode {
				if rawCursor < len(rawWire) {
					rem := rawWire[rawCursor:]
					if inst.Arg1 == 1 && len(rem) > 8 {
						mid := len(rem) / 2
						if err := writeTCP(rem[:mid]); err != nil {
							return tr, err
						}
						sleepSafe(1)
						if err := writeTCP(rem[mid:]); err != nil {
							return tr, err
						}
					} else {
						if err := writeTCP(rem); err != nil {
							return tr, err
						}
					}
					rawCursor = len(rawWire)
					cursor = total
				}
			} else if cursor < total {
				rem := payload[cursor:]
				if inst.Arg1 == 2 && len(rem) > 4 && recordsEmitted+2 <= VMMaxRecords {
					mid := len(rem) / 2
					if err := emitRecord(rem[:mid], 0); err != nil {
						return tr, err
					}
					sleepSafe(1)
					if err := emitRecord(rem[mid:], 0); err != nil {
						return tr, err
					}
				} else if inst.Arg1 == 1 && len(rem) > 6 {
					if err := emitRecord(rem, (5+len(rem))/2); err != nil {
						return tr, err
					}
				} else {
					if err := emitRecord(rem, 0); err != nil {
						return tr, err
					}
				}
				cursor = total
			}
		}
	}

	// Hard safety invariant: always flush any unsent tail so ClientHello is 100% intact.
	if rawMode {
		if rawCursor < len(rawWire) {
			if err := writeTCP(rawWire[rawCursor:]); err != nil {
				return tr, err
			}
		}
	} else if cursor < total {
		if err := emitRecord(payload[cursor:], 0); err != nil {
			return tr, err
		}
	}
	return tr, nil
}

func clampVM(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}
