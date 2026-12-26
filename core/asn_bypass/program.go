package asn_bypass

import (
	"encoding/binary"
	"math/rand"
	"net"
)

// Extended split modes — all compile down to unified BypassVM bytecode programs.
const (
	SplitModeTinyFirst     = 3 // 1-2 byte first record + SNI cut
	SplitModeMultiCut      = 4 // programmable sequence of symbolic cut points
	SplitModeRecordCascade = 5 // alternating TLS record + TCP sub-segment cascade
)

// Symbolic cut anchors inside a TLS ClientHello payload.
const (
	CutHeader    = 1 // right after handshake header (2-4 bytes)
	CutBeforeSNI = 2 // immediately before SNI extension
	CutSNIFirst  = 3 // 1 byte into the SNI hostname
	CutMidSNI    = 4 // middle of the SNI hostname
	CutAfterSNI  = 5 // right after the SNI hostname
	CutMSS       = 6 // cross 1460-byte MSS boundary
	CutTail      = 7 // near end of ClientHello
)

// sniSpan locates the [start, end) byte offsets of the SNI hostname inside a
// TLS Handshake ClientHello payload (after the 5-byte TLS record header).
func sniSpan(payload []byte) (start, end int) {
	if len(payload) < 39 || payload[0] != 0x01 {
		return -1, -1
	}
	p := 38
	p += 1 + int(payload[p])
	if p+2 > len(payload) {
		return -1, -1
	}
	p += 2 + int(binary.BigEndian.Uint16(payload[p:]))
	if p+1 > len(payload) {
		return -1, -1
	}
	p += 1 + int(payload[p])
	if p+2 > len(payload) {
		return -1, -1
	}
	extEnd := p + 2 + int(binary.BigEndian.Uint16(payload[p:]))
	p += 2
	if extEnd > len(payload) {
		extEnd = len(payload)
	}
	for p+4 <= extEnd {
		typ := binary.BigEndian.Uint16(payload[p:])
		size := int(binary.BigEndian.Uint16(payload[p+2:]))
		body := p + 4
		if body+size > extEnd {
			return -1, -1
		}
		if typ == 0 {
			if size < 5 {
				return -1, -1
			}
			nameLen := int(binary.BigEndian.Uint16(payload[body+3:]))
			nameStart := body + 5
			if nameLen < 2 || nameStart+nameLen > len(payload) {
				return -1, -1
			}
			return nameStart, nameStart + nameLen
		}
		p = body + size
	}
	return -1, -1
}

func jitterOffset(pos, lo, hi, jitter int) int {
	if jitter <= 0 || hi <= lo {
		return pos
	}
	delta := rand.Intn(2*jitter+1) - jitter
	pos += delta
	if pos < lo {
		pos = lo
	}
	if pos > hi {
		pos = hi
	}
	return pos
}

func cutPointToVMAnchor(cp int) VMAnchor {
	switch cp {
	case CutHeader:
		return AnchorByte2
	case CutBeforeSNI:
		return AnchorBeforeSNI
	case CutSNIFirst:
		return AnchorSNIFirst
	case CutMidSNI:
		return AnchorSNIMid
	case CutAfterSNI:
		return AnchorAfterSNI
	case CutMSS:
		return AnchorMSS
	case CutTail:
		return AnchorTail
	default:
		return AnchorSNIMid
	}
}

func planPauseAt(plan fragmentPlan, idx int) int {
	if idx >= 0 && idx < len(plan.pauseSchedule) {
		return clampVM(plan.pauseSchedule[idx], 0, 40)
	}
	if plan.delayMax > 0 {
		lo := max(0, plan.delayMin)
		if plan.delayMax > lo {
			return clampVM(lo+rand.Intn(plan.delayMax-lo+1), 0, 40)
		}
		return clampVM(lo, 0, 40)
	}
	return 0
}

func appendPlanJitter(ops []VMInst, plan fragmentPlan) []VMInst {
	if plan.splitJitter > 0 || plan.pauseJitter > 0 {
		ops = append(ops, VMInst{Op: OpJitter, Arg1: plan.splitJitter, Arg2: plan.pauseJitter})
	}
	return ops
}

// writeTinyFirstTLSRecord compiles TinyFirst into a BypassVM program and runs it.
func writeTinyFirstTLSRecord(conn net.Conn, data []byte, plan fragmentPlan) error {
	firstAnchor := AnchorByte2
	firstOffset := 0
	if plan.firstChunkBytes == 1 {
		firstAnchor = AnchorByte1
	} else if plan.firstChunkBytes == 3 || plan.firstChunkBytes == 4 {
		firstAnchor = AnchorHeader
		firstOffset = plan.firstChunkBytes - 4
	}
	ops := appendPlanJitter(nil, plan)
	ops = append(ops, VMInst{Op: OpCutTLS, Anchor: firstAnchor, Arg1: firstOffset})
	if ms := planPauseAt(plan, 0); ms > 0 {
		ops = append(ops, VMInst{Op: OpPause, Arg1: ms})
	}
	ops = append(ops, VMInst{Op: OpCutTLS, Anchor: AnchorSNIMid})
	if ms := planPauseAt(plan, 1); ms > 0 {
		ops = append(ops, VMInst{Op: OpPause, Arg1: ms})
	}
	ops = append(ops, VMInst{Op: OpFlushRest, Arg1: 0})
	prog := &VMProgram{Version: 1, Origin: "legacy-tiny", Ops: ops}
	_, err := prog.Execute(conn, data, CapL4L5)
	return err
}

// writeMultiCutTLSRecord compiles MultiCut into a BypassVM program and runs it.
func writeMultiCutTLSRecord(conn net.Conn, data []byte, plan fragmentPlan) error {
	cuts := plan.cutPoints
	if len(cuts) == 0 {
		cuts = []int{CutMidSNI}
	}
	maxCuts := len(cuts)
	if plan.maxRecords > 1 && maxCuts >= plan.maxRecords {
		maxCuts = plan.maxRecords - 1
	}
	cutOp := OpCutTLS
	if plan.tcpPerChunk {
		cutOp = OpCutTCP
	}
	ops := appendPlanJitter(nil, plan)
	if plan.firstChunkBytes > 0 {
		anc := AnchorByte2
		if plan.firstChunkBytes == 1 {
			anc = AnchorByte1
		}
		ops = append(ops, VMInst{Op: cutOp, Anchor: anc})
	}
	for i := 0; i < maxCuts; i++ {
		ops = append(ops, VMInst{Op: cutOp, Anchor: cutPointToVMAnchor(cuts[i])})
		if ms := planPauseAt(plan, i); ms > 0 {
			ops = append(ops, VMInst{Op: OpPause, Arg1: ms})
		}
	}
	ops = append(ops, VMInst{Op: OpFlushRest, Arg1: 0})
	prog := &VMProgram{Version: 1, Origin: "legacy-mcut", Ops: ops}
	_, err := prog.Execute(conn, data, CapL4L5)
	return err
}

// writeRecordCascadeTLSRecord compiles RecordCascade into a BypassVM program and runs it.
func writeRecordCascadeTLSRecord(conn net.Conn, data []byte, plan fragmentPlan) error {
	cuts := plan.cutPoints
	if len(cuts) == 0 {
		cuts = []int{CutBeforeSNI, CutMidSNI, CutAfterSNI}
	}
	ops := appendPlanJitter(nil, plan)
	for i, cp := range cuts {
		anc := cutPointToVMAnchor(cp)
		if i%2 == 1 {
			ops = append(ops, VMInst{Op: OpSplitRecordTCP, Anchor: anc, Arg2: 3})
		} else {
			ops = append(ops, VMInst{Op: OpCutTLS, Anchor: anc})
		}
		if ms := planPauseAt(plan, i); ms > 0 {
			ops = append(ops, VMInst{Op: OpPause, Arg1: ms})
		}
	}
	ops = append(ops, VMInst{Op: OpFlushRest, Arg1: 1})
	prog := &VMProgram{Version: 1, Origin: "legacy-casc", Ops: ops}
	_, err := prog.Execute(conn, data, CapL4L5)
	return err
}
