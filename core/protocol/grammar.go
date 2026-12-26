package protocol

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
)

type WireGrammar uint8

const (
	GrammarTLSClassic WireGrammar = iota
	GrammarHTTP2Data
	GrammarMaskedTLS
	GrammarBurstWebSocket
	wireGrammarCount
)

var wireGrammarNames = [wireGrammarCount]string{
	"tls_classic", "http2_data", "masked_tls", "websocket",
}

func (g WireGrammar) String() string {
	if g >= wireGrammarCount {
		return wireGrammarNames[GrammarTLSClassic]
	}
	return wireGrammarNames[g]
}

func (g WireGrammar) Valid() bool { return g < wireGrammarCount }

func ParseWireGrammar(s string) (WireGrammar, bool) {
	for g := WireGrammar(0); g < wireGrammarCount; g++ {
		if wireGrammarNames[g] == s {
			return g, true
		}
	}
	return GrammarTLSClassic, false
}

func GrammarForDiagnosis(c CensorClass) WireGrammar {
	switch c {
	case CensorFingerprint:
		return GrammarHTTP2Data
	case CensorVoiceTiming:
		return GrammarBurstWebSocket
	case CensorVolumeCap, CensorFragDetect:
		return GrammarMaskedTLS
	default:
		return GrammarTLSClassic
	}
}

func randomSeed32() uint32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0x51a7c3d1
	}
	return binary.BigEndian.Uint32(b[:])
}

func nextStreamMask(seed *uint32) [4]byte {
	x := *seed
	if x == 0 {
		x = 0x9e3779b9
	}
	x ^= x << 13
	x ^= x >> 17
	x ^= x << 5
	*seed = x
	var out [4]byte
	binary.BigEndian.PutUint32(out[:], x)
	return out
}

func xorMask(dst, src []byte, mask [4]byte) {
	for i := range src {
		dst[i] = src[i] ^ mask[i&3]
	}
}

var errGrammarBadFrame = errors.New("whispera: invalid polymorphic frame")

func appendGrammarFrame(out []byte, g WireGrammar, seed *uint32, markerOrLen uint16, payload []byte, padLen int) []byte {
	bodyLen := 2 + len(payload) + padLen
	switch g {
	case GrammarHTTP2Data:
		frameType := byte(0x00)
		if markerOrLen == framedFillerMarker {
			frameType = 0x06
		}
		sid := ((*seed) & 0x7FFFFFFE) | 1
		out = append(out, byte(bodyLen>>16), byte(bodyLen>>8), byte(bodyLen), frameType, 0x00)
		out = binary.BigEndian.AppendUint32(out, sid)
		out = binary.BigEndian.AppendUint16(out, markerOrLen)
		out = append(out, payload...)
		out = AppendShapePad(out, padLen)
		return out

	case GrammarMaskedTLS:
		mask := nextStreamMask(seed)
		ver := byte(0x03)
		if mask[0]&1 == 1 {
			ver = 0x01
		}
		wireBody := 2 + bodyLen
		out = append(out, 0x17, 0x03, ver)
		out = binary.BigEndian.AppendUint16(out, uint16(wireBody))
		out = append(out, mask[0], mask[1])
		m16 := binary.BigEndian.Uint16(mask[:2])
		out = binary.BigEndian.AppendUint16(out, markerOrLen^m16)
		start := len(out)
		out = append(out, payload...)
		out = AppendShapePad(out, padLen)
		xorMask(out[start:], out[start:], mask)
		return out

	case GrammarBurstWebSocket:
		mask := nextStreamMask(seed)
		opcode := byte(0x82)
		if markerOrLen == framedFillerMarker {
			opcode = 0x8A
		}
		out = append(out, opcode)
		if bodyLen < 126 {
			out = append(out, byte(0x80|bodyLen))
		} else {
			out = append(out, 0x80|126)
			out = binary.BigEndian.AppendUint16(out, uint16(bodyLen))
		}
		out = append(out, mask[0], mask[1], mask[2], mask[3])
		start := len(out)
		out = binary.BigEndian.AppendUint16(out, markerOrLen)
		out = append(out, payload...)
		out = AppendShapePad(out, padLen)
		xorMask(out[start:], out[start:], mask)
		return out

	default:
		out = append(out, 0x17, 0x03, 0x03)
		out = binary.BigEndian.AppendUint16(out, uint16(bodyLen))
		out = binary.BigEndian.AppendUint16(out, markerOrLen)
		out = append(out, payload...)
		out = AppendShapePad(out, padLen)
		return out
	}
}

func readGrammarFrame(r io.Reader, g WireGrammar, rseed *uint32, rxWire func(int64), buf *[]byte) (markerOrLen uint16, payload []byte, err error) {
	var bodyLen int
	switch g {
	case GrammarHTTP2Data:
		var hdr [9]byte
		if _, err = io.ReadFull(r, hdr[:]); err != nil {
			return 0, nil, err
		}
		rxWire(9)
		bodyLen = int(hdr[0])<<16 | int(hdr[1])<<8 | int(hdr[2])
		if bodyLen < 2 || bodyLen > framedWireTarget {
			return 0, nil, errGrammarBadFrame
		}
		if cap(*buf) < bodyLen {
			*buf = make([]byte, bodyLen)
		}
		rec := (*buf)[:bodyLen]
		if _, err = io.ReadFull(r, rec); err != nil {
			return 0, nil, err
		}
		rxWire(int64(bodyLen))
		return binary.BigEndian.Uint16(rec[0:2]), rec[2:], nil

	case GrammarMaskedTLS:
		var hdr [5]byte
		if _, err = io.ReadFull(r, hdr[:]); err != nil {
			return 0, nil, err
		}
		rxWire(5)
		if hdr[0] != 0x17 || hdr[1] != 0x03 {
			return 0, nil, errGrammarBadFrame
		}
		wireBody := int(binary.BigEndian.Uint16(hdr[3:5]))
		if wireBody < 4 || wireBody > framedWireTarget+2 {
			return 0, nil, errGrammarBadFrame
		}
		if cap(*buf) < wireBody {
			*buf = make([]byte, wireBody)
		}
		rec := (*buf)[:wireBody]
		if _, err = io.ReadFull(r, rec); err != nil {
			return 0, nil, err
		}
		rxWire(int64(wireBody))
		mask := nextStreamMask(rseed)
		if rec[0] != mask[0] || rec[1] != mask[1] {
			return 0, nil, errGrammarBadFrame
		}
		m16 := binary.BigEndian.Uint16(mask[:2])
		marker := binary.BigEndian.Uint16(rec[2:4]) ^ m16
		xorMask(rec[4:], rec[4:], mask)
		return marker, rec[4:], nil

	case GrammarBurstWebSocket:
		var hdr [2]byte
		if _, err = io.ReadFull(r, hdr[:]); err != nil {
			return 0, nil, err
		}
		rxWire(2)
		if hdr[0] != 0x82 && hdr[0] != 0x8A {
			return 0, nil, errGrammarBadFrame
		}
		if hdr[1]&0x80 == 0 {
			return 0, nil, errGrammarBadFrame
		}
		ln := int(hdr[1] & 0x7F)
		if ln == 126 {
			var ext [2]byte
			if _, err = io.ReadFull(r, ext[:]); err != nil {
				return 0, nil, err
			}
			rxWire(2)
			bodyLen = int(binary.BigEndian.Uint16(ext[:]))
		} else if ln < 126 {
			bodyLen = ln
		} else {
			return 0, nil, errGrammarBadFrame
		}
		if bodyLen < 2 || bodyLen > framedWireTarget {
			return 0, nil, errGrammarBadFrame
		}
		var mask [4]byte
		if _, err = io.ReadFull(r, mask[:]); err != nil {
			return 0, nil, err
		}
		rxWire(4)
		if cap(*buf) < bodyLen {
			*buf = make([]byte, bodyLen)
		}
		rec := (*buf)[:bodyLen]
		if _, err = io.ReadFull(r, rec); err != nil {
			return 0, nil, err
		}
		rxWire(int64(bodyLen))
		xorMask(rec, rec, mask)
		return binary.BigEndian.Uint16(rec[0:2]), rec[2:], nil

	default:
		var hdr [5]byte
		if _, err = io.ReadFull(r, hdr[:]); err != nil {
			return 0, nil, err
		}
		rxWire(5)
		if hdr[0] != 0x17 {
			return 0, nil, errFramedBadRecord
		}
		bodyLen = int(binary.BigEndian.Uint16(hdr[3:5]))
		if bodyLen < 2 || bodyLen > framedWireTarget {
			return 0, nil, errFramedBadRecord
		}
		if cap(*buf) < bodyLen {
			*buf = make([]byte, bodyLen)
		}
		rec := (*buf)[:bodyLen]
		if _, err = io.ReadFull(r, rec); err != nil {
			return 0, nil, err
		}
		rxWire(int64(bodyLen))
		return binary.BigEndian.Uint16(rec[0:2]), rec[2:], nil
	}
}
