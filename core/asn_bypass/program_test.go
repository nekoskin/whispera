package asn_bypass

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

type programCaptureConn struct {
	net.Conn
	writes [][]byte
}

func (c *programCaptureConn) Write(b []byte) (int, error) {
	cp := make([]byte, len(b))
	copy(cp, b)
	c.writes = append(c.writes, cp)
	return len(b), nil
}

func (c *programCaptureConn) Read([]byte) (int, error)         { return 0, nil }
func (c *programCaptureConn) Close() error                     { return nil }
func (c *programCaptureConn) LocalAddr() net.Addr              { return nil }
func (c *programCaptureConn) RemoteAddr() net.Addr             { return nil }
func (c *programCaptureConn) SetDeadline(time.Time) error      { return nil }
func (c *programCaptureConn) SetReadDeadline(time.Time) error  { return nil }
func (c *programCaptureConn) SetWriteDeadline(time.Time) error { return nil }

func makeTestClientHello(sni string) []byte {
	// Build a minimal syntactically valid TLS 1.2/1.3 ClientHello record containing SNI.
	sniBytes := []byte(sni)
	var ext bytes.Buffer
	// SNI extension (type 0x0000)
	ext.Write([]byte{0x00, 0x00})
	sniBodyLen := 2 + 1 + 2 + len(sniBytes)
	ext.Write([]byte{byte(sniBodyLen >> 8), byte(sniBodyLen)})
	listLen := 1 + 2 + len(sniBytes)
	ext.Write([]byte{byte(listLen >> 8), byte(listLen)})
	ext.WriteByte(0x00) // host_name
	ext.Write([]byte{byte(len(sniBytes) >> 8), byte(len(sniBytes))})
	ext.Write(sniBytes)
	// Dummy padding extension so ClientHello is realistic (>120 bytes)
	ext.Write([]byte{0x00, 0x15, 0x00, 0x40})
	ext.Write(make([]byte, 64))

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03}) // legacy_version
	body.Write(make([]byte, 32))   // random
	body.WriteByte(0x00)           // session id len
	body.Write([]byte{0x00, 0x02, 0x13, 0x01}) // cipher suites
	body.Write([]byte{0x01, 0x00})             // compression methods
	extBytes := ext.Bytes()
	body.Write([]byte{byte(len(extBytes) >> 8), byte(len(extBytes))})
	body.Write(extBytes)

	var hs bytes.Buffer
	hs.WriteByte(0x01) // ClientHello
	bl := body.Len()
	hs.Write([]byte{byte(bl >> 16), byte(bl >> 8), byte(bl)})
	hs.Write(body.Bytes())

	return buildTLSRecord(0x16, 0x03, 0x01, hs.Bytes())
}

func reassembleTLSRecords(t *testing.T, writes [][]byte) []byte {
	t.Helper()
	var stream bytes.Buffer
	for _, w := range writes {
		stream.Write(w)
	}
	raw := stream.Bytes()
	var payload bytes.Buffer
	for len(raw) > 0 {
		if len(raw) < 5 || raw[0] != 0x16 {
			t.Fatalf("invalid TLS record header in reassembly: %x", raw[:min(5, len(raw))])
		}
		n := int(binary.BigEndian.Uint16(raw[3:5]))
		if 5+n > len(raw) {
			t.Fatalf("truncated TLS record: need %d have %d", 5+n, len(raw))
		}
		payload.Write(raw[5 : 5+n])
		raw = raw[5+n:]
	}
	return payload.Bytes()
}

func TestProgrammableBypassModesReassembleCleanly(t *testing.T) {
	hello := makeTestClientHello("example.blocked.org")
	origPayload := hello[5:]

	t.Run("TinyFirst", func(t *testing.T) {
		cc := &programCaptureConn{}
		fc := &firstWriteFragConn{
			Conn: cc,
			plan: fragmentPlan{
				splitMode:       SplitModeTinyFirst,
				firstChunkBytes: 2,
				maxRecords:      3,
			},
		}
		if _, err := fc.Write(hello); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if len(cc.writes) < 3 {
			t.Fatalf("expected >=3 writes for TinyFirst, got %d", len(cc.writes))
		}
		if gotFirst := int(binary.BigEndian.Uint16(cc.writes[0][3:5])); gotFirst != 2 {
			t.Fatalf("first TLS record payload length = %d, want 2", gotFirst)
		}
		if !bytes.Equal(reassembleTLSRecords(t, cc.writes), origPayload) {
			t.Fatal("reassembled TinyFirst payload does not match original")
		}
	})

	t.Run("MultiCut_Record", func(t *testing.T) {
		cc := &programCaptureConn{}
		fc := &firstWriteFragConn{
			Conn: cc,
			plan: fragmentPlan{
				splitMode:  SplitModeMultiCut,
				cutPoints:  []int{CutHeader, CutBeforeSNI, CutSNIFirst, CutMidSNI, CutAfterSNI},
				maxRecords: 8,
			},
		}
		if _, err := fc.Write(hello); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if len(cc.writes) < 5 {
			t.Fatalf("expected >=5 record writes, got %d", len(cc.writes))
		}
		// SNI must not appear intact in any single write.
		for i, w := range cc.writes {
			if bytes.Contains(w, []byte("example.blocked.org")) {
				t.Fatalf("write %d still contained full intact SNI", i)
			}
		}
		if !bytes.Equal(reassembleTLSRecords(t, cc.writes), origPayload) {
			t.Fatal("reassembled MultiCut record payload mismatch")
		}
	})

	t.Run("MultiCut_TCPPerChunk", func(t *testing.T) {
		cc := &programCaptureConn{}
		fc := &firstWriteFragConn{
			Conn: cc,
			plan: fragmentPlan{
				splitMode:   SplitModeMultiCut,
				cutPoints:   []int{CutBeforeSNI, CutMidSNI, CutAfterSNI},
				tcpPerChunk: true,
				maxRecords:  6,
			},
		}
		if _, err := fc.Write(hello); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if len(cc.writes) < 4 {
			t.Fatalf("expected >=4 TCP chunks, got %d", len(cc.writes))
		}
		var joined bytes.Buffer
		for _, w := range cc.writes {
			if bytes.Contains(w, []byte("example.blocked.org")) {
				t.Fatal("TCP multi-cut write contained intact SNI")
			}
			joined.Write(w)
		}
		if !bytes.Equal(joined.Bytes(), hello) {
			t.Fatal("joined TCP multi-cut bytes did not match original wire TLS record")
		}
	})

	t.Run("RecordCascade", func(t *testing.T) {
		cc := &programCaptureConn{}
		fc := &firstWriteFragConn{
			Conn: cc,
			plan: fragmentPlan{
				splitMode:  SplitModeRecordCascade,
				cutPoints:  []int{CutBeforeSNI, CutMidSNI, CutAfterSNI},
				maxRecords: 6,
			},
		}
		if _, err := fc.Write(hello); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if len(cc.writes) < 5 {
			t.Fatalf("expected >=5 cascaded writes, got %d", len(cc.writes))
		}
		if !bytes.Equal(reassembleTLSRecords(t, cc.writes), origPayload) {
			t.Fatal("reassembled RecordCascade payload mismatch")
		}
	})
}
