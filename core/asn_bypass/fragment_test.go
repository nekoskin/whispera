package asn_bypass

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

type captureConn struct {
	net.Conn
	records [][]byte
}

func (c *captureConn) Write(p []byte) (int, error) {
	c.records = append(c.records, append([]byte(nil), p...))
	return len(p), nil
}

func buildClientHello(host string, padding int) ([]byte, int, int) {
	var ext bytes.Buffer
	ext.Write([]byte{0x00, 0x00})
	binary.Write(&ext, binary.BigEndian, uint16(5+len(host)))
	binary.Write(&ext, binary.BigEndian, uint16(3+len(host)))
	ext.WriteByte(0x00)
	binary.Write(&ext, binary.BigEndian, uint16(len(host)))
	sniInExt := ext.Len()
	ext.WriteString(host)

	if padding > 0 {
		ext.Write([]byte{0x00, 0x15})
		binary.Write(&ext, binary.BigEndian, uint16(padding))
		ext.Write(make([]byte, padding))
	}

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})
	body.Write(make([]byte, 32))
	body.WriteByte(0x00)
	binary.Write(&body, binary.BigEndian, uint16(2))
	body.Write([]byte{0x13, 0x01})
	body.WriteByte(0x01)
	body.WriteByte(0x00)
	binary.Write(&body, binary.BigEndian, uint16(ext.Len()))
	extAt := body.Len()
	body.Write(ext.Bytes())

	hs := make([]byte, 4, 4+body.Len())
	hs[0] = 0x01
	hs[1] = byte(body.Len() >> 16)
	hs[2] = byte(body.Len() >> 8)
	hs[3] = byte(body.Len())
	hs = append(hs, body.Bytes()...)

	rec := make([]byte, 5, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:], uint16(len(hs)))
	rec = append(rec, hs...)

	sniStart := 4 + extAt + sniInExt
	return rec, sniStart, sniStart + len(host)
}

func TestFragmentSplitsSNI(t *testing.T) {
	for _, padding := range []int{0, 1600} {
		record, sniStart, sniEnd := buildClientHello("www.google.com", padding)
		conn := &captureConn{}
		if err := writeFragmentedTLSRecord(conn, record, fragmentPlan{size: 40, maxRecords: defaultMaxHelloRecords}); err != nil {
			t.Fatalf("padding=%d: %v", padding, err)
		}

		at, split := 0, false
		for i, r := range conn.records {
			if len(r) < 5 {
				t.Fatalf("padding=%d: record %d is shorter than a header", padding, i)
			}
			at += len(r) - 5
			if at > sniStart && at < sniEnd {
				split = true
			}
		}
		if !split {
			t.Fatalf("padding=%d: no record boundary landed inside the SNI (%d..%d), records %d",
				padding, sniStart, sniEnd, len(conn.records))
		}
		if len(conn.records) > defaultMaxHelloRecords {
			t.Fatalf("padding=%d: %d records, budget is %d", padding, len(conn.records), defaultMaxHelloRecords)
		}
	}
}

func TestFragmentCapOverridesTheBudget(t *testing.T) {
	record, _, _ := buildClientHello("www.google.com", 1600)
	want := record[5:]
	const cap = 2
	for attempt := 0; attempt < 200; attempt++ {
		conn := &captureConn{}
		if err := writeFragmentedTLSRecord(conn, record, fragmentPlan{size: 40, maxRecords: defaultMaxHelloRecords, cap: cap}); err != nil {
			t.Fatalf("%v", err)
		}
		if len(conn.records) > cap {
			t.Fatalf("cap=%d but wrote %d records", cap, len(conn.records))
		}
		var got []byte
		for _, r := range conn.records {
			got = append(got, r[5:]...)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("reassembled %d bytes, hello is %d", len(got), len(want))
		}
	}
}

func TestFragmentRespectsRecordBudget(t *testing.T) {
	record, _, _ := buildClientHello("www.google.com", 1600)
	want := record[5:]
	for budget := 1; budget <= defaultMaxHelloRecords; budget++ {
		for attempt := 0; attempt < 200; attempt++ {
			conn := &captureConn{}
			if err := writeFragmentedTLSRecord(conn, record, fragmentPlan{size: 40, maxRecords: budget}); err != nil {
				t.Fatalf("budget=%d: %v", budget, err)
			}
			if len(conn.records) > budget {
				t.Fatalf("budget=%d: wrote %d records", budget, len(conn.records))
			}
			if budget == 1 && len(conn.records) != 1 {
				t.Fatalf("a budget of one must leave in one record, got %d", len(conn.records))
			}
			var got []byte
			for i, r := range conn.records {
				if len(r) < 5 {
					t.Fatalf("budget=%d: record %d is shorter than a header", budget, i)
				}
				if int(binary.BigEndian.Uint16(r[3:5])) != len(r)-5 {
					t.Fatalf("budget=%d: record %d header says %d, body is %d",
						budget, i, binary.BigEndian.Uint16(r[3:5]), len(r)-5)
				}
				got = append(got, r[5:]...)
			}
			if !bytes.Equal(got, want) {
				t.Fatalf("budget=%d: reassembled %d bytes, hello is %d", budget, len(got), len(want))
			}
		}
	}
}

func buildClientHelloLateSNI(host string, leadingPadding int) ([]byte, int, int) {
	var ext bytes.Buffer
	if leadingPadding > 0 {
		ext.Write([]byte{0x00, 0x33})
		binary.Write(&ext, binary.BigEndian, uint16(leadingPadding))
		ext.Write(make([]byte, leadingPadding))
	}
	ext.Write([]byte{0x00, 0x00})
	binary.Write(&ext, binary.BigEndian, uint16(5+len(host)))
	binary.Write(&ext, binary.BigEndian, uint16(3+len(host)))
	ext.WriteByte(0x00)
	binary.Write(&ext, binary.BigEndian, uint16(len(host)))
	sniInExt := ext.Len()
	ext.WriteString(host)

	var body bytes.Buffer
	body.Write([]byte{0x03, 0x03})
	body.Write(make([]byte, 32))
	body.WriteByte(0x00)
	binary.Write(&body, binary.BigEndian, uint16(2))
	body.Write([]byte{0x13, 0x01})
	body.WriteByte(0x01)
	body.WriteByte(0x00)
	binary.Write(&body, binary.BigEndian, uint16(ext.Len()))
	extAt := body.Len()
	body.Write(ext.Bytes())

	hs := make([]byte, 4, 4+body.Len())
	hs[0] = 0x01
	hs[1] = byte(body.Len() >> 16)
	hs[2] = byte(body.Len() >> 8)
	hs[3] = byte(body.Len())
	hs = append(hs, body.Bytes()...)

	rec := make([]byte, 5, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x01
	binary.BigEndian.PutUint16(rec[3:], uint16(len(hs)))
	rec = append(rec, hs...)

	sniStart := 4 + extAt + sniInExt
	return rec, sniStart, sniStart + len(host)
}

func TestFragmentSplitsLateSNIAcrossAllBudgets(t *testing.T) {
	record, sniStart, sniEnd := buildClientHelloLateSNI("medicine.yale.edu", 1600)
	for _, budget := range []int{2, 4, 8} {
		for attempt := 0; attempt < 50; attempt++ {
			conn := &captureConn{}
			if err := writeFragmentedTLSRecord(conn, record, fragmentPlan{size: 40, maxRecords: budget}); err != nil {
				t.Fatalf("budget=%d: %v", budget, err)
			}
			at, split := 0, false
			for _, r := range conn.records {
				at += len(r) - 5
				if at > sniStart && at < sniEnd {
					split = true
				}
			}
			if !split {
				t.Fatalf("budget=%d: late SNI (%d..%d) was not split across %d records", budget, sniStart, sniEnd, len(conn.records))
			}
			if len(conn.records) > budget {
				t.Fatalf("budget=%d: wrote %d records", budget, len(conn.records))
			}
		}
	}
}

func TestFragmentTwoRecordsExceedsMSSOnMiddleSNI(t *testing.T) {
	record, _, _ := buildClientHelloLateSNI("medicine.yale.edu", 400)
	tail := make([]byte, 1300)
	hsLen := len(record) - 9 + len(tail)
	var body bytes.Buffer
	body.Write(record[:5])
	body.Write(record[5:9])
	body.Write(record[9:])
	body.Write(tail)
	full := body.Bytes()
	binary.BigEndian.PutUint16(full[3:5], uint16(len(full)-5))
	full[6] = byte(hsLen >> 16)
	full[7] = byte(hsLen >> 8)
	full[8] = byte(hsLen)

	for attempt := 0; attempt < 50; attempt++ {
		conn := &captureConn{}
		if err := writeFragmentedTLSRecord(conn, full, fragmentPlan{size: 40, maxRecords: 2}); err != nil {
			t.Fatalf("attempt %d: %v", attempt, err)
		}
		if len(conn.records) != 2 {
			t.Fatalf("got %d records, want 2", len(conn.records))
		}
		biggest := max(len(conn.records[0]), len(conn.records[1]))
		if biggest < 1465 {
			t.Fatalf("both records stayed below MSS (%d, %d)", len(conn.records[0]), len(conn.records[1]))
		}
	}
}

func TestTCPSplitPreservesSingleTLSRecordAndSplitsSNI(t *testing.T) {
	for _, builder := range []func(string, int) ([]byte, int, int){buildClientHello, buildClientHelloLateSNI} {
		record, sniStart, sniEnd := builder("medicine.yale.edu", 1600)
		sniWireStart, sniWireEnd := 5+sniStart, 5+sniEnd
		for _, budget := range []int{1, 2, 4, 8} {
			for attempt := 0; attempt < 30; attempt++ {
				conn := &captureConn{}
				if err := writeTCPSplitTLSRecord(conn, record, fragmentPlan{size: 40, maxRecords: budget, splitMode: SplitModeTCP}); err != nil {
					t.Fatalf("budget=%d: %v", budget, err)
				}
				if len(conn.records) > budget {
					t.Fatalf("budget=%d: wrote %d segments", budget, len(conn.records))
				}
				if budget == 1 && len(conn.records) != 1 {
					t.Fatalf("budget=1 wrote %d segments", len(conn.records))
				}
				var reassembled []byte
				at, split := 0, false
				for _, seg := range conn.records {
					reassembled = append(reassembled, seg...)
					at += len(seg)
					if at > sniWireStart && at < sniWireEnd {
						split = true
					}
				}
				if !bytes.Equal(reassembled, record) {
					t.Fatalf("budget=%d: reassembled bytes differ from original single TLS record", budget)
				}
				if budget >= 2 && !split {
					t.Fatalf("budget=%d: SNI (%d..%d) was not split across TCP segments", budget, sniWireStart, sniWireEnd)
				}
			}
		}
	}
}

func TestMixedSplitAndAllPositionsReassembleCleanly(t *testing.T) {
	record, sniStart, sniEnd := buildClientHello("medicine.yale.edu", 1600)
	origPayload := record[5:]

	for _, pos := range []int{SplitPosAuto, SplitPosMidSNI, SplitPosEarly, SplitPosMSSCross, SplitPosLate} {
		for _, mode := range []int{SplitModeRecord, SplitModeTCP, SplitModeMixed} {
			conn := &captureConn{}
			fc := &firstWriteFragConn{
				Conn: conn,
				plan: fragmentPlan{size: 40, maxRecords: 2, splitMode: mode, splitPos: pos},
			}
			if _, err := fc.Write(record); err != nil {
				t.Fatalf("mode=%d pos=%d: %v", mode, pos, err)
			}
			if len(conn.records) < 2 {
				t.Fatalf("mode=%d pos=%d: expected >=2 writes, got %d", mode, pos, len(conn.records))
			}
			var wire []byte
			for _, w := range conn.records {
				wire = append(wire, w...)
			}
			if mode == SplitModeTCP {
				if !bytes.Equal(wire, record) {
					t.Fatalf("tcp mode pos=%d: stream mismatch", pos)
				}
				if pos == SplitPosEarly && len(conn.records[0]) > 10 {
					t.Fatalf("tcp early split wrote %d bytes first", len(conn.records[0]))
				}
				if pos == SplitPosMidSNI {
					first := len(conn.records[0])
					if first <= 5+sniStart || first >= 5+sniEnd {
						t.Fatalf("tcp mid-SNI cut %d outside %d..%d", first, 5+sniStart, 5+sniEnd)
					}
				}
				if pos == SplitPosMSSCross && max(len(conn.records[0]), len(conn.records[1])) < 1460 {
					t.Fatalf("tcp mss-cross stayed below MSS: %d, %d", len(conn.records[0]), len(conn.records[1]))
				}
				continue
			}
			if mode == SplitModeMixed && len(conn.records) < 3 {
				t.Fatalf("mixed mode pos=%d: expected >=3 writes, got %d", pos, len(conn.records))
			}
			var gotPayload []byte
			p := 0
			recs := 0
			for p < len(wire) {
				if p+5 > len(wire) || wire[p] != 0x16 {
					t.Fatalf("mode=%d pos=%d: invalid TLS record header at %d", mode, pos, p)
				}
				recLen := int(binary.BigEndian.Uint16(wire[p+3 : p+5]))
				if p+5+recLen > len(wire) {
					t.Fatalf("mode=%d pos=%d: truncated record at %d", mode, pos, p)
				}
				gotPayload = append(gotPayload, wire[p+5:p+5+recLen]...)
				p += 5 + recLen
				recs++
			}
			if recs != 2 {
				t.Fatalf("mode=%d pos=%d: expected 2 TLS records, got %d", mode, pos, recs)
			}
			if !bytes.Equal(gotPayload, origPayload) {
				t.Fatalf("mode=%d pos=%d: reassembled payload mismatch", mode, pos)
			}
		}
	}
}
