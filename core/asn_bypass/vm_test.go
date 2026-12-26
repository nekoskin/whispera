package asn_bypass

import (
	"bytes"
	"encoding/binary"
	"io"
	"math/rand"
	"net"
	"testing"
	"time"
)

// makeTestClientHello builds a syntactically valid TLS ClientHello record with the given SNI.
func makeVMTestClientHello(sni string, padBytes int) []byte {
	// SNI extension (type 0x0000)
	sniLen := len(sni)
	sniListLen := 3 + sniLen
	sniExtBody := make([]byte, 2+sniListLen)
	binary.BigEndian.PutUint16(sniExtBody[0:], uint16(sniListLen))
	sniExtBody[2] = 0x00 // host_name
	binary.BigEndian.PutUint16(sniExtBody[3:], uint16(sniLen))
	copy(sniExtBody[5:], sni)

	var exts []byte
	exts = append(exts, 0x00, 0x00)
	exts = binary.BigEndian.AppendUint16(exts, uint16(len(sniExtBody)))
	exts = append(exts, sniExtBody...)
	if padBytes > 0 {
		exts = append(exts, 0x00, 0x15) // padding extension
		exts = binary.BigEndian.AppendUint16(exts, uint16(padBytes))
		exts = append(exts, make([]byte, padBytes)...)
	}

	var body []byte
	body = append(body, 0x03, 0x03)       // legacy_version TLS 1.2
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0x00)             // session id len = 0
	body = append(body, 0x00, 0x02, 0x13, 0x01) // cipher suites
	body = append(body, 0x01, 0x00)       // compression methods
	body = binary.BigEndian.AppendUint16(body, uint16(len(exts)))
	body = append(body, exts...)

	// Handshake header: ClientHello (0x01) + 24-bit length
	hs := make([]byte, 4+len(body))
	hs[0] = 0x01
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	return buildTLSRecord(0x16, 0x03, 0x01, hs)
}

// reassembleTLSRecords parses concatenated TLS records back into the combined handshake payload.
func reassembleVMRecords(t *testing.T, wire []byte) ([]byte, int) {
	t.Helper()
	var out []byte
	count := 0
	for len(wire) > 0 {
		if len(wire) < 5 {
			t.Fatalf("truncated TLS record header: %d bytes left", len(wire))
		}
		if wire[0] != 0x16 {
			t.Fatalf("unexpected TLS content type 0x%02x at record %d", wire[0], count)
		}
		n := int(binary.BigEndian.Uint16(wire[3:5]))
		if 5+n > len(wire) {
			t.Fatalf("truncated TLS record body: need %d, have %d", n, len(wire)-5)
		}
		out = append(out, wire[5:5+n]...)
		wire = wire[5+n:]
		count++
	}
	return out, count
}

type recordConn struct {
	net.Conn
	writes [][]byte
}

func (r *recordConn) Write(b []byte) (int, error) {
	cp := append([]byte(nil), b...)
	r.writes = append(r.writes, cp)
	return len(b), nil
}

func TestBypassVM_RealTCP_OOB_PreservesClientHello(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	hello := makeVMTestClientHello("medicine.yale.edu", 128)
	wantPayload := hello[5:]

	recvCh := make(chan []byte, 1)
	errCh := make(chan error, 1)
	go func() {
		srv, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer srv.Close()
		_ = srv.SetReadDeadline(time.Now().Add(3 * time.Second))
		data, err := io.ReadAll(srv)
		if err != nil {
			errCh <- err
			return
		}
		recvCh <- data
	}()

	cli, err := net.DialTimeout("tcp4", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	prog := (&VMProgram{
		Origin: "test",
		Ops: []VMInst{
			{Op: OpSetRecordVer, Arg1: 1}, // 0x0301
			{Op: OpSetSndBuf, Arg1: 2},    // 8KB
			{Op: OpTCPTinyHeader, Arg1: 2},
			{Op: OpCutTLS, Anchor: AnchorByte2},
			{Op: OpSendOOB, Arg1: 'a'},
			{Op: OpPause, Arg1: 2},
			{Op: OpSplitRecordTCP, Anchor: AnchorSNIMid, Arg2: 3},
			{Op: OpPause, Arg1: 2},
			{Op: OpFlushRest, Arg1: 1},
		},
	}).Sanitize(DefaultCaps())

	if err := prog.Validate(DefaultCaps()); err != nil {
		t.Fatalf("Validate failed: %v", err)
	}

	tr, err := prog.Execute(cli, hello, DefaultCaps())
	if err != nil {
		_ = cli.Close()
		t.Fatalf("Execute failed: %v", err)
	}
	_ = cli.Close()

	select {
	case err := <-errCh:
		t.Fatalf("server read err: %v", err)
	case gotWire := <-recvCh:
		gotPayload, recCount := reassembleVMRecords(t, gotWire)
		if !bytes.Equal(gotPayload, wantPayload) {
			t.Fatalf("ClientHello payload mismatch after OOB + VM execution: got %d bytes, want %d bytes", len(gotPayload), len(wantPayload))
		}
		if tr.OOBAttempted != 1 || tr.OOBSent != 1 {
			t.Fatalf("expected OOBAttempted=1 OOBSent=1 on real TCP socket, got %+v", tr)
		}
		if recCount < 3 {
			t.Fatalf("expected >=3 TLS records, got %d (trace=%+v)", recCount, tr)
		}
		if tr.TCPWrites < 5 {
			t.Fatalf("expected >=5 TCP writes (tinyhdr + split + flush), got %d", tr.TCPWrites)
		}
		t.Logf("REAL TCP OOB OK: summary=%s records=%d tcpWrites=%d oobSent=%d", prog.Summary(), recCount, tr.TCPWrites, tr.OOBSent)
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for server read")
	}
}

func TestBypassVM_Fuzz200RandomPrograms_ByteExact(t *testing.T) {
	rng := rand.New(rand.NewSource(42))
	hello := makeVMTestClientHello("cdn.cloudflare.example.org", 1500)
	wantPayload := hello[5:]
	caps := DefaultCaps()

	for i := 0; i < 200; i++ {
		nOps := 1 + rng.Intn(VMMaxOps)
		ops := make([]VMInst, nOps)
		for j := 0; j < nOps; j++ {
			op := VMOpcode(1 + rng.Intn(int(VMOpcodeCount)-1))
			// Avoid real sleeping in fuzz test to keep test fast.
			if op == OpPause {
				op = OpCutTLS
			}
			ops[j] = VMInst{
				Op:     op,
				Anchor: VMAnchor(rng.Intn(int(VMAnchorCount))),
				Arg1:   rng.Intn(20) - 5,
				Arg2:   0,
			}
		}
		prog := (&VMProgram{Ops: ops}).Sanitize(caps)
		if err := prog.Validate(caps); err != nil {
			t.Fatalf("fuzz[%d] Sanitize produced invalid program: %v (%s)", i, err, prog.Summary())
		}

		rc := &recordConn{}
		tr, err := prog.Execute(rc, hello, caps)
		if err != nil {
			t.Fatalf("fuzz[%d] Execute failed: %v (%s)", i, err, prog.Summary())
		}
		var wire bytes.Buffer
		for _, w := range rc.writes {
			wire.Write(w)
		}
		gotPayload, _ := reassembleVMRecords(t, wire.Bytes())
		if !bytes.Equal(gotPayload, wantPayload) {
			t.Fatalf("fuzz[%d] payload corrupted! got %d want %d prog=%s trace=%+v", i, len(gotPayload), len(wantPayload), prog.Summary(), tr)
		}
	}
}

func TestBypassVM_CapabilitiesEnforced(t *testing.T) {
	p := &VMProgram{
		Ops: []VMInst{
			{Op: OpFakeTTL, Arg1: 4},
			{Op: OpCutTLS, Anchor: AnchorSNIMid},
		},
	}
	if err := p.Validate(DefaultCaps()); err == nil {
		t.Fatal("expected Validate(DefaultCaps()) to reject L3 OpFakeTTL")
	}
	if err := p.Validate(DefaultCaps() | CapL3Raw); err != nil {
		t.Fatalf("expected Validate(DefaultCaps()|CapL3Raw) to accept OpFakeTTL, got %v", err)
	}
	sanitized := p.Sanitize(DefaultCaps())
	for _, op := range sanitized.Ops {
		if op.Op == OpFakeTTL {
			t.Fatal("Sanitize(DefaultCaps()) did not strip unsupported L3 OpFakeTTL")
		}
	}
}
