package protocol

import (
	"bytes"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// stubConn is a connection that neither blocks nor talks to anything: the
// verdict under test depends on what crossed the wrapper, not on a peer.
type stubConn struct {
	readErr error
}

func (s *stubConn) Read(b []byte) (int, error) {
	if s.readErr != nil {
		return 0, s.readErr
	}
	return len(b), nil
}
func (s *stubConn) Write(b []byte) (int, error) { return len(b), nil }
func (s *stubConn) Close() error                { return nil }
func (s *stubConn) LocalAddr() net.Addr         { return nil }
func (s *stubConn) RemoteAddr() net.Addr        { return nil }
func (s *stubConn) SetDeadline(time.Time) error { return nil }
func (s *stubConn) SetReadDeadline(t time.Time) error {
	return nil
}
func (s *stubConn) SetWriteDeadline(t time.Time) error { return nil }

type verdict struct {
	calls int
	dur   time.Duration
	bytes int64
	reset bool
}

func newLive(t *testing.T, v *verdict, readErr error) *livenessConn {
	t.Helper()
	c := &livenessConn{
		Conn:    &stubConn{readErr: readErr},
		onReset: func() {},
		onEnd: func(e LiveEnd) {
			v.calls++
			v.dur, v.bytes, v.reset = e.Dur, e.Moved, e.Reset
		},
	}
	c.markEstablished()
	return c
}

func TestLiveEndReportsAResetOnce(t *testing.T) {
	var v verdict
	c := newLive(t, &v, errors.New("read: connection reset by peer"))
	if _, err := c.Read(make([]byte, 10)); err == nil {
		t.Fatal("expected the read to fail")
	}
	c.Close()

	if v.calls != 1 {
		t.Fatalf("got %d verdicts, want exactly one", v.calls)
	}
	if !v.reset {
		t.Error("a censor-looking reset was not reported as one")
	}
}

func TestUnansweredFlowEndsAsItsOwnSymptom(t *testing.T) {
	var got Symptom
	c := &livenessConn{Conn: &stubConn{}, onEnd: func(e LiveEnd) { got = e.Symptom() }}
	c.markEstablished()
	NoteUnanswered(c)
	c.Close()
	if got != SymptomStallUnanswered {
		t.Fatalf("a flow closed for going unanswered ended as %q, want %q", got, SymptomStallUnanswered)
	}
}

func TestMidRecordStallPastVolumeWindowEndsAsUnanswered(t *testing.T) {
	e := LiveEnd{Down: 1 << 20, Stalled: true, MidRecord: true}
	if got := e.Symptom(); got != SymptomStallUnanswered {
		t.Fatalf("mid-record stall at 1 MiB ended as %q, want %q", got, SymptomStallUnanswered)
	}
	clean := LiveEnd{Down: 1 << 20, Stalled: true, MidRecord: false}
	if got := clean.Symptom(); got != SymptomStall {
		t.Fatalf("clean-boundary stall at 1 MiB ended as %q, want %q", got, SymptomStall)
	}
}

type recordingConn struct {
	stubConn
	mu     sync.Mutex
	writes [][]byte
}

func (r *recordingConn) Write(b []byte) (int, error) {
	r.mu.Lock()
	r.writes = append(r.writes, append([]byte(nil), b...))
	r.mu.Unlock()
	return len(b), nil
}

func (r *recordingConn) seen() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([][]byte(nil), r.writes...)
}

func TestPreambleAndHeaderLeaveWithTheFirstData(t *testing.T) {
	rec := &recordingConn{}
	c := &leverConn{Conn: newPendingConn(rec, []byte("pre"), 0)}
	if !QueueWrite(c, []byte("hdr")) {
		t.Fatal("the flow header was not queued behind the preamble")
	}
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write([]byte("more")); err != nil {
		t.Fatal(err)
	}
	got := rec.seen()
	if len(got) != 2 || string(got[0]) != "prehdrhello" || string(got[1]) != "more" {
		t.Fatalf("writes %q, want the preamble, header and first data in one write", got)
	}

	idle := &recordingConn{}
	newPendingConn(idle, []byte("pre"), 0)
	time.Sleep(3 * pendingFlushAfter)
	if got := idle.seen(); len(got) != 1 || string(got[0]) != "pre" {
		t.Fatalf("a connection that never wrote sent %q, want the preamble on its own", got)
	}

	capped := &recordingConn{}
	const recordCap = 4
	cc := newPendingConn(capped, []byte("pre"), recordCap)
	QueueWrite(cc, []byte("hdr"))
	if _, err := cc.Write([]byte("hello")); err != nil {
		t.Fatal(err)
	}
	got = capped.seen()
	if string(bytes.Join(got, nil)) != "prehdrhello" {
		t.Fatalf("capped opening writes %q lost or reordered bytes", got)
	}
	for _, w := range got {
		if len(w) > recordCap {
			t.Fatalf("the preamble, header and first data left as a %d B record, past the opening record cap of %d: %q", len(w), recordCap, got)
		}
	}
}
