package tunnel

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/nekoskin/whispera/core/protocol"
)

func TestKeepAliveStreamMigratesBidirectionallyAfterDialCtxCanceled(t *testing.T) {
	c1, s1 := tcpPair(t)
	c2, s2 := tcpPair(t)
	defer s1.Close()
	defer s2.Close()

	mgrCtx, mgrCancel := context.WithCancel(context.Background())
	defer mgrCancel()

	streamCtx, streamCancel := context.WithCancel(mgrCtx)
	base := newDecoyLeaveConn(c1)
	framed := protocol.NewFramedConn(base, nil)

	resumed := make(chan struct{}, 1)
	ks := &keepAliveStream{
		Conn:   base,
		up:     framed,
		down:   framed,
		base:   base,
		token:  bytes.Repeat([]byte{0x42}, protocol.FlowTokenLen),
		ctx:    streamCtx,
		cancel: streamCancel,
		resumeDial: func(ctx context.Context) (net.Conn, error) {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			resumed <- struct{}{}
			return c2, nil
		},
	}

	serverDone := make(chan error, 1)
	go func() {
		f1 := protocol.NewFramedConn(s1, nil)
		if _, err := f1.Write([]byte("part1-")); err != nil {
			serverDone <- err
			return
		}
		if err := f1.Migrate(); err != nil {
			serverDone <- err
			return
		}

		hdr := make([]byte, 3+protocol.FlowTokenLen)
		if _, err := io.ReadFull(s2, hdr); err != nil {
			serverDone <- err
			return
		}

		buf := make([]byte, 16)
		if _, err := f1.Read(buf); !errors.Is(err, protocol.ErrMigrate) {
			serverDone <- errors.New("old segment did not receive client migrate frame")
			return
		}

		f2 := protocol.NewFramedConn(s2, nil)
		if _, err := f2.Write([]byte("part2")); err != nil {
			serverDone <- err
			return
		}
		n, err := f2.Read(buf)
		if err != nil {
			serverDone <- err
			return
		}
		if string(buf[:n]) != "after-migrate" {
			serverDone <- errors.New("unexpected upstream payload after migrate")
			return
		}
		serverDone <- f2.EndStream()
	}()

	got := make([]byte, len("part1-part2"))
	if _, err := io.ReadFull(ks, got); err != nil {
		t.Fatalf("read across migrate: %v", err)
	}
	if string(got) != "part1-part2" {
		t.Fatalf("got %q, want %q", got, "part1-part2")
	}
	select {
	case <-resumed:
	default:
		t.Fatal("resumeDial was not called")
	}

	if _, err := ks.Write([]byte("after-migrate")); err != nil {
		t.Fatalf("write after migrate: %v", err)
	}
	if err := <-serverDone; err != nil {
		t.Fatalf("server side failed: %v", err)
	}
	_ = ks.Close()
}

func TestKeepAliveStreamCloseCancelsInFlightMigrate(t *testing.T) {
	c1, s1 := tcpPair(t)
	defer s1.Close()

	streamCtx, streamCancel := context.WithCancel(context.Background())
	base := newDecoyLeaveConn(c1)
	framed := protocol.NewFramedConn(base, nil)

	dialStarted := make(chan struct{})
	ks := &keepAliveStream{
		Conn:   base,
		up:     framed,
		down:   framed,
		base:   base,
		token:  bytes.Repeat([]byte{0x11}, protocol.FlowTokenLen),
		ctx:    streamCtx,
		cancel: streamCancel,
		resumeDial: func(ctx context.Context) (net.Conn, error) {
			close(dialStarted)
			<-ctx.Done()
			return nil, ctx.Err()
		},
	}

	go func() {
		f1 := protocol.NewFramedConn(s1, nil)
		_ = f1.Migrate()
	}()

	readErr := make(chan error, 1)
	go func() {
		_, err := ks.Read(make([]byte, 16))
		readErr <- err
	}()

	<-dialStarted
	_ = ks.Close()

	select {
	case err := <-readErr:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("migrate err = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Close did not cancel in-flight migrate")
	}
}

func TestIdleSetTakeFreshSkipsReusedConns(t *testing.T) {
	var s idleSet
	reusedC, reusedPeer := tcpPair(t)
	freshC, freshPeer := tcpPair(t)
	defer reusedPeer.Close()
	defer freshPeer.Close()

	s.putFresh(freshC)
	s.put(reusedC)

	got := s.takeFresh(func(net.Conn) bool { return true })
	if got != freshC {
		t.Fatalf("takeFresh returned %v, want fresh conn", got)
	}
	if again := s.takeFresh(func(net.Conn) bool { return true }); again != nil {
		t.Fatalf("takeFresh returned reused conn %v, want nil", again)
	}
	got.Close()
	s.closeAll()
}

func TestModeSelectorAdaptsDownstreamCapToObservedFreeze(t *testing.T) {
	var ms modeSelector
	if got := ms.downCapFor("home"); got != downstreamCapDefault {
		t.Fatalf("initial downCap = %d, want %d", got, downstreamCapDefault)
	}
	ms.sawVolumeFreezeAt("home", 14<<10)
	if got := ms.downCapFor("home"); got != 9<<10 {
		t.Fatalf("after 14KB freeze downCap = %d, want %d", got, 9<<10)
	}
	ms.sawVolumeFreezeAt("home", 8<<10)
	if got := ms.downCapFor("home"); got != downstreamCapMin {
		t.Fatalf("after 8KB freeze downCap = %d, want floor %d", got, downstreamCapMin)
	}
}

func TestModeSelectorProactiveCapSetsSafeThreshold(t *testing.T) {
	var ms modeSelector
	if ms.volumeFrozen("proactive") {
		t.Fatal("fresh network must not start frozen")
	}
	ms.proactiveCap("proactive", 20<<10)
	if !ms.volumeFrozen("proactive") {
		t.Fatal("proactiveCap should activate volume-freeze protection")
	}
	if got := ms.downCapFor("proactive"); got >= 20<<10 || got < downstreamCapMin {
		t.Fatalf("proactive downCap = %d, want safe cap below 20KB", got)
	}
}

func TestModeSelectorApplyHintSeedsLeader(t *testing.T) {
	var ms modeSelector
	ms.applyHint("hint-net", protocol.ModeAdvice{Mode: protocol.ModeMux, Confidence: 0.85})
	if !ms.volumeFrozen("hint-net") {
		t.Fatal("high-confidence mux hint should activate non-reuse mode selection")
	}
	if got := ms.networkLocked("hint-net").leader; got != modeMux {
		t.Fatalf("leader = %v, want %v", got, modeMux)
	}
}
