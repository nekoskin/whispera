package relay

import (
	"bytes"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/nekoskin/whispera/core/protocol"
)

func TestServeMigratablePreservesBidirectionalStreamAcrossMigrations(t *testing.T) {
	oldCap := migrateCap
	migrateCap = 256
	defer func() { migrateCap = oldCap }()

	srv := &Server{flows: newFlowTable()}
	token := []byte("0123456789abcdef")

	targetSrv, targetPeer := net.Pipe()
	defer targetPeer.Close()

	go func() {
		buf := make([]byte, 64)
		n, err := targetPeer.Read(buf)
		if err != nil {
			return
		}
		reply1 := bytes.Repeat([]byte("A"), 600)
		_, _ = targetPeer.Write(append(buf[:n], reply1...))

		n, err = targetPeer.Read(buf)
		if err != nil {
			return
		}
		reply2 := bytes.Repeat([]byte("B"), 400)
		_, _ = targetPeer.Write(append(buf[:n], reply2...))
		_ = targetPeer.Close()
	}()

	c1, s1 := net.Pipe()
	defer c1.Close()
	firstRelease := make(chan struct{})
	srv.serveMigratable(protocol.NewFramedConn(s1, nil), targetSrv, "u1", token, firstRelease)

	clientFramed := protocol.NewFramedConn(c1, nil)
	var curConn net.Conn = c1
	resumes := 0
	var releases []chan struct{}
	releases = append(releases, firstRelease)

	migrateClient := func() {
		resumes++
		nc, ns := net.Pipe()
		done := make(chan struct{})
		releases = append(releases, done)
		go func() {
			defer close(done)
			defer ns.Close()
			if !srv.resume("u1", token, protocol.NewFramedConn(ns, nil)) {
				t.Errorf("resume %d rejected", resumes)
			}
		}()
		_ = clientFramed.Migrate()
		_ = curConn.Close()
		curConn = nc
		clientFramed = protocol.NewFramedConn(nc, nil)
	}

	readExact := func(want int) []byte {
		out := make([]byte, 0, want)
		tmp := make([]byte, 128)
		for len(out) < want {
			n, err := clientFramed.Read(tmp)
			if n > 0 {
				out = append(out, tmp[:n]...)
			}
			if errors.Is(err, protocol.ErrMigrate) {
				migrateClient()
				continue
			}
			if err != nil {
				t.Fatalf("read failed after %d/%d bytes: %v", len(out), want, err)
			}
		}
		return out
	}

	if _, err := clientFramed.Write([]byte("ping1:")); err != nil {
		t.Fatalf("write ping1: %v", err)
	}
	got1 := readExact(len("ping1:") + 600)
	if !bytes.HasPrefix(got1, []byte("ping1:")) || resumes < 2 {
		t.Fatalf("round 1 got len=%d resumes=%d", len(got1), resumes)
	}

	if _, err := clientFramed.Write([]byte("ping2:")); err != nil {
		t.Fatalf("write ping2 after migration: %v", err)
	}
	got2 := readExact(len("ping2:") + 400)
	if !bytes.HasPrefix(got2, []byte("ping2:")) {
		t.Fatalf("round 2 did not receive post-migration upstream echo: %q", got2[:min(16, len(got2))])
	}

	_ = clientFramed.EndStream()
	_ = curConn.Close()
	_ = s1.Close()

	for i, ch := range releases {
		select {
		case <-ch:
		case <-time.After(2 * time.Second):
			t.Fatalf("segment %d release hung", i)
		}
	}
}

func TestServeMigratableLegacyOneWayClientFinishesDownload(t *testing.T) {
	oldCap := migrateCap
	migrateCap = 128
	defer func() { migrateCap = oldCap }()

	srv := &Server{flows: newFlowTable()}
	token := []byte("fedcba9876543210")

	targetSrv, targetPeer := net.Pipe()
	payload := bytes.Repeat([]byte("Z"), 350)
	go func() {
		buf := make([]byte, 16)
		_, _ = targetPeer.Read(buf)
		_, _ = targetPeer.Write(payload)
		_ = targetPeer.Close()
	}()

	c1, s1 := net.Pipe()
	firstRelease := make(chan struct{})
	srv.serveMigratable(protocol.NewFramedConn(s1, nil), targetSrv, "u2", token, firstRelease)

	clientFramed := protocol.NewFramedConn(c1, nil)
	curConn := c1
	if _, err := clientFramed.Write([]byte("GET")); err != nil {
		t.Fatal(err)
	}

	var got []byte
	tmp := make([]byte, 64)
	for {
		n, err := clientFramed.Read(tmp)
		if n > 0 {
			got = append(got, tmp[:n]...)
		}
		if errors.Is(err, protocol.ErrMigrate) {
			_ = curConn.Close()
			nc, ns := net.Pipe()
			go func() {
				defer ns.Close()
				srv.resume("u2", token, protocol.NewFramedConn(ns, nil))
			}()
			curConn = nc
			clientFramed = protocol.NewFramedConn(nc, nil)
			continue
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("read: %v", err)
		}
	}
	_ = curConn.Close()
	_ = s1.Close()

	if !bytes.Equal(got, payload) {
		t.Fatalf("got %d bytes, want %d", len(got), len(payload))
	}
	select {
	case <-firstRelease:
	case <-time.After(2 * time.Second):
		t.Fatal("first segment release hung")
	}
}

func TestCapTableAdaptsWithAIMDAndCeiling(t *testing.T) {
	caps := newCapTable()
	now := time.Unix(1_800_000_000, 0)
	caps.now = func() time.Time { return now }

	if got := caps.current("u1"); got != migrateCapDefault {
		t.Fatalf("start cap = %d, want %d", got, migrateCapDefault)
	}
	for range migrateGrowEvery {
		caps.noteOK("u1", migrateCapDefault)
	}
	grown := caps.current("u1")
	if grown != migrateCapDefault+migrateCapStep {
		t.Fatalf("after %d clean segments cap = %d, want %d", migrateGrowEvery, grown, migrateCapDefault+migrateCapStep)
	}

	caps.noteFail("u1", grown)
	cut := caps.current("u1")
	if cut != max(migrateCapMin, grown/2) {
		t.Fatalf("after fail cap = %d, want %d", cut, max(migrateCapMin, grown/2))
	}
	for range migrateGrowEvery * 10 {
		caps.noteOK("u1", caps.current("u1"))
	}
	if capped := caps.current("u1"); capped > grown-migrateCapStep {
		t.Fatalf("cap %d exceeded ceiling %d before cooldown", capped, grown-migrateCapStep)
	}

	now = now.Add(migrateCeilTTL + time.Second)
	for range migrateGrowEvery * 4 {
		caps.noteOK("u1", caps.current("u1"))
	}
	if lifted := caps.current("u1"); lifted <= grown-migrateCapStep {
		t.Fatalf("cap %d stayed stuck at ceiling after cooldown", lifted)
	}
}
