package protocol

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestDialRawBoundsPerAttemptTCPConnectTimeout(t *testing.T) {
	// Simulate a blackholed SYN (TCPDialer waits until its ctx expires) while the
	// caller has a full 10s SOCKS5 dial budget. dialRaw must cap the single TCP
	// connect attempt to dialTimeout (~3.5s) instead of consuming all 10s.
	var gotDeadline time.Time
	var hasDeadline bool
	parentCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	d := &clientDialer{
		cfg: &ClientConfig{
			TCPDialer: func(ctx context.Context, network, addr string) (net.Conn, error) {
				gotDeadline, hasDeadline = ctx.Deadline()
				return nil, errors.New("stub fail")
			},
		},
	}

	_, _ = d.dialRaw(parentCtx, "tcp4", "127.0.0.1:443")
	if !hasDeadline {
		t.Fatal("dialRaw did not set a per-attempt deadline on TCPDialer ctx")
	}
	rem := time.Until(gotDeadline)
	if rem > dialTimeout+100*time.Millisecond {
		t.Fatalf("dialRaw deadline = %s, exceeds dialTimeout (%s)", rem, dialTimeout)
	}
	if rem < dialTimeout-500*time.Millisecond {
		t.Fatalf("dialRaw deadline = %s, unexpectedly shorter than dialTimeout (%s)", rem, dialTimeout)
	}
}
