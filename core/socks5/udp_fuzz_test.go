package socks5

import (
	"testing"
	"time"

	"github.com/nekoskin/whispera/core/protocol"
)

// FuzzParseUDPHeader feeds arbitrary datagrams to the SOCKS5 UDP header parser.
// The packet comes from whoever can reach the local port, so a malformed one
// must be rejected, not panic the relay.
func FuzzParseUDPHeader(f *testing.F) {
	f.Add([]byte{0, 0, 0, 1, 127, 0, 0, 1, 0, 53})
	f.Add([]byte{0, 0, 0, 3, 5, 'a', 'b', 'c', 'd', 'e', 0, 53})
	f.Add([]byte{0, 0, 0, 4})
	f.Add([]byte{0, 0, 0, 3, 255})

	f.Fuzz(func(t *testing.T, data []byte) {
		host, port, payload, err := parseUDPHeader(data)
		if err != nil {
			return
		}
		if len(payload) > len(data) {
			t.Fatalf("payload %d bytes out of a %d-byte packet", len(payload), len(data))
		}
		_, _ = host, port
	})
}

func TestUDPFlowIsMovedAfterMissingRepliesAtItsOwnPace(t *testing.T) {
	quiet := &udpStream{}
	for i := 0; i < 2*udpUnansweredSends; i++ {
		if quiet.sent() {
			t.Fatal("a flow that never had a reply was moved")
		}
	}

	voice := &udpStream{}
	voice.replied()
	voice.replyGap.Store(int64(20 * time.Millisecond))
	for i := 0; i < 2*udpUnansweredSends; i++ {
		if voice.sent() {
			t.Fatal("a flow was moved while its replies were on time")
		}
	}
	voice.lastReply.Store(time.Now().Add(-udpMissedReplies * 20 * time.Millisecond).UnixNano())
	if !voice.sent() {
		t.Fatalf("a flow answered every 20ms was not moved after %d missed replies", udpMissedReplies)
	}

	sparse := &udpStream{}
	sparse.replied()
	sparse.replyGap.Store(int64(time.Second))
	sparse.lastReply.Store(time.Now().Add(-udpMissedReplies * 20 * time.Millisecond).UnixNano())
	for i := 0; i < 2*udpUnansweredSends; i++ {
		if sparse.sent() {
			t.Fatal("a flow answered once a second was moved after a gap it shows anyway")
		}
	}
	sparse.lastReply.Store(time.Now().Add(-protocol.StreamStallSilence).UnixNano())
	if !sparse.sent() {
		t.Fatal("a sparse flow with no reply past the stall silence was not moved")
	}
}
