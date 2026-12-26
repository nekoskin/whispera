package protocol

import (
	"bytes"
	"context"
	"crypto/hmac"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	utls "github.com/refraction-networking/utls"
)

const (
	DefaultHTTPPollPath = "/api/v1/sync"

	httpPollSessionHeader = "X-Session-Id"
	httpPollSeqHeader     = "X-Seq"
	httpPollStateHeader   = "X-Poll-State"
	httpPollDataHeader    = "X-Poll-Data"

	httpPollMaxWriteBody    = 512 << 10        // max uplink bytes per POST (under 1 MiB CDN/nginx body caps)
	httpPollMaxGetWriteBody = 4 << 10          // max raw uplink bytes per GET header (~5.5 KiB base64url, safe under 8 KiB CDN limits)
	httpPollGetWriteConc    = 4                // concurrent pipelined GET uplink streams over HTTP/2
	httpPollMaxReadBody     = 1 << 20          // max downlink bytes per 200 OK
	httpPollMaxBufBytes     = 4 << 20          // per-direction session buffer cap
	httpPollMaxOutOfOrder   = 32               // max buffered out-of-order write chunks
	httpPollHoldDefault     = 12 * time.Second // safe under CDN / API Gateway 30-60s upstream timeouts
	httpPollCoalesceDelay   = 2 * time.Millisecond
	httpPollIdleTimeout     = 90 * time.Second
	httpPollSweepEvery      = 30 * time.Second
	httpPollRequestWindow   = 30 * time.Second
)

func normalizeHTTPPollPath(p string) string {
	p = strings.TrimSpace(p)
	if p == "" {
		return DefaultHTTPPollPath
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return p
}

func httpPollStepToken(authKey []byte, mode, sidHex string, seq uint64) string {
	mac := hmac.New(sha256.New, authKey)
	mac.Write([]byte("httppoll:"))
	mac.Write([]byte(mode))
	mac.Write([]byte(":"))
	mac.Write([]byte(sidHex))
	mac.Write([]byte(":"))
	mac.Write([]byte(strconv.FormatUint(seq, 10)))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func verifyHTTPPollStepToken(authKey []byte, mode, sidHex string, seq uint64, got string) bool {
	want := httpPollStepToken(authKey, mode, sidHex, seq)
	return hmac.Equal([]byte(want), []byte(got))
}

func setHTTPPollNoCacheHeaders(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
	w.Header().Set("Pragma", "no-cache")
	w.Header().Set("X-Accel-Buffering", "no")
	w.Header().Set("Content-Type", "application/octet-stream")
}

// =============================================================================
// Server-side HTTP-Poll Hub & Session
// =============================================================================

type httpPollHub struct {
	mu       sync.Mutex
	sessions map[string]*httpPollServerSession
	hold     time.Duration
	path     string
	closed   bool
}

func newHTTPPollHub(ctx context.Context, cfg *ServerConfig) *httpPollHub {
	path := DefaultHTTPPollPath
	if cfg != nil {
		path = normalizeHTTPPollPath(cfg.HTTPPollPath)
	}
	h := &httpPollHub{
		sessions: make(map[string]*httpPollServerSession),
		hold:     httpPollHoldDefault,
		path:     path,
	}
	if ctx != nil {
		go h.reapLoop(ctx)
	}
	return h
}

func (h *httpPollHub) reapLoop(ctx context.Context) {
	ticker := time.NewTicker(httpPollSweepEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			h.closeAll()
			return
		case <-ticker.C:
			h.sweepIdle()
		}
	}
}

func (h *httpPollHub) sweepIdle() {
	now := time.Now().UnixNano()
	var expired []*httpPollServerSession
	h.mu.Lock()
	for sid, s := range h.sessions {
		if time.Duration(now-s.lastActive.Load()) > httpPollIdleTimeout {
			delete(h.sessions, sid)
			expired = append(expired, s)
		}
	}
	h.mu.Unlock()
	for _, s := range expired {
		_ = s.Close()
	}
}

func (h *httpPollHub) closeAll() {
	h.mu.Lock()
	h.closed = true
	all := make([]*httpPollServerSession, 0, len(h.sessions))
	for sid, s := range h.sessions {
		delete(h.sessions, sid)
		all = append(all, s)
	}
	h.mu.Unlock()
	for _, s := range all {
		_ = s.Close()
	}
}

func (h *httpPollHub) get(sid string) *httpPollServerSession {
	h.mu.Lock()
	s := h.sessions[sid]
	h.mu.Unlock()
	return s
}

func (h *httpPollHub) remove(sid string, s *httpPollServerSession) {
	h.mu.Lock()
	if h.sessions[sid] == s {
		delete(h.sessions, sid)
	}
	h.mu.Unlock()
}

type httpPollAddr string

func (a httpPollAddr) Network() string { return "http-poll" }
func (a httpPollAddr) String() string  { return string(a) }

type httpPollServerSession struct {
	hub        *httpPollHub
	sidHex     string
	authKey    []byte
	localAddr  net.Addr
	remoteAddr net.Addr
	lastActive atomic.Int64

	// Uplink (client POSTs -> app Reads from this conn)
	rxMu       sync.Mutex
	rxBuf      bytes.Buffer
	rxNextSeq  uint64
	rxPending  map[uint64][]byte
	rxNotify   chan struct{}
	rxDeadline atomic.Int64

	// Downlink (app Writes to this conn -> server returns in poll response)
	txMu        sync.Mutex
	txBuf       bytes.Buffer
	txNotify    chan struct{}
	txSpace     chan struct{}
	txDeadline  atomic.Int64
	lastReadSeq uint64

	closeOnce sync.Once
	closedCh  chan struct{}
}

func newHTTPPollServerSession(hub *httpPollHub, sidHex string, authKey []byte, remote string) *httpPollServerSession {
	s := &httpPollServerSession{
		hub:        hub,
		sidHex:     sidHex,
		authKey:    authKey,
		localAddr:  httpPollAddr("http-poll:local"),
		remoteAddr: httpPollAddr(remote),
		rxNextSeq:  1,
		rxPending:  make(map[uint64][]byte),
		rxNotify:   make(chan struct{}, 1),
		txNotify:   make(chan struct{}, 1),
		txSpace:    make(chan struct{}, 1),
		closedCh:   make(chan struct{}),
	}
	s.touch()
	return s
}

func (s *httpPollServerSession) touch() {
	s.lastActive.Store(time.Now().UnixNano())
}

func (s *httpPollServerSession) isClosed() bool {
	select {
	case <-s.closedCh:
		return true
	default:
		return false
	}
}

func (s *httpPollServerSession) enqueueUplink(seq uint64, data []byte) error {
	s.touch()
	s.rxMu.Lock()
	defer s.rxMu.Unlock()
	if s.isClosed() {
		return net.ErrClosed
	}
	if seq < s.rxNextSeq {
		// Duplicate/retransmitted chunk — acknowledge idempotently.
		return nil
	}
	if seq > s.rxNextSeq {
		if len(s.rxPending) >= httpPollMaxOutOfOrder {
			return errors.New("too many out-of-order chunks")
		}
		cp := make([]byte, len(data))
		copy(cp, data)
		s.rxPending[seq] = cp
		return nil
	}
	if s.rxBuf.Len()+len(data) > httpPollMaxBufBytes {
		return errors.New("rx buffer full")
	}
	s.rxBuf.Write(data)
	s.rxNextSeq++
	for {
		next, ok := s.rxPending[s.rxNextSeq]
		if !ok {
			break
		}
		delete(s.rxPending, s.rxNextSeq)
		s.rxBuf.Write(next)
		s.rxNextSeq++
	}
	select {
	case s.rxNotify <- struct{}{}:
	default:
	}
	return nil
}

func (s *httpPollServerSession) Read(p []byte) (int, error) {
	for {
		s.rxMu.Lock()
		if s.rxBuf.Len() > 0 {
			n, err := s.rxBuf.Read(p)
			s.rxMu.Unlock()
			s.touch()
			return n, err
		}
		s.rxMu.Unlock()

		if s.isClosed() {
			return 0, io.EOF
		}

		var timer *time.Timer
		var deadlineCh <-chan time.Time
		if dl := s.rxDeadline.Load(); dl > 0 {
			wait := time.Until(time.Unix(0, dl))
			if wait <= 0 {
				return 0, osTimeoutErr{}
			}
			timer = time.NewTimer(wait)
			deadlineCh = timer.C
		}

		select {
		case <-s.rxNotify:
			if timer != nil {
				timer.Stop()
			}
		case <-s.closedCh:
			if timer != nil {
				timer.Stop()
			}
			s.rxMu.Lock()
			if s.rxBuf.Len() > 0 {
				n, err := s.rxBuf.Read(p)
				s.rxMu.Unlock()
				return n, err
			}
			s.rxMu.Unlock()
			return 0, io.EOF
		case <-deadlineCh:
			return 0, osTimeoutErr{}
		}
	}
}

func (s *httpPollServerSession) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	written := 0
	for len(p) > 0 {
		if s.isClosed() {
			return written, net.ErrClosed
		}
		s.txMu.Lock()
		avail := httpPollMaxBufBytes - s.txBuf.Len()
		if avail > 0 {
			take := len(p)
			if take > avail {
				take = avail
			}
			s.txBuf.Write(p[:take])
			p = p[take:]
			written += take
			s.txMu.Unlock()
			s.touch()
			select {
			case s.txNotify <- struct{}{}:
			default:
			}
			continue
		}
		s.txMu.Unlock()

		var timer *time.Timer
		var deadlineCh <-chan time.Time
		if dl := s.txDeadline.Load(); dl > 0 {
			wait := time.Until(time.Unix(0, dl))
			if wait <= 0 {
				return written, osTimeoutErr{}
			}
			timer = time.NewTimer(wait)
			deadlineCh = timer.C
		}
		select {
		case <-s.txSpace:
			if timer != nil {
				timer.Stop()
			}
		case <-s.closedCh:
			if timer != nil {
				timer.Stop()
			}
			return written, net.ErrClosed
		case <-deadlineCh:
			return written, osTimeoutErr{}
		}
	}
	return written, nil
}

func (s *httpPollServerSession) drainDownlink(ctx context.Context, hold time.Duration) ([]byte, bool) {
	s.touch()
	pop := func() []byte {
		s.txMu.Lock()
		defer s.txMu.Unlock()
		if s.txBuf.Len() == 0 {
			return nil
		}
		n := s.txBuf.Len()
		if n > httpPollMaxReadBody {
			n = httpPollMaxReadBody
		}
		out := make([]byte, n)
		_, _ = s.txBuf.Read(out)
		select {
		case s.txSpace <- struct{}{}:
		default:
		}
		return out
	}

	if data := pop(); len(data) > 0 {
		return data, false
	}
	if s.isClosed() {
		return nil, true
	}

	timer := time.NewTimer(hold)
	defer timer.Stop()

	for {
		select {
		case <-s.txNotify:
			// Tiny coalesce window to bundle adjacent small writes into one HTTP response.
			s.txMu.Lock()
			bufLen := s.txBuf.Len()
			s.txMu.Unlock()
			if bufLen == 0 {
				if s.isClosed() {
					return nil, true
				}
				// Stale signal from data already popped by an earlier poll; keep waiting.
				continue
			}
			if bufLen < 32<<10 {
				coalesce := time.NewTimer(httpPollCoalesceDelay)
				select {
				case <-coalesce.C:
				case <-ctx.Done():
					coalesce.Stop()
				case <-s.closedCh:
					coalesce.Stop()
				}
			}
			if data := pop(); len(data) > 0 {
				return data, false
			}
			if s.isClosed() {
				return nil, true
			}
		case <-s.closedCh:
			data := pop()
			return data, len(data) == 0
		case <-timer.C:
			return nil, false
		case <-ctx.Done():
			return nil, false
		}
	}
}

func (s *httpPollServerSession) Close() error {
	s.closeOnce.Do(func() {
		close(s.closedCh)
		if s.hub != nil {
			s.hub.remove(s.sidHex, s)
		}
	})
	return nil
}

func (s *httpPollServerSession) LocalAddr() net.Addr  { return s.localAddr }
func (s *httpPollServerSession) RemoteAddr() net.Addr { return s.remoteAddr }

func (s *httpPollServerSession) SetDeadline(t time.Time) error {
	_ = s.SetReadDeadline(t)
	_ = s.SetWriteDeadline(t)
	return nil
}

func (s *httpPollServerSession) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		s.rxDeadline.Store(0)
	} else {
		s.rxDeadline.Store(t.UnixNano())
	}
	return nil
}

func (s *httpPollServerSession) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		s.txDeadline.Store(0)
	} else {
		s.txDeadline.Store(t.UnixNano())
	}
	return nil
}

type osTimeoutErr struct{}

func (osTimeoutErr) Error() string   { return "i/o timeout" }
func (osTimeoutErr) Timeout() bool   { return true }
func (osTimeoutErr) Temporary() bool { return true }

// handleHTTPPoll handles CDN-safe short POST requests for the http-poll transport.
// Returns false for any unauthenticated or non-matching request so callers fall
// back seamlessly to serveDecoy (zero active-probing fingerprint).
func handleHTTPPoll(w http.ResponseWriter, r *http.Request, cfg *ServerConfig) bool {
	if cfg == nil || cfg.httpPoll == nil {
		return false
	}
	if r.URL.Path != cfg.httpPoll.path {
		return false
	}
	tokenHdr := r.Header.Get("Authorization")
	if len(tokenHdr) < 8 || !strings.HasPrefix(tokenHdr, "Bearer ") {
		return false
	}
	token := tokenHdr[7:]
	sidHex := strings.TrimSpace(r.Header.Get(httpPollSessionHeader))
	if len(sidHex) != 32 {
		return false
	}
	sessionID, err := hex.DecodeString(sidHex)
	if err != nil || len(sessionID) != 16 {
		return false
	}

	mode := r.URL.Query().Get("m")
	switch mode {
	case "o":
		secret, userID := resolveSecret(cfg, token, sessionID)
		if secret == nil {
			return false
		}
		if !cfg.consumeToken(token) {
			return false
		}
		if cfg.OnConn == nil {
			return false
		}
		keys := DeriveKeys(secret)
		sess := newHTTPPollServerSession(cfg.httpPoll, sidHex, keys.Auth, r.RemoteAddr)
		cfg.httpPoll.mu.Lock()
		if cfg.httpPoll.closed {
			cfg.httpPoll.mu.Unlock()
			return false
		}
		if old := cfg.httpPoll.sessions[sidHex]; old != nil {
			_ = old.Close()
		}
		cfg.httpPoll.sessions[sidHex] = sess
		cfg.httpPoll.mu.Unlock()

		traceLog.Infow("http-poll session opened", "user", userID, "remote", r.RemoteAddr)
		go cfg.OnConn(AcceptedConn{
			Conn:      sess,
			UserID:    userID,
			SessionID: sessionID,
			Secret:    secret,
		})
		setHTTPPollNoCacheHeaders(w)
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusOK)
		return true

	case "w":
		sess := cfg.httpPoll.get(sidHex)
		if sess == nil {
			return false
		}
		seq, err := strconv.ParseUint(r.Header.Get(httpPollSeqHeader), 10, 64)
		if err != nil || seq == 0 {
			return false
		}
		if !verifyHTTPPollStepToken(sess.authKey, "w", sidHex, seq, token) {
			return false
		}
		var body []byte
		if r.Method == http.MethodGet {
			enc := strings.Join(r.Header.Values(httpPollDataHeader), "")
			if len(enc) > 0 {
				var derr error
				body, derr = base64.RawURLEncoding.DecodeString(enc)
				if derr != nil || len(body) > httpPollMaxWriteBody {
					w.WriteHeader(http.StatusBadRequest)
					return true
				}
			}
		} else {
			body, err = io.ReadAll(io.LimitReader(r.Body, httpPollMaxWriteBody+1))
			if err != nil || len(body) > httpPollMaxWriteBody {
				w.WriteHeader(http.StatusRequestEntityTooLarge)
				return true
			}
		}
		if len(body) > 0 {
			if err := sess.enqueueUplink(seq, body); err != nil {
				w.WriteHeader(http.StatusGone)
				return true
			}
		}
		setHTTPPollNoCacheHeaders(w)
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusOK)
		return true

	case "r":
		sess := cfg.httpPoll.get(sidHex)
		if sess == nil {
			setHTTPPollNoCacheHeaders(w)
			w.Header().Set(httpPollStateHeader, "closed")
			w.WriteHeader(http.StatusNoContent)
			return true
		}
		seq, err := strconv.ParseUint(r.Header.Get(httpPollSeqHeader), 10, 64)
		if err != nil || seq == 0 {
			return false
		}
		if !verifyHTTPPollStepToken(sess.authKey, "r", sidHex, seq, token) {
			return false
		}
		data, closed := sess.drainDownlink(r.Context(), cfg.httpPoll.hold)
		setHTTPPollNoCacheHeaders(w)
		if closed && len(data) == 0 {
			w.Header().Set(httpPollStateHeader, "closed")
			w.WriteHeader(http.StatusNoContent)
			return true
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		w.WriteHeader(http.StatusOK)
		if len(data) > 0 {
			_, _ = w.Write(data)
		}
		return true

	case "c":
		sess := cfg.httpPoll.get(sidHex)
		if sess == nil {
			return false
		}
		if !verifyHTTPPollStepToken(sess.authKey, "c", sidHex, 0, token) {
			return false
		}
		_ = sess.Close()
		setHTTPPollNoCacheHeaders(w)
		w.Header().Set("Content-Length", "0")
		w.WriteHeader(http.StatusOK)
		return true

	default:
		return false
	}
}

// =============================================================================
// Client-side HTTP-Poll Dialer & net.Conn
// =============================================================================

type httpPollClientConn struct {
	client     *http.Client
	baseURL    string
	hostHeader string
	sidHex     string
	authKey    []byte
	useGet     bool
	localAddr  net.Addr
	remoteAddr net.Addr

	// Downlink (poll responses -> client Read)
	rxMu       sync.Mutex
	rxBuf      bytes.Buffer
	rxNotify   chan struct{}
	rxErr      error
	rxDeadline atomic.Int64

	// Uplink (client Write -> POST m=w)
	txMu       sync.Mutex
	txBuf      bytes.Buffer
	txNotify   chan struct{}
	txSpace    chan struct{}
	txDeadline atomic.Int64

	writeSeq atomic.Uint64
	readSeq  atomic.Uint64

	closeOnce sync.Once
	closedCh  chan struct{}
	cancel    context.CancelFunc
}

// utlsHTTPConn adapts *utls.UConn to expose crypto/tls.ConnectionState so
// net/http.Transport observes ALPN ("h2" / "http/1.1") and upgrades to HTTP/2
// automatically while keeping the Chrome uTLS fingerprint on the wire.
type utlsHTTPConn struct {
	*utls.UConn
}

func (c *utlsHTTPConn) ConnectionState() tls.ConnectionState {
	st := c.UConn.ConnectionState()
	return tls.ConnectionState{
		Version:                     st.Version,
		HandshakeComplete:           st.HandshakeComplete,
		DidResume:                   st.DidResume,
		CipherSuite:                 st.CipherSuite,
		NegotiatedProtocol:          st.NegotiatedProtocol,
		ServerName:                  st.ServerName,
		PeerCertificates:            st.PeerCertificates,
		VerifiedChains:              st.VerifiedChains,
		SignedCertificateTimestamps: st.SignedCertificateTimestamps,
		OCSPResponse:                st.OCSPResponse,
		TLSUnique:                   st.TLSUnique,
	}
}

var (
	errHTTPPollRetryHTTP1 = errors.New("whispera: http-poll retry over HTTP/1.1")
	errHTTPPollRetryGet   = errors.New("whispera: http-poll retry over GET-only")
)

func dialUTLSChrome(raw net.Conn, uCfg *utls.Config, allowH2 bool) (*utls.UConn, error) {
	if allowH2 {
		return utls.UClient(raw, uCfg, utls.HelloChrome_Auto), nil
	}
	// HelloChrome_Auto hardcodes ALPN ["h2", "http/1.1"] in its preset spec;
	// patch ALPN to ["http/1.1"] when falling back from HTTP/2 (e.g. after
	// HTTP 421 Misdirected Request during Domain Fronting) while keeping the
	// Chrome TLS ClientHello fingerprint intact.
	spec, err := utls.UTLSIdToSpec(utls.HelloChrome_Auto)
	if err != nil {
		return nil, err
	}
	for i, ext := range spec.Extensions {
		if _, ok := ext.(*utls.ALPNExtension); ok {
			spec.Extensions[i] = &utls.ALPNExtension{AlpnProtocols: []string{"http/1.1"}}
		}
	}
	uConn := utls.UClient(raw, uCfg, utls.HelloCustom)
	if err := uConn.ApplyPreset(&spec); err != nil {
		return nil, err
	}
	return uConn, nil
}

func buildHTTPPollTransport(cfg ClientConfig, rawDial func(context.Context, string, string) (net.Conn, error), addr, sni string, allowH2 bool) *http.Transport {
	tr := &http.Transport{
		MaxIdleConns:        8,
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     60 * time.Second,
		DisableCompression:  true,
		DialContext: func(dctx context.Context, network, _ string) (net.Conn, error) {
			return rawDial(dctx, network, addr)
		},
	}
	if allowH2 {
		tr.ForceAttemptHTTP2 = true
		tr.HTTP2 = &http.HTTP2Config{
			SendPingTimeout: 15 * time.Second,
			PingTimeout:     10 * time.Second,
		}
	} else {
		// Explicitly disable HTTP/2 when retrying over HTTP/1.1.
		tr.TLSNextProto = make(map[string]func(authority string, c *tls.Conn) http.RoundTripper)
	}

	if !cfg.HTTPPollPlain {
		nextProtos := []string{"h2", "http/1.1"}
		if !allowH2 {
			nextProtos = []string{"http/1.1"}
		}
		tr.DialTLSContext = func(dctx context.Context, network, _ string) (net.Conn, error) {
			raw, err := rawDial(dctx, network, addr)
			if err != nil {
				return nil, err
			}
			// Use uTLS Chrome fingerprint with Chrome-native ALPN ("h2", "http/1.1")
			// or ("http/1.1") on 421 fallback. Wrapping in utlsHTTPConn exposes
			// tls.ConnectionState so Go's http.Transport multiplexes poll + write
			// over a single HTTP/2 TCP connection when negotiated, and falls back
			// to HTTP/1.1 keep-alive otherwise.
			uCfg := &utls.Config{
				ServerName:         sni,
				NextProtos:         nextProtos,
				InsecureSkipVerify: cfg.HTTPPollSkipVerify || cfg.ServerCertPin != "" || cfg.ServerIDPub != "",
			}
			if cfg.ServerCertPin != "" || cfg.ServerIDPub != "" {
				uCfg.VerifyPeerCertificate = certVerifier(cfg.ServerCertPin, cfg.ServerIDPub, sni, cfg.OnServerSelPub)
			}
			uConn, err := dialUTLSChrome(raw, uCfg, allowH2)
			if err == nil {
				err = uConn.HandshakeContext(dctx)
			}
			if err != nil {
				raw.Close()
				// Fall back to standard Go crypto/tls if uTLS fails on unusual server config.
				raw2, err2 := rawDial(dctx, network, addr)
				if err2 != nil {
					return nil, err
				}
				tlsCfg := &tls.Config{
					ServerName:         sni,
					NextProtos:         nextProtos,
					InsecureSkipVerify: uCfg.InsecureSkipVerify,
				}
				if cfg.ServerCertPin != "" || cfg.ServerIDPub != "" {
					tlsCfg.VerifyPeerCertificate = certVerifier(cfg.ServerCertPin, cfg.ServerIDPub, sni, cfg.OnServerSelPub)
				}
				tc := tls.Client(raw2, tlsCfg)
				if err2 := tc.HandshakeContext(dctx); err2 != nil {
					raw2.Close()
					return nil, err2
				}
				return tc, nil
			}
			return &utlsHTTPConn{UConn: uConn}, nil
		}
	}
	return tr
}

// DialHTTPPoll opens a bidirectional net.Conn over CDN-safe short HTTPS POST
// requests (HTTP/2 multiplexed when negotiated via ALPN, with automatic
// HTTP/1.1 keep-alive fallback — including on HTTP 421 Misdirected Request
// during Domain Fronting). Works through Russian CDNs (VK Cloud CDN, Yandex
// Cloud CDN, EdgeCenter, Selectel, Timeweb) and API Gateways without requiring
// WebSocket or gRPC. Supports separate TLS SNI (ServerName) and HTTP Host
// (FrontHost).
func DialHTTPPoll(ctx context.Context, cfg ClientConfig) (net.Conn, error) {
	if len(cfg.SharedSecret) != 32 {
		return nil, errors.New("whispera: http-poll requires 32-byte SharedSecret")
	}
	if cfg.ServerAddr == "" {
		return nil, errors.New("whispera: http-poll requires ServerAddr")
	}
	addr := cfg.ServerAddr
	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "443")
	}
	addrHost, _, _ := net.SplitHostPort(addr)
	sni := strings.TrimSpace(cfg.ServerName)
	if sni == "" {
		sni = addrHost
	}
	hostHdr := strings.TrimSpace(cfg.FrontHost)
	if hostHdr == "" {
		hostHdr = sni
	}
	pollPath := normalizeHTTPPollPath(cfg.HTTPPollPath)

	scheme := "https"
	if cfg.HTTPPollPlain {
		scheme = "http"
	}
	baseURL := fmt.Sprintf("%s://%s%s", scheme, hostHdr, pollPath)

	rawDial := cfg.TCPDialer
	if rawDial == nil {
		d := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Control: cfg.Control}
		rawDial = d.DialContext
	}

	keys := DeriveKeys(cfg.SharedSecret)

	tryOpen := func(allowH2, useGet bool) (*http.Client, string, error) {
		tr := buildHTTPPollTransport(cfg, rawDial, addr, sni, allowH2)
		httpClient := &http.Client{
			Transport: tr,
			Timeout:   httpPollRequestWindow,
		}

		sessionID := make([]byte, 16)
		if _, err := crand.Read(sessionID); err != nil {
			tr.CloseIdleConnections()
			return nil, "", err
		}
		sidHex := hex.EncodeToString(sessionID)
		openToken := AuthToken(keys.Auth, time.Now().Unix()/authWindowSeconds, sessionID)

		method := http.MethodPost
		openURL := baseURL + "?m=o"
		if useGet {
			method = http.MethodGet
			openURL = baseURL + "?m=o&id=" + sidHex
		}
		openReq, err := http.NewRequestWithContext(ctx, method, openURL, http.NoBody)
		if err != nil {
			tr.CloseIdleConnections()
			return nil, "", err
		}
		openReq.Host = hostHdr
		openReq.Header.Set("Authorization", "Bearer "+openToken)
		openReq.Header.Set(httpPollSessionHeader, sidHex)
		if useGet {
			openReq.Header.Set("Cache-Control", "no-cache")
		} else {
			openReq.Header.Set("Content-Type", "application/octet-stream")
		}
		openReq.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36")

		resp, err := httpClient.Do(openReq)
		if err != nil {
			tr.CloseIdleConnections()
			return nil, "", fmt.Errorf("whispera: http-poll open: %w", err)
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusMisdirectedRequest && allowH2 && !cfg.HTTPPollPlain {
			tr.CloseIdleConnections()
			return nil, "", errHTTPPollRetryHTTP1
		}
		if resp.StatusCode == http.StatusMethodNotAllowed && !useGet {
			tr.CloseIdleConnections()
			return nil, "", errHTTPPollRetryGet
		}
		if resp.StatusCode != http.StatusOK {
			tr.CloseIdleConnections()
			return nil, "", fmt.Errorf("whispera: http-poll open rejected: HTTP %d", resp.StatusCode)
		}
		return httpClient, sidHex, nil
	}

	allowH2, useGet := true, false
	var httpClient *http.Client
	var sidHex string
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		httpClient, sidHex, err = tryOpen(allowH2, useGet)
		if errors.Is(err, errHTTPPollRetryHTTP1) && allowH2 {
			allowH2 = false
			continue
		}
		if errors.Is(err, errHTTPPollRetryGet) && !useGet {
			useGet = true
			continue
		}
		break
	}
	if err != nil {
		return nil, err
	}

	runCtx, cancel := context.WithCancel(context.Background())
	c := &httpPollClientConn{
		client:     httpClient,
		baseURL:    baseURL,
		hostHeader: hostHdr,
		sidHex:     sidHex,
		authKey:    keys.Auth,
		useGet:     useGet,
		localAddr:  httpPollAddr("http-poll:client"),
		remoteAddr: httpPollAddr(addr),
		rxNotify:   make(chan struct{}, 1),
		txNotify:   make(chan struct{}, 1),
		txSpace:    make(chan struct{}, 1),
		closedCh:   make(chan struct{}),
		cancel:     cancel,
	}

	go c.readLoop(runCtx)
	go c.writeLoop(runCtx)
	return c, nil
}

func (c *httpPollClientConn) fail(err error) {
	c.rxMu.Lock()
	if c.rxErr == nil {
		c.rxErr = err
	}
	c.rxMu.Unlock()
	_ = c.closeInternal(false)
}

func (c *httpPollClientConn) readLoop(ctx context.Context) {
	consecutiveErrs := 0
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		seq := c.readSeq.Add(1)
		tok := httpPollStepToken(c.authKey, "r", c.sidHex, seq)
		method := http.MethodPost
		if c.useGet {
			method = http.MethodGet
		}
		req, err := http.NewRequestWithContext(ctx, method, fmt.Sprintf("%s?m=r&n=%d", c.baseURL, seq), http.NoBody)
		if err != nil {
			c.fail(err)
			return
		}
		req.Host = c.hostHeader
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set(httpPollSessionHeader, c.sidHex)
		req.Header.Set(httpPollSeqHeader, strconv.FormatUint(seq, 10))
		if c.useGet {
			req.Header.Set("Cache-Control", "no-cache")
		} else {
			req.Header.Set("Content-Type", "application/octet-stream")
		}
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36")

		resp, err := c.client.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			consecutiveErrs++
			if consecutiveErrs >= 3 {
				c.fail(err)
				return
			}
			select {
			case <-time.After(150 * time.Millisecond):
			case <-ctx.Done():
				return
			}
			continue
		}
		body, rerr := io.ReadAll(io.LimitReader(resp.Body, httpPollMaxReadBody+1024))
		resp.Body.Close()

		if resp.StatusCode == http.StatusNoContent || resp.Header.Get(httpPollStateHeader) == "closed" {
			c.fail(io.EOF)
			return
		}
		if resp.StatusCode != http.StatusOK || rerr != nil {
			consecutiveErrs++
			if consecutiveErrs >= 3 {
				if rerr != nil {
					c.fail(rerr)
				} else {
					c.fail(fmt.Errorf("whispera: http-poll read HTTP %d", resp.StatusCode))
				}
				return
			}
			select {
			case <-time.After(150 * time.Millisecond):
			case <-ctx.Done():
				return
			}
			continue
		}
		consecutiveErrs = 0
		if len(body) > 0 {
			c.rxMu.Lock()
			c.rxBuf.Write(body)
			c.rxMu.Unlock()
			select {
			case c.rxNotify <- struct{}{}:
			default:
			}
		}
	}
}

func (c *httpPollClientConn) writeLoop(ctx context.Context) {
	maxChunk := httpPollMaxWriteBody
	var sem chan struct{}
	if c.useGet {
		maxChunk = httpPollMaxGetWriteBody
		sem = make(chan struct{}, httpPollGetWriteConc)
	}
	for {
		c.txMu.Lock()
		n := c.txBuf.Len()
		if n == 0 {
			c.txMu.Unlock()
			select {
			case <-c.txNotify:
				continue
			case <-ctx.Done():
				return
			}
		}
		coalesceThreshold := 32 << 10
		if maxChunk < coalesceThreshold {
			coalesceThreshold = maxChunk
		}
		if n < coalesceThreshold {
			c.txMu.Unlock()
			select {
			case <-time.After(time.Millisecond):
			case <-ctx.Done():
				return
			}
			c.txMu.Lock()
			n = c.txBuf.Len()
		}
		if n > maxChunk {
			n = maxChunk
		}
		chunk := make([]byte, n)
		_, _ = c.txBuf.Read(chunk)
		c.txMu.Unlock()
		select {
		case c.txSpace <- struct{}{}:
		default:
		}

		seq := c.writeSeq.Add(1)
		tok := httpPollStepToken(c.authKey, "w", c.sidHex, seq)
		if sem != nil {
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				return
			}
			go func(seq uint64, tok string, chunk []byte) {
				defer func() { <-sem }()
				if err := c.sendWriteChunk(ctx, seq, tok, chunk); err != nil && ctx.Err() == nil {
					c.fail(err)
				}
			}(seq, tok, chunk)
			continue
		}
		if err := c.sendWriteChunk(ctx, seq, tok, chunk); err != nil {
			if ctx.Err() == nil {
				c.fail(err)
			}
			return
		}
	}
}

func (c *httpPollClientConn) sendWriteChunk(ctx context.Context, seq uint64, tok string, chunk []byte) error {
	var lastErr error
	var encChunk string
	if c.useGet {
		encChunk = base64.RawURLEncoding.EncodeToString(chunk)
	}
	for attempt := 0; attempt < 2; attempt++ {
		var req *http.Request
		var err error
		if c.useGet {
			req, err = http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s?m=w&s=%d", c.baseURL, seq), http.NoBody)
			if err != nil {
				return err
			}
			req.Header.Set(httpPollDataHeader, encChunk)
			req.Header.Set("Cache-Control", "no-cache")
		} else {
			req, err = http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s?m=w&s=%d", c.baseURL, seq), bytes.NewReader(chunk))
			if err != nil {
				return err
			}
			req.ContentLength = int64(len(chunk))
			req.Header.Set("Content-Type", "application/octet-stream")
		}
		req.Host = c.hostHeader
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set(httpPollSessionHeader, c.sidHex)
		req.Header.Set(httpPollSeqHeader, strconv.FormatUint(seq, 10))
		req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36")

		resp, err := c.client.Do(req)
		if err != nil {
			lastErr = err
			if ctx.Err() != nil {
				return err
			}
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return nil
		}
		lastErr = fmt.Errorf("whispera: http-poll write HTTP %d", resp.StatusCode)
		if resp.StatusCode == http.StatusGone || resp.StatusCode == http.StatusNotFound {
			return lastErr
		}
	}
	return lastErr
}

func (c *httpPollClientConn) Read(p []byte) (int, error) {
	for {
		c.rxMu.Lock()
		if c.rxBuf.Len() > 0 {
			n, err := c.rxBuf.Read(p)
			c.rxMu.Unlock()
			return n, err
		}
		rerr := c.rxErr
		c.rxMu.Unlock()

		if rerr != nil {
			return 0, rerr
		}
		select {
		case <-c.closedCh:
			return 0, io.EOF
		default:
		}

		var timer *time.Timer
		var deadlineCh <-chan time.Time
		if dl := c.rxDeadline.Load(); dl > 0 {
			wait := time.Until(time.Unix(0, dl))
			if wait <= 0 {
				return 0, osTimeoutErr{}
			}
			timer = time.NewTimer(wait)
			deadlineCh = timer.C
		}

		select {
		case <-c.rxNotify:
			if timer != nil {
				timer.Stop()
			}
		case <-c.closedCh:
			if timer != nil {
				timer.Stop()
			}
			c.rxMu.Lock()
			if c.rxBuf.Len() > 0 {
				n, err := c.rxBuf.Read(p)
				c.rxMu.Unlock()
				return n, err
			}
			rerr := c.rxErr
			c.rxMu.Unlock()
			if rerr != nil {
				return 0, rerr
			}
			return 0, io.EOF
		case <-deadlineCh:
			return 0, osTimeoutErr{}
		}
	}
}

func (c *httpPollClientConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	written := 0
	for len(p) > 0 {
		select {
		case <-c.closedCh:
			return written, net.ErrClosed
		default:
		}
		c.txMu.Lock()
		avail := httpPollMaxBufBytes - c.txBuf.Len()
		if avail > 0 {
			take := len(p)
			if take > avail {
				take = avail
			}
			c.txBuf.Write(p[:take])
			p = p[take:]
			written += take
			c.txMu.Unlock()
			select {
			case c.txNotify <- struct{}{}:
			default:
			}
			continue
		}
		c.txMu.Unlock()

		var timer *time.Timer
		var deadlineCh <-chan time.Time
		if dl := c.txDeadline.Load(); dl > 0 {
			wait := time.Until(time.Unix(0, dl))
			if wait <= 0 {
				return written, osTimeoutErr{}
			}
			timer = time.NewTimer(wait)
			deadlineCh = timer.C
		}
		select {
		case <-c.txSpace:
			if timer != nil {
				timer.Stop()
			}
		case <-c.closedCh:
			if timer != nil {
				timer.Stop()
			}
			return written, net.ErrClosed
		case <-deadlineCh:
			return written, osTimeoutErr{}
		}
	}
	return written, nil
}

func (c *httpPollClientConn) closeInternal(notifyServer bool) error {
	c.closeOnce.Do(func() {
		close(c.closedCh)
		c.cancel()
		if notifyServer {
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
				defer cancel()
				tok := httpPollStepToken(c.authKey, "c", c.sidHex, 0)
				method := http.MethodPost
				closeURL := c.baseURL + "?m=c"
				if c.useGet {
					method = http.MethodGet
					closeURL = c.baseURL + "?m=c&id=" + c.sidHex
				}
				req, err := http.NewRequestWithContext(ctx, method, closeURL, http.NoBody)
				if err != nil {
					return
				}
				req.Host = c.hostHeader
				req.Header.Set("Authorization", "Bearer "+tok)
				req.Header.Set(httpPollSessionHeader, c.sidHex)
				if c.useGet {
					req.Header.Set("Cache-Control", "no-cache")
				}
				resp, err := c.client.Do(req)
				if err == nil {
					_, _ = io.Copy(io.Discard, resp.Body)
					resp.Body.Close()
				}
				c.client.CloseIdleConnections()
			}()
		} else {
			c.client.CloseIdleConnections()
		}
	})
	return nil
}

func (c *httpPollClientConn) Close() error         { return c.closeInternal(true) }
func (c *httpPollClientConn) LocalAddr() net.Addr  { return c.localAddr }
func (c *httpPollClientConn) RemoteAddr() net.Addr { return c.remoteAddr }

func (c *httpPollClientConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	_ = c.SetWriteDeadline(t)
	return nil
}

func (c *httpPollClientConn) SetReadDeadline(t time.Time) error {
	if t.IsZero() {
		c.rxDeadline.Store(0)
	} else {
		c.rxDeadline.Store(t.UnixNano())
	}
	return nil
}

func (c *httpPollClientConn) SetWriteDeadline(t time.Time) error {
	if t.IsZero() {
		c.txDeadline.Store(0)
	} else {
		c.txDeadline.Store(t.UnixNano())
	}
	return nil
}
