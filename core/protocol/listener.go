package protocol

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	stdlog "log"
	"math"
	mrand "math/rand"
	"net"
	"net/http"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"

	quicpkg "github.com/nekoskin/whispera/core/protocol/quic"

	quicgo "github.com/quic-go/quic-go"
	http3 "github.com/quic-go/quic-go/http3"
	"golang.org/x/crypto/acme/autocert"
)

func h2Buffers() (perConn, perStream int32) {
	lim := debug.SetMemoryLimit(-1)
	if lim <= 0 || lim >= math.MaxInt64/2 {
		lim = 256 << 20
	}
	if lim > 1<<31 {
		lim = 1 << 31
	}
	perConn = int32(lim / 2)
	perStream = int32(lim / 4)
	if perStream < 64<<10 {
		perStream = 64 << 10
	}
	if perConn < perStream {
		perConn = perStream
	}
	return perConn, perStream
}
func quicConnContext(ctx context.Context, c *quicgo.Conn) context.Context {
	return context.WithValue(ctx, quicpkg.ConnContextKey, c)
}

type noDelayListener struct {
	*net.TCPListener
}

type serverErrLogWriter struct{}

func (serverErrLogWriter) Write(p []byte) (int, error) {
	traceLog.Warnw("server error", "msg", strings.TrimSpace(string(p)))
	return len(p), nil
}

func newACMEManager(cfg *ServerConfig) *autocert.Manager {
	cacheDir := cfg.ACMEDir
	if cacheDir == "" {
		cacheDir = "/var/lib/whispera/acme"
	}
	m := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		HostPolicy: autocert.HostWhitelist(cfg.Domain),
		Cache:      autocert.DirCache(cacheDir),
	}
	go func() {
		if err := http.ListenAndServe(":80", m.HTTPHandler(nil)); err != nil {
			traceLog.Errorw("ACME HTTP listener failed", "err", err.Error(),
				"hint", "port 80 is needed for the http-01 challenge; certificate renewal will fail")
		}
	}()
	return m
}

var cdnCipherSuites = []uint16{
	tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
	tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
	tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
	tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
}

var cdnCurves = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}

func sniCertResolver(cfg *ServerConfig, static *tls.Certificate, acmeGet func(*tls.ClientHelloInfo) (*tls.Certificate, error)) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	decoyCertDir := cfg.DecoyCertDir
	ownDomain := normalizeDomain(cfg.Domain)

	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if acmeGet != nil && ownDomain != "" && normalizeDomain(hello.ServerName) == ownDomain {
			if c, err := acmeGet(hello); err == nil && c != nil {
				return c, nil
			}
		}
		if isDecoyConn(hello.Conn) {
			return static, nil
		}
		if hello.ServerName != "" {
			if c, ok := loadSNICert(decoyCertDir, hello.ServerName); ok {
				return c, nil
			}
		}
		return static, nil
	}
}

func mergeACMENextProtos(acmeNextProtos []string) []string {
	nextProtos := []string{"h2", "http/1.1"}
	for _, p := range acmeNextProtos {
		if p != "h2" && p != "http/1.1" {
			nextProtos = append(nextProtos, p)
		}
	}
	return nextProtos
}

func acmeCertResolver(cfg *ServerConfig, origGet func(*tls.ClientHelloInfo) (*tls.Certificate, error)) func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	domain := normalizeDomain(cfg.Domain)
	decoyCertDir := cfg.DecoyCertDir
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if normalizeDomain(hello.ServerName) == domain {
			return origGet(hello)
		}
		if !isDecoyConn(hello.Conn) && hello.ServerName != "" {
			if c, ok := loadSNICert(decoyCertDir, hello.ServerName); ok {
				return c, nil
			}
		}
		patched := *hello
		patched.ServerName = domain
		return origGet(&patched)
	}
}

func staticCertTLSConfig(cfg *ServerConfig) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
	if err != nil {
		return nil, fmt.Errorf("whispera: load cert: %w", err)
	}
	nextProtos := []string{"h2", "http/1.1"}
	var acmeGet func(*tls.ClientHelloInfo) (*tls.Certificate, error)
	if normalizeDomain(cfg.Domain) != "" {
		acmeTLS := newACMEManager(cfg).TLSConfig()
		acmeGet = acmeTLS.GetCertificate
		nextProtos = mergeACMENextProtos(acmeTLS.NextProtos)
	}
	return &tls.Config{
		Certificates:           []tls.Certificate{cert},
		NextProtos:             nextProtos,
		MinVersion:             tls.VersionTLS12,
		CipherSuites:           cdnCipherSuites,
		CurvePreferences:       cdnCurves,
		SessionTicketsDisabled: SpliceEnabled(),
		GetConfigForClient: func(*tls.ClientHelloInfo) (*tls.Config, error) {
			return nil, nil
		},
		GetCertificate: sniCertResolver(cfg, &cert, acmeGet),
	}, nil
}

func acmeTLSConfig(cfg *ServerConfig) *tls.Config {
	tlsCfg := newACMEManager(cfg).TLSConfig()
	tlsCfg.NextProtos = mergeACMENextProtos(tlsCfg.NextProtos)
	tlsCfg.MinVersion = tls.VersionTLS12
	tlsCfg.CipherSuites = cdnCipherSuites
	tlsCfg.CurvePreferences = cdnCurves
	tlsCfg.SessionTicketsDisabled = SpliceEnabled()
	tlsCfg.GetCertificate = acmeCertResolver(cfg, tlsCfg.GetCertificate)
	return tlsCfg
}

func buildServerTLSConfig(cfg *ServerConfig) (*tls.Config, error) {
	if cfg.TLSCert != "" {
		return staticCertTLSConfig(cfg)
	}
	if cfg.Domain == "" {
		return nil, fmt.Errorf("whispera: neither TLSCert nor Domain configured")
	}
	return acmeTLSConfig(cfg), nil
}

const (
	quicListenLoudAttempts = 5
	quicListenRetryWait    = 500 * time.Millisecond
	quicListenRetryMax     = 30 * time.Second
)

func listenUDPRetry(ctx context.Context, addr string) (net.PacketConn, error) {
	var lc net.ListenConfig
	wait := quicListenRetryWait
	for attempt := 0; ; attempt++ {
		pconn, err := lc.ListenPacket(ctx, "udp", addr)
		if err == nil {
			return pconn, nil
		}
		if ctx.Err() != nil {
			return nil, err
		}
		switch {
		case attempt < quicListenLoudAttempts:
			traceLog.Warnw("QUIC listen retry", "addr", addr, "attempt", attempt+1, "in", wait.String(), "err", err.Error())
		case attempt == quicListenLoudAttempts:
			traceLog.Errorw("QUIC listener down", "addr", addr, "attempts", attempt, "err", err.Error(), "impact", "datagram lane is down, clients fall back to TCP")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
		if wait < quicListenRetryMax {
			wait *= 2
			if wait > quicListenRetryMax {
				wait = quicListenRetryMax
			}
		}
	}
}

func startQUICServers(ctx context.Context, cfg *ServerConfig, mux *http.ServeMux, tlsCfg *tls.Config, camoKeys func() [][]byte, camoAddr func(sni string) string) (*http3.Server, []*http3.Server) {
	if cfg.QUICListenAddr == "" || tlsCfg == nil {
		return nil, nil
	}
	host, port, _ := net.SplitHostPort(cfg.QUICListenAddr)
	if port == "" {
		port = "443"
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		traceLog.Errorw("QUIC listening on loopback only", "addr", cfg.QUICListenAddr,
			"hint", "no client can reach this address, so the datagram lane never comes up and all UDP rides the TCP tunnel; bind 0.0.0.0 or the public address, ideally on the same port as TCP")
	}
	cfg.altSvcHeader = fmt.Sprintf(`h3=":%s"; ma=2592000`, port)

	newServer := func() *http3.Server {
		return &http3.Server{
			Handler:     mux,
			TLSConfig:   http3.ConfigureTLSConfig(tlsCfg.Clone()),
			QUICConfig:  chromeLikeQUICConfig(quicgo.Version1, quicgo.Version2),
			ConnContext: quicConnContext,
		}
	}
	serve := func(srv *http3.Server, addr string) {
		go func() {
			pconn, err := listenUDPRetry(ctx, addr)
			if err != nil {
				return
			}
			traceLog.Infow("QUIC listening", "addr", addr)
			camoConn := quicpkg.NewCamoConn(pconn, camoKeys, quicSelector(cfg), camoAddr, decoyIPRateAllow, cfg.firstHelloSighting)
			if err := srv.Serve(camoConn); err != nil && ctx.Err() == nil {
				traceLog.Errorw("QUIC serve stopped", "addr", addr, "err", err.Error())
			}
		}()
	}

	h3srv := newServer()
	serve(h3srv, cfg.QUICListenAddr)

	var extra []*http3.Server
	for _, addr := range cfg.ExtraQUICListenAddrs {
		s := newServer()
		extra = append(extra, s)
		serve(s, addr)
	}
	return h3srv, extra
}

func servePlain(ctx context.Context, cfg *ServerConfig, mux *http.ServeMux) error {
	plainLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.PlainListenAddr)
	if err != nil {
		return fmt.Errorf("whispera: plain listen: %w", err)
	}

	var ln net.Listener = plainLn
	if perflowEnabled() {
		ln = newPerflowMux(plainLn, cfg)
	}

	var protocols http.Protocols
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	srv := &http.Server{
		Handler:   mux,
		Protocols: &protocols,
		HTTP2:     h2Config(),
		ErrorLog:  stdlog.New(serverErrLogWriter{}, "", 0),
		ConnState: logConnState,
	}
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	if err := srv.Serve(ln); ctx.Err() == nil {
		return fmt.Errorf("whispera: plain serve: %w", err)
	}
	return nil
}

func h2Config() *http.HTTP2Config {
	perConn, perStream := h2Buffers()
	return &http.HTTP2Config{
		MaxReceiveBufferPerConnection: int(perConn),
		MaxReceiveBufferPerStream:     int(perStream),
	}
}

func logConnState(c net.Conn, state http.ConnState) {
	traceLog.Infow("connection state", "remote", c.RemoteAddr().String(), "state", state.String())
}

func sweepSeenTokens(ctx context.Context, cfg *ServerConfig) {
	ticker := time.NewTicker(replayWindowSeconds * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			cfg.seenTokens.sweep(time.Now().Unix())
			cfg.hellos().Sweep(serverNow().Unix())
		}
	}
}

func newWhisperaHTTPServer(listenAddr string, mux http.Handler, tlsCfg *tls.Config) *http.Server {
	return &http.Server{
		Addr:      listenAddr,
		Handler:   mux,
		TLSConfig: tlsCfg,
		HTTP2:     h2Config(),
		ErrorLog:  stdlog.New(serverErrLogWriter{}, "", 0),
		ConnState: logConnState,
	}
}

func quicSelector(cfg *ServerConfig) func(random, keyShare []byte) bool {
	return func(random, keyShare []byte) bool {
		_, reason := resolveBySelector(cfg, random, keyShare)
		return reason == selReasonOK
	}
}

func camoTLSListener(base net.Listener, cfg *ServerConfig, tlsCfg *tls.Config, camoKeys func() [][]byte, camoAddr func(string) string) net.Listener {
	bySelector := func(random, keyShare []byte) (string, []byte, string) {
		entry, reason := resolveBySelector(cfg, random, keyShare)
		return entry.userID, entry.psk, reason
	}
	firstSighting := func(random []byte) bool { return cfg.firstHelloSighting(random, "") }
	ln := tls.NewListener(newCamouflageListener(base, camoKeys, bySelector, camoAddr, firstSighting), tlsCfg)
	if perflowEnabled() {
		return newPerflowMux(ln, cfg)
	}
	return ln
}

func serveExtraListeners(ctx context.Context, cfg *ServerConfig, srv *http.Server, tlsCfg *tls.Config, camoKeys func() [][]byte, camoAddr func(string) string) {
	for _, extraAddr := range cfg.ExtraListenAddrs {
		extraLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", extraAddr)
		if err != nil {
			traceLog.Warnw("extra listener failed", "addr", extraAddr, "err", err.Error())
			continue
		}
		base := &noDelayListener{TCPListener: extraLn.(*net.TCPListener)}
		go srv.Serve(camoTLSListener(base, cfg, tlsCfg, camoKeys, camoAddr))
	}
}

func ListenAndServe(ctx context.Context, cfg *ServerConfig) error {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		handleRequest(w, r, cfg)
	})
	go sweepSeenTokens(ctx, cfg)

	if cfg.DecoyOrigin != "" {
		cfg.proxy = newDecoyProxy(cfg.DecoyOrigin)
	}
	if cfg.DecoyDir != "" {
		cfg.decoyFS = newDecoyFileServer(cfg.DecoyDir)
	}
	cfg.httpPoll = newHTTPPollHub(ctx, cfg)

	if cfg.PlainListenAddr != "" {
		return servePlain(ctx, cfg, mux)
	}

	listenAddr := cfg.ListenAddr
	if listenAddr == "" {
		listenAddr = ":443"
	}

	tlsCfg, err := buildServerTLSConfig(cfg)
	if err != nil {
		return err
	}
	srv := newWhisperaHTTPServer(listenAddr, mux, tlsCfg)

	camoKeys := camoKeysFunc(cfg)
	if len(camoKeys()) == 0 {
		traceLog.Errorw("camouflage gate has no keys",
			"hint", "no registered users with a 32-byte PSK; every TLS connection is relayed to the decoy — register a user and check /etc/whispera/users.json is readable by the service user")
	}
	camoAddr := camoDecoyAddrForConfig(cfg)

	h3srv, extraH3srvs := startQUICServers(ctx, cfg, mux, tlsCfg, camoKeys, camoAddr)
	go func() {
		<-ctx.Done()
		if h3srv != nil {
			h3srv.Close()
		}
		for _, extraH3srv := range extraH3srvs {
			extraH3srv.Close()
		}
		srv.Close()
	}()

	serveExtraListeners(ctx, cfg, srv, tlsCfg, camoKeys, camoAddr)

	rawLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("whispera: listen: %w", err)
	}
	base := &noDelayListener{TCPListener: rawLn.(*net.TCPListener)}
	return srv.Serve(camoTLSListener(base, cfg, tlsCfg, camoKeys, camoAddr))
}

func (l *noDelayListener) Accept() (net.Conn, error) {
	tc, err := l.TCPListener.AcceptTCP()
	if err != nil {
		return nil, err
	}
	tc.SetKeepAlive(true)
	tc.SetKeepAlivePeriod(time.Duration(30+mrand.Intn(61)) * time.Second)
	tc.SetNoDelay(true)
	return tc, nil
}

type perflowMux struct {
	net.Listener
	cfg    *ServerConfig
	httpCh chan net.Conn
	closed chan struct{}
	err    error
}

func newPerflowMux(ln net.Listener, cfg *ServerConfig) *perflowMux {
	m := &perflowMux{
		Listener: ln,
		cfg:      cfg,
		httpCh:   make(chan net.Conn),
		closed:   make(chan struct{}),
	}
	go m.run()
	return m
}

func (m *perflowMux) run() {
	for {
		c, err := m.Listener.Accept()
		if err != nil {
			m.err = err
			close(m.httpCh)
			return
		}
		go m.classify(c)
	}
}

func (m *perflowMux) classify(c net.Conn) {
	defer func() {
		if r := recover(); r != nil {
			traceLog.Errorw("per-flow classify panic", "remote", c.RemoteAddr().String(), "err", fmt.Sprint(r), "stack", string(debug.Stack()))
			c.Close()
		}
	}()

	if isDecoyConn(c) {
		m.toDecoy(c)
		return
	}

	c.SetReadDeadline(time.Now().Add(perflowPreambleTimeout))
	var first [1]byte
	if _, err := io.ReadFull(c, first[:]); err != nil {
		c.Close()
		return
	}
	if first[0] == perflowMagic {
		m.handlePerflow(c, first[0])
		return
	}
	c.SetReadDeadline(time.Time{})
	m.toDecoy(&prefixConn{Conn: c, prefix: []byte{first[0]}})
}

// toDecoy hands a connection to the decoy web server, the same path real HTTP
// traffic takes, so whatever arrives gets a plausible site instead of a reset.
func (m *perflowMux) toDecoy(c net.Conn) {
	select {
	case m.httpCh <- c:
	case <-m.closed:
		c.Close()
	}
}

func (m *perflowMux) Accept() (net.Conn, error) {
	select {
	case c, ok := <-m.httpCh:
		if !ok {
			if m.err != nil {
				return nil, m.err
			}
			return nil, net.ErrClosed
		}
		return c, nil
	case <-m.closed:
		return nil, net.ErrClosed
	}
}

func (m *perflowMux) Close() error {
	select {
	case <-m.closed:
	default:
		close(m.closed)
	}
	return m.Listener.Close()
}

func (m *perflowMux) handlePerflow(c net.Conn, magic byte) {
	cfg := m.cfg
	remote := c.RemoteAddr().String()
	// Replay everything the preamble consumed, so a failed attempt reaches the
	// decoy as the same bytes the peer sent, and a prober sees a web server
	// answer rather than a bare reset that gives the port away.
	seen := []byte{magic}
	read := func(n int) ([]byte, error) {
		b := make([]byte, n)
		if _, err := io.ReadFull(c, b); err != nil {
			return nil, err
		}
		seen = append(seen, b...)
		return b, nil
	}
	fallback := func(reason string, err error) {
		traceLog.Infow("per-flow preamble to decoy", "remote", remote, "reason", reason, "err", err)
		c.SetReadDeadline(time.Time{})
		m.toDecoy(&prefixConn{Conn: c, prefix: seen})
	}

	c.SetReadDeadline(time.Now().Add(perflowPreambleTimeout))
	sessionID, err := read(16)
	if err != nil {
		fallback("session_id", err)
		return
	}
	tl, err := read(2)
	if err != nil {
		fallback("token_length", err)
		return
	}
	tokLen := binary.BigEndian.Uint16(tl)
	if tokLen == 0 || tokLen > 512 {
		fallback("token_length_out_of_range", fmt.Errorf("%d", tokLen))
		return
	}
	tok, err := read(int(tokLen))
	if err != nil {
		fallback("token", err)
		return
	}
	c.SetReadDeadline(time.Time{})

	secret, userID := resolveSecretFor(cfg, knownUserOf(c), string(tok), sessionID)
	if secret == nil {
		fallback("unknown_token", nil)
		return
	}
	cfg.rememberUser(sessionID, knownUser{id: userID, psk: secret})
	if !cfg.consumeToken(string(tok)) {
		fallback("token_replayed", nil)
		return
	}
	if cfg.OnConn == nil {
		fallback("no_conn_handler", nil)
		return
	}
	cfg.OnConn(AcceptedConn{Conn: c, UserID: userID, SessionID: sessionID, Secret: secret})
}

func handleRequest(w http.ResponseWriter, r *http.Request, cfg *ServerConfig) {
	if r.Method == http.MethodPost {
		if registerRTDatagrams(w, r, cfg) {
			return
		}
		if handleHTTPPoll(w, r, cfg) {
			return
		}
	} else if r.Method == http.MethodGet {
		if handleHTTPPoll(w, r, cfg) {
			return
		}
	}
	serveDecoy(w, r, cfg)
}

func registerRTDatagrams(w http.ResponseWriter, r *http.Request, cfg *ServerConfig) bool {
	tokenHdr := r.Header.Get(rtDatagramTokenHeader)
	if len(tokenHdr) < 8 || tokenHdr[:7] != "Bearer " {
		return false
	}

	quicConn, ok := r.Context().Value(quicpkg.ConnContextKey).(*quicgo.Conn)
	if !ok {
		traceLog.Infow("datagram fell back to decoy", "reason", "not_a_quic_request", "remote", r.RemoteAddr, "proto", r.Proto)
		return false
	}
	sessionID, err := hex.DecodeString(r.Header.Get(rtDatagramSessionHeader))
	if err != nil || len(sessionID) == 0 {
		return false
	}

	token := tokenHdr[7:]
	secret, userID := resolveSecretFor(cfg, cfg.userHint(sessionID), token, sessionID)
	if secret == nil {
		traceLog.Infow("datagram fell back to decoy", "reason", "secret_not_resolved", "remote", r.RemoteAddr)
		return false
	}
	if !cfg.consumeToken(token) {
		traceLog.Infow("datagram fell back to decoy", "reason", "token_replay_or_expired", "remote", r.RemoteAddr, "user", userID)
		return false
	}

	quicpkg.RegisterDatagramConn(sessionID, quicConn, cfg.TargetDialer)
	traceLog.Infow("datagram registered", "user", userID, "remote", r.RemoteAddr)

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	<-r.Context().Done()
	return true
}

func resolveSecret(cfg *ServerConfig, token string, sessionID []byte) ([]byte, string) {
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) != 32 {
		return nil, ""
	}
	if len(cfg.SharedSecret) == 32 {
		k := DeriveKeys(cfg.SharedSecret)
		if verifySessionTokenRaw(k.Auth, raw, sessionID) {
			return cfg.SharedSecret, "default"
		}
	}
	if cfg.GetUsers == nil {
		return nil, ""
	}
	for _, u := range cfg.GetUsers() {
		if len(u.PSK) != 32 {
			continue
		}
		k := DeriveKeys(u.PSK)
		if verifySessionTokenRaw(k.Auth, raw, sessionID) {
			return u.PSK, u.UserID
		}
	}
	probeClockDriftOnFailure(cfg, token, sessionID)
	return nil, ""
}

var lastDriftProbe atomic.Int64

const driftProbeInterval = 60

func probeClockDriftOnFailure(cfg *ServerConfig, token string, sessionID []byte) {
	now := time.Now().Unix()
	prev := lastDriftProbe.Load()
	if now-prev < driftProbeInterval || !lastDriftProbe.CompareAndSwap(prev, now) {
		return
	}
	if len(cfg.SharedSecret) == 32 {
		k := DeriveKeys(cfg.SharedSecret)
		if drift, found := ProbeClockDrift(k.Auth, token, sessionID); found {
			traceLog.Warnw("auth clock drift suspected", "user", "default", "drift_windows", drift, "drift_seconds", drift*authWindowSeconds)
			return
		}
	}
	if cfg.GetUsers == nil {
		return
	}
	for _, u := range cfg.GetUsers() {
		if len(u.PSK) != 32 {
			continue
		}
		k := DeriveKeys(u.PSK)
		if drift, found := ProbeClockDrift(k.Auth, token, sessionID); found {
			traceLog.Warnw("auth clock drift suspected", "user", u.UserID, "drift_windows", drift, "drift_seconds", drift*authWindowSeconds)
			return
		}
	}
}
