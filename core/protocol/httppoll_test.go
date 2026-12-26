package protocol

import (
	"bytes"
	"context"
	crand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestHTTPPollEndToEndThroughCamoListenerAndDecoy(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	secret := make([]byte, 32)
	if _, err := crand.Read(secret); err != nil {
		t.Fatal(err)
	}

	decoySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Decoy-Site", "real")
		io.WriteString(w, "welcome-home")
	}))
	defer decoySrv.Close()

	cert := makeTestSelfSignedCert(t, "cdn.example.com")
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"http/1.1"},
	}

	rawLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()

	var seenHost string
	cfg := &ServerConfig{
		ListenAddr:   rawLn.Addr().String(),
		Domain:       "cdn.example.com",
		DecoyOrigin:  decoySrv.URL,
		SharedSecret: secret,
		OnConn: func(ac AcceptedConn) {
			defer ac.Conn.Close()
			// Echo server: read all bytes until EOF or echo back chunk-by-chunk.
			buf := make([]byte, 32<<10)
			for {
				n, err := ac.Conn.Read(buf)
				if n > 0 {
					if _, werr := ac.Conn.Write(buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		},
	}
	cfg.proxy = newDecoyProxy(cfg.DecoyOrigin)
	cfg.httpPoll = newHTTPPollHub(ctx, cfg)
	cfg.httpPoll.hold = 500 * time.Millisecond

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == DefaultHTTPPollPath && r.URL.Query().Get("m") == "o" {
			seenHost = r.Host
		}
		handleRequest(w, r, cfg)
	})
	srv := newWhisperaHTTPServer(cfg.ListenAddr, mux, tlsCfg)
	defer srv.Close()

	camoAddr := camoDecoyAddrForConfig(cfg)
	go srv.Serve(camoTLSListener(rawLn, cfg, tlsCfg, camoKeysFunc(cfg), camoAddr))

	// 1. Unauthenticated active probe to /api/v1/sync must receive decoy (not 401/403).
	probeClient := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{ServerName: "cdn.example.com", InsecureSkipVerify: true},
		},
	}
	probeReq, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+rawLn.Addr().String()+DefaultHTTPPollPath+"?m=o", http.NoBody)
	if err != nil {
		t.Fatalf("build probe req: %v", err)
	}
	probeReq.Header.Set("Content-Type", "application/octet-stream")
	probeResp, err := probeClient.Do(probeReq)
	if err != nil {
		t.Fatalf("unauthenticated probe failed: %v", err)
	}
	probeBody, _ := io.ReadAll(probeResp.Body)
	probeResp.Body.Close()
	if probeResp.Header.Get("X-Decoy-Site") != "real" || string(probeBody) != "welcome-home" {
		t.Fatalf("unauthenticated probe leaked http-poll instead of decoy: status=%d hdr=%q body=%q",
			probeResp.StatusCode, probeResp.Header.Get("X-Decoy-Site"), string(probeBody))
	}

	// 2. Authenticated DialHTTPPoll with Domain Fronting (SNI != FrontHost) through camoListener!
	conn, err := DialHTTPPoll(ctx, ClientConfig{
		ServerAddr:         rawLn.Addr().String(),
		ServerName:         "cdn.example.com",
		FrontHost:          "origin-front.example.com",
		SharedSecret:       secret,
		HTTPPollSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("DialHTTPPoll failed: %v", err)
	}
	defer conn.Close()

	if seenHost != "origin-front.example.com" {
		t.Errorf("Domain Fronting Host header = %q, want origin-front.example.com", seenHost)
	}

	// 3. Large bidirectional payload (> 320 KB, spans multiple POST chunks and poll responses).
	payload := make([]byte, 320<<10)
	if _, err := crand.Read(payload); err != nil {
		t.Fatal(err)
	}

	writeErr := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		writeErr <- err
	}()

	got := make([]byte, len(payload))
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull echo failed: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("Write failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("echoed payload mismatch")
	}
}

func TestHTTPPollOutOfOrderUplinkAndReplayRejected(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	secret := make([]byte, 32)
	crand.Read(secret)

	cfg := &ServerConfig{SharedSecret: secret}
	hub := newHTTPPollHub(ctx, cfg)
	sess := newHTTPPollServerSession(hub, strings.Repeat("a", 32), DeriveKeys(secret).Auth, "127.0.0.1:1234")
	defer sess.Close()

	// Deliver seq=2 before seq=1 -> Read must receive "HELLO-WORLD" in exact order!
	if err := sess.enqueueUplink(2, []byte("WORLD")); err != nil {
		t.Fatalf("enqueue seq=2: %v", err)
	}
	if err := sess.enqueueUplink(1, []byte("HELLO-")); err != nil {
		t.Fatalf("enqueue seq=1: %v", err)
	}
	// Duplicate seq=1 must be ignored idempotently.
	if err := sess.enqueueUplink(1, []byte("DUP")); err != nil {
		t.Fatalf("duplicate seq=1: %v", err)
	}

	buf := make([]byte, 11)
	if _, err := io.ReadFull(sess, buf); err != nil {
		t.Fatalf("ReadFull: %v", err)
	}
	if string(buf) != "HELLO-WORLD" {
		t.Fatalf("reordered uplink = %q, want HELLO-WORLD", string(buf))
	}
}

func TestHTTPPollHTTP2MultiplexingAndLargeChunks(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	secret := make([]byte, 32)
	if _, err := crand.Read(secret); err != nil {
		t.Fatal(err)
	}

	cert := makeTestSelfSignedCert(t, "cdn-h2.example.com")
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}

	rawLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()

	var seenHost atomic.Value
	var h2Reqs atomic.Int32
	var totalReqs atomic.Int32

	cfg := &ServerConfig{
		ListenAddr:   rawLn.Addr().String(),
		Domain:       "cdn-h2.example.com",
		SharedSecret: secret,
		OnConn: func(ac AcceptedConn) {
			defer ac.Conn.Close()
			buf := make([]byte, 128<<10)
			for {
				n, err := ac.Conn.Read(buf)
				if n > 0 {
					if _, werr := ac.Conn.Write(buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		},
	}
	cfg.httpPoll = newHTTPPollHub(ctx, cfg)
	cfg.httpPoll.hold = 500 * time.Millisecond

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == DefaultHTTPPollPath {
			totalReqs.Add(1)
			if r.ProtoMajor == 2 {
				h2Reqs.Add(1)
			}
			if r.URL.Query().Get("m") == "o" {
				seenHost.Store(r.Host)
			}
		}
		handleRequest(w, r, cfg)
	})
	srv := newWhisperaHTTPServer(cfg.ListenAddr, mux, tlsCfg)
	defer srv.Close()

	camoAddr := camoDecoyAddrForConfig(cfg)
	go srv.Serve(camoTLSListener(rawLn, cfg, tlsCfg, camoKeysFunc(cfg), camoAddr))

	var tcpDials atomic.Int32
	baseDialer := &net.Dialer{Timeout: 5 * time.Second}

	conn, err := DialHTTPPoll(ctx, ClientConfig{
		ServerAddr:         rawLn.Addr().String(),
		ServerName:         "cdn-h2.example.com",
		FrontHost:          "origin-h2.example.com",
		SharedSecret:       secret,
		HTTPPollSkipVerify: true,
		TCPDialer: func(dctx context.Context, network, addr string) (net.Conn, error) {
			tcpDials.Add(1)
			return baseDialer.DialContext(dctx, network, addr)
		},
	})
	if err != nil {
		t.Fatalf("DialHTTPPoll (h2) failed: %v", err)
	}
	defer conn.Close()

	if gotHost, _ := seenHost.Load().(string); gotHost != "origin-h2.example.com" {
		t.Errorf("Domain Fronting :authority/Host = %q, want origin-h2.example.com", gotHost)
	}

	// 1.5 MiB payload spans multiple 512 KiB uplink chunks and >1 MiB downlink chunks.
	payload := make([]byte, 1536<<10)
	if _, err := crand.Read(payload); err != nil {
		t.Fatal(err)
	}

	writeErr := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		writeErr <- err
	}()

	got := make([]byte, len(payload))
	if err := conn.SetReadDeadline(time.Now().Add(15 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull echo (h2) failed: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("Write (h2) failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("echoed payload mismatch over HTTP/2")
	}

	if h2Reqs.Load() == 0 || h2Reqs.Load() != totalReqs.Load() {
		t.Fatalf("expected all http-poll requests over HTTP/2, got h2=%d total=%d", h2Reqs.Load(), totalReqs.Load())
	}
	if dials := tcpDials.Load(); dials != 1 {
		t.Fatalf("expected HTTP/2 to multiplex open/read/write over 1 TCP connection, got %d dials", dials)
	}
}

func TestHTTPPollDomainFronting421FallbackToHTTP1(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	secret := make([]byte, 32)
	if _, err := crand.Read(secret); err != nil {
		t.Fatal(err)
	}

	cert := makeTestSelfSignedCert(t, "front-sni.vkcs.cloud")
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}

	rawLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()

	var h2Rejected atomic.Int32
	var h1Accepted atomic.Int32

	cfg := &ServerConfig{
		ListenAddr:   rawLn.Addr().String(),
		Domain:       "front-sni.vkcs.cloud",
		SharedSecret: secret,
		OnConn: func(ac AcceptedConn) {
			defer ac.Conn.Close()
			buf := make([]byte, 32<<10)
			for {
				n, err := ac.Conn.Read(buf)
				if n > 0 {
					if _, werr := ac.Conn.Write(buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		},
	}
	cfg.httpPoll = newHTTPPollHub(ctx, cfg)
	cfg.httpPoll.hold = 500 * time.Millisecond

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Simulate CDN edge rejecting HTTP/2 when TLS SNI != :authority with 421 Misdirected Request.
		if r.ProtoMajor == 2 && r.TLS != nil && r.TLS.ServerName != r.Host {
			h2Rejected.Add(1)
			w.WriteHeader(http.StatusMisdirectedRequest)
			return
		}
		if r.URL.Path == DefaultHTTPPollPath && r.ProtoMajor == 1 {
			h1Accepted.Add(1)
		}
		handleRequest(w, r, cfg)
	})
	srv := newWhisperaHTTPServer(cfg.ListenAddr, mux, tlsCfg)
	defer srv.Close()

	camoAddr := camoDecoyAddrForConfig(cfg)
	go srv.Serve(camoTLSListener(rawLn, cfg, tlsCfg, camoKeysFunc(cfg), camoAddr))

	conn, err := DialHTTPPoll(ctx, ClientConfig{
		ServerAddr:         rawLn.Addr().String(),
		ServerName:         "front-sni.vkcs.cloud",
		FrontHost:          "api.klen-mebel-lab.ru",
		SharedSecret:       secret,
		HTTPPollSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("DialHTTPPoll failed to recover from 421: %v", err)
	}
	defer conn.Close()

	msg := []byte("domain-fronting-421-fallback-ok")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("Write after 421 fallback: %v", err)
	}
	got := make([]byte, len(msg))
	if err := conn.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull after 421 fallback: %v", err)
	}
	if !bytes.Equal(got, msg) {
		t.Fatalf("echo mismatch: got %q, want %q", got, msg)
	}

	if h2Rejected.Load() != 1 {
		t.Fatalf("expected 1 initial HTTP/2 421 rejection, got %d", h2Rejected.Load())
	}
	if h1Accepted.Load() < 2 {
		t.Fatalf("expected HTTP/1.1 fallback requests after 421, got %d", h1Accepted.Load())
	}
}

func TestHTTPPoll405FallbackToGetOnlyHTTP2(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	secret := make([]byte, 32)
	if _, err := crand.Read(secret); err != nil {
		t.Fatal(err)
	}

	cert := makeTestSelfSignedCert(t, "api.klen-mebel-lab.ru")
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}

	rawLn, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()

	var post405 atomic.Int32
	var getH2Reqs atomic.Int32

	cfg := &ServerConfig{
		ListenAddr:   rawLn.Addr().String(),
		Domain:       "api.klen-mebel-lab.ru",
		SharedSecret: secret,
		OnConn: func(ac AcceptedConn) {
			defer ac.Conn.Close()
			buf := make([]byte, 32<<10)
			for {
				n, err := ac.Conn.Read(buf)
				if n > 0 {
					if _, werr := ac.Conn.Write(buf[:n]); werr != nil {
						return
					}
				}
				if err != nil {
					return
				}
			}
		},
	}
	cfg.httpPoll = newHTTPPollHub(ctx, cfg)
	cfg.httpPoll.hold = 500 * time.Millisecond

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// Simulate VK Cloud CDN default policy: reject all POST requests with 405 Not Allowed.
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			post405.Add(1)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path == DefaultHTTPPollPath && r.ProtoMajor == 2 {
			getH2Reqs.Add(1)
		}
		handleRequest(w, r, cfg)
	})
	srv := newWhisperaHTTPServer(cfg.ListenAddr, mux, tlsCfg)
	defer srv.Close()

	camoAddr := camoDecoyAddrForConfig(cfg)
	go srv.Serve(camoTLSListener(rawLn, cfg, tlsCfg, camoKeysFunc(cfg), camoAddr))

	conn, err := DialHTTPPoll(ctx, ClientConfig{
		ServerAddr:         rawLn.Addr().String(),
		ServerName:         "api.klen-mebel-lab.ru",
		FrontHost:          "api.klen-mebel-lab.ru",
		SharedSecret:       secret,
		HTTPPollSkipVerify: true,
	})
	if err != nil {
		t.Fatalf("DialHTTPPoll GET-only fallback failed: %v", err)
	}
	defer conn.Close()

	// 48 KiB spans 12 pipelined 4 KiB GET uplink chunks (testing out-of-order reassembly too).
	payload := make([]byte, 48<<10)
	if _, err := crand.Read(payload); err != nil {
		t.Fatal(err)
	}

	writeErr := make(chan error, 1)
	go func() {
		_, err := conn.Write(payload)
		writeErr <- err
	}()

	got := make([]byte, len(payload))
	if err := conn.SetReadDeadline(time.Now().Add(15 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatalf("ReadFull echo (GET-only) failed: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("Write (GET-only) failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("echoed payload mismatch in GET-only mode")
	}

	if post405.Load() != 1 {
		t.Fatalf("expected exactly 1 initial POST 405 before switching to GET-only, got %d", post405.Load())
	}
	if getH2Reqs.Load() < 12 {
		t.Fatalf("expected pipelined HTTP/2 GET requests, got %d", getH2Reqs.Load())
	}
}

func TestSNICertResolverHybridACMEAndClonedSNI(t *testing.T) {
	staticCert := makeTestSelfSignedCert(t, "static.local")
	acmeCert := makeTestSelfSignedCert(t, "klen-mebel-lab.ru")

	cfg := &ServerConfig{
		Domain: "klen-mebel-lab.ru",
	}
	var acmeCalls atomic.Int32
	resolver := sniCertResolver(cfg, &staticCert, func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		acmeCalls.Add(1)
		return &acmeCert, nil
	})

	// 1. Own domain (VK Cloud CDN origin) must get the ACME cert.
	gotACME, err := resolver(&tls.ClientHelloInfo{ServerName: "klen-mebel-lab.ru"})
	if err != nil || gotACME != &acmeCert {
		t.Fatalf("own domain did not receive ACME cert: got=%v err=%v", gotACME, err)
	}
	if acmeCalls.Load() != 1 {
		t.Fatalf("expected 1 ACME call, got %d", acmeCalls.Load())
	}

	// 2. Existing clients on other SNIs must bypass ACME and stay on static/cloned certs.
	gotOld, err := resolver(&tls.ClientHelloInfo{ServerName: "www.neurologylive.com"})
	if err != nil || gotOld != &staticCert {
		t.Fatalf("existing client SNI did not receive static/cloned cert: got=%v err=%v", gotOld, err)
	}
	if acmeCalls.Load() != 1 {
		t.Fatalf("ACME must not be called for non-ownDomain SNI, got %d calls", acmeCalls.Load())
	}
}

func writeTestSNICertPair(t *testing.T, dir, sni string) {
	t.Helper()
	cert := makeTestSelfSignedCert(t, sni)
	certPath, keyPath, ok := SNICertPaths(dir, sni)
	if !ok {
		t.Fatalf("SNICertPaths(%q) failed", sni)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]})
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestACMECertResolverPreservesClonedSNIAndALPN(t *testing.T) {
	decoyDir := t.TempDir()
	writeTestSNICertPair(t, decoyDir, "www.neurologylive.com")

	cfg := &ServerConfig{
		Domain:       "klen-mebel-lab.ru",
		ACMEDir:      t.TempDir(),
		DecoyCertDir: decoyDir,
	}

	// 1. acmeTLSConfig must keep acme-tls/1 alongside h2 and http/1.1 for TLS-ALPN-01.
	tlsCfg := acmeTLSConfig(cfg)
	for _, want := range []string{"h2", "http/1.1", "acme-tls/1"} {
		if !slices.Contains(tlsCfg.NextProtos, want) {
			t.Fatalf("acmeTLSConfig.NextProtos=%v missing %q", tlsCfg.NextProtos, want)
		}
	}

	// 2. acmeCertResolver must serve ACME for ownDomain & decoy probers,
	//    while still serving cloned SNI certs to authenticated legacy clients.
	acmeCert := makeTestSelfSignedCert(t, "klen-mebel-lab.ru")
	var acmeCalls atomic.Int32
	resolver := acmeCertResolver(cfg, func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		acmeCalls.Add(1)
		if normalizeDomain(hello.ServerName) != "klen-mebel-lab.ru" {
			t.Errorf("ACME called with unexpected SNI %q", hello.ServerName)
		}
		return &acmeCert, nil
	})

	// Own domain -> ACME cert.
	gotOwn, err := resolver(&tls.ClientHelloInfo{ServerName: "klen-mebel-lab.ru"})
	if err != nil || gotOwn != &acmeCert {
		t.Fatalf("ownDomain expected ACME cert: got=%v err=%v", gotOwn, err)
	}

	// Authenticated legacy client with cloned SNI -> cloned cert (no ACME call).
	gotLegacy, err := resolver(&tls.ClientHelloInfo{ServerName: "www.neurologylive.com"})
	if err != nil || gotLegacy == nil || gotLegacy == &acmeCert {
		t.Fatalf("legacy client expected cloned cert, got=%v err=%v", gotLegacy, err)
	}
	leaf, err := x509.ParseCertificate(gotLegacy.Certificate[0])
	if err != nil || leaf.Subject.CommonName != "www.neurologylive.com" {
		t.Fatalf("legacy client got wrong cert CN: err=%v cn=%v", err, leaf)
	}
	if acmeCalls.Load() != 1 {
		t.Fatalf("expected 1 ACME call after legacy client, got %d", acmeCalls.Load())
	}

	// Unauthenticated decoy probe with same SNI -> ACME cert (never leaks cloned cert).
	gotDecoy, err := resolver(&tls.ClientHelloInfo{
		ServerName: "www.neurologylive.com",
		Conn:       &prefixConn{decoy: true},
	})
	if err != nil || gotDecoy != &acmeCert {
		t.Fatalf("decoy probe expected ACME cert: got=%v err=%v", gotDecoy, err)
	}
	if acmeCalls.Load() != 2 {
		t.Fatalf("expected 2 ACME calls after decoy probe, got %d", acmeCalls.Load())
	}
}
