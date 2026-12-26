package protocol

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	crand "crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestParseDecoyOrigin(t *testing.T) {
	cases := []struct {
		raw                string
		scheme, host, port string
	}{
		{"", "", "", ""},
		{"https://127.0.0.1:8443", "https", "127.0.0.1", "8443"},
		{"http://127.0.0.1:8081/", "http", "127.0.0.1", "8081"},
		{"127.0.0.1:8443", "", "127.0.0.1", "8443"},
		{"[::1]:8443", "", "::1", "8443"},
		{"https://www.Example.COM./", "https", "www.example.com", ""},
		{"www.example.com:9443", "", "www.example.com", "9443"},
		{"www.example.com", "", "www.example.com", ""},
	}
	for _, tc := range cases {
		s, h, p := parseDecoyOrigin(tc.raw)
		if s != tc.scheme || h != tc.host || p != tc.port {
			t.Errorf("parseDecoyOrigin(%q) = (%q,%q,%q), want (%q,%q,%q)",
				tc.raw, s, h, p, tc.scheme, tc.host, tc.port)
		}
	}
}

func TestCamoDecoyAddrSelfStealNoLoopNoOpenRelay(t *testing.T) {
	// 1. Own domain + local HTTP decoy -> must return "" (served via local TLS + HTTP proxy).
	fnHTTP := camoDecoyAddrForConfig(&ServerConfig{
		ListenAddr:  ":443",
		Domain:      "my-site.example",
		DecoyOrigin: "http://127.0.0.1:8081",
	})
	for _, sni := range []string{"my-site.example", "google.com", "localhost", ""} {
		if got := fnHTTP(sni); got != "" {
			t.Errorf("self-steal HTTP decoy for sni=%q: got %q, want empty", sni, got)
		}
	}

	// 2. Own domain + accidental same-domain:443 DecoyOrigin -> self-loop prevented.
	fnSelfLoop := camoDecoyAddrForConfig(&ServerConfig{
		ListenAddr:  ":443",
		Domain:      "my-site.example",
		DecoyOrigin: "https://my-site.example",
	})
	if got := fnSelfLoop("my-site.example"); got != "" {
		t.Errorf("self-loop guard failed: got %q, want empty", got)
	}

	// 3. Own domain + local TLS decoy (host:port without scheme or with https://) -> preserves port and blocks open relay.
	for _, origin := range []string{"https://127.0.0.1:8443", "127.0.0.1:8443"} {
		fnLocalTLS := camoDecoyAddrForConfig(&ServerConfig{
			ListenAddr:  ":443",
			Domain:      "my-site.example",
			DecoyOrigin: origin,
		})
		for _, sni := range []string{"my-site.example", "google.com", ""} {
			if got := fnLocalTLS(sni); got != "127.0.0.1:8443" {
				t.Errorf("self-steal TLS decoy(%q) for sni=%q: got %q, want 127.0.0.1:8443", origin, sni, got)
			}
		}
	}
}

func TestCamoDecoyAddrClassicBlocksOpenSNIRelay(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "www.neurologylive.com.crt"), []byte("x"), 0600); err != nil {
		t.Fatal(err)
	}

	fn := camoDecoyAddrForConfig(&ServerConfig{
		DecoyCertDir: dir,
		DecoyOrigin:  "https://ria.ru",
	})

	if got := fn("www.neurologylive.com"); got != "www.neurologylive.com:443" {
		t.Errorf("configured SNI cert: got %q, want www.neurologylive.com:443", got)
	}
	if got := fn("ria.ru"); got != "ria.ru:443" {
		t.Errorf("configured DecoyOrigin: got %q, want ria.ru:443", got)
	}
	// Arbitrary unconfigured SNIs must NOT be relayed to the attacker's host.
	for _, probe := range []string{"google.com", "localhost", "internal.corp", ""} {
		if got := fn(probe); got != "ria.ru:443" {
			t.Errorf("unconfigured probe sni=%q: got %q, want fallback ria.ru:443", probe, got)
		}
	}

	// Without DecoyOrigin, fallback uses the configured SNI cert, never google.com.
	fnNoOrigin := camoDecoyAddrForConfig(&ServerConfig{DecoyCertDir: dir})
	if got := fnNoOrigin("google.com"); got != "www.neurologylive.com:443" {
		t.Errorf("fallback without origin: got %q, want www.neurologylive.com:443", got)
	}

	// With neither DecoyOrigin nor DecoyCertDir, never relay arbitrary SNI.
	fnBare := camoDecoyAddrForConfig(&ServerConfig{})
	if got := fnBare("google.com"); got != "" {
		t.Errorf("bare server must not open-relay google.com: got %q, want empty", got)
	}
}

func makeTestSelfSignedCert(t *testing.T, cn string) tls.Certificate {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), crand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(crand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
}

func TestStartQUICServersAllowsTLSConfigWithoutStaticCertPath(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cert := makeTestSelfSignedCert(t, "acme.example")
	tlsCfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	cfg := &ServerConfig{
		Domain:         "acme.example", // auto-ACME mode: TLSCert is intentionally empty
		QUICListenAddr: "127.0.0.1:0",
	}

	h3srv, _ := startQUICServers(ctx, cfg, http.NewServeMux(), tlsCfg, func() [][]byte { return nil }, func(string) string { return "" })
	if h3srv == nil {
		t.Fatal("startQUICServers returned nil in auto-ACME mode (TLSCert == \"\", tlsCfg != nil)")
	}
	defer h3srv.Close()
	if cfg.altSvcHeader == "" {
		t.Error("altSvcHeader was not populated for QUIC server")
	}
}

func TestPlainListenServesPerflowTunnelAndDecoy(t *testing.T) {
	decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Decoy", "yes")
		io.WriteString(w, "hello-decoy")
	}))
	defer decoy.Close()

	// Reserve a free loopback port.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := probeLn.Addr().String()
	probeLn.Close()

	secret := make([]byte, 32)
	crand.Read(secret)

	gotTunnel := make(chan []byte, 1)
	cfg := &ServerConfig{
		PlainListenAddr: addr,
		DecoyOrigin:     decoy.URL,
		SharedSecret:    secret,
		OnConn: func(ac AcceptedConn) {
			tail := make([]byte, 4)
			_, _ = io.ReadFull(ac.Conn, tail)
			gotTunnel <- tail
			ac.Conn.Close()
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errCh := make(chan error, 1)
	go func() { errCh <- ListenAndServe(ctx, cfg) }()

	// Wait until backend listener is accepting connections.
	deadline := time.Now().Add(3 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("backend h2c did not start on %s", addr)
		}
		time.Sleep(20 * time.Millisecond)
	}

	// 1. Authenticated Whispera perflow connection must reach OnConn.
	sessionID := make([]byte, 16)
	crand.Read(sessionID)
	tc, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer tc.Close()
	if _, err := tc.Write(append(perflowPreamble(secret, sessionID), []byte("PING")...)); err != nil {
		t.Fatal(err)
	}
	select {
	case tail := <-gotTunnel:
		if !bytes.Equal(tail, []byte("PING")) {
			t.Errorf("backend perflow tail = %q, want PING", tail)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("backend h2c did not authenticate perflow tunnel")
	}

	// 2. Normal HTTP request must be served by DecoyOrigin.
	resp, err := http.Get("http://" + addr + "/")
	if err != nil {
		t.Fatalf("decoy HTTP request failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.Header.Get("X-Decoy") != "yes" || string(body) != "hello-decoy" {
		t.Errorf("decoy response = (%q, %q), want (yes, hello-decoy)", resp.Header.Get("X-Decoy"), string(body))
	}
}

func TestSelfStealTLSDecoyEndToEnd(t *testing.T) {
	decoy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-SelfSteal", "ok")
		io.WriteString(w, "my-real-decoy-site")
	}))
	defer decoy.Close()

	cert := makeTestSelfSignedCert(t, "my-site.example")
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"h2", "http/1.1"},
	}

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer rawLn.Close()

	cfg := &ServerConfig{
		ListenAddr:  rawLn.Addr().String(),
		Domain:      "my-site.example",
		DecoyOrigin: decoy.URL,
	}
	cfg.proxy = newDecoyProxy(cfg.DecoyOrigin)

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		handleRequest(w, r, cfg)
	})
	srv := newWhisperaHTTPServer(cfg.ListenAddr, mux, tlsCfg)
	defer srv.Close()

	camoAddr := camoDecoyAddrForConfig(cfg)
	go srv.Serve(camoTLSListener(rawLn, cfg, tlsCfg, camoKeysFunc(cfg), camoAddr))

	// Both own-domain SNI and an arbitrary probe SNI (google.com) must hit the local decoy
	// directly without self-looping or relaying to google.com.
	for _, sni := range []string{"my-site.example", "google.com"} {
		client := &http.Client{
			Timeout: 3 * time.Second,
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					ServerName:         sni,
					InsecureSkipVerify: true,
				},
			},
		}
		resp, err := client.Get("https://" + rawLn.Addr().String() + "/")
		if err != nil {
			t.Fatalf("HTTPS decoy request for sni=%q failed: %v", sni, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.Header.Get("X-SelfSteal") != "ok" || string(body) != "my-real-decoy-site" {
			t.Errorf("sni=%q: decoy response = (%q, %q), want (ok, my-real-decoy-site)",
				sni, resp.Header.Get("X-SelfSteal"), string(body))
		}
	}
}

func TestDecoyDirStaticSiteNoListing(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<h1>Welcome</h1>"), 0644); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "assets")
	if err := os.MkdirAll(sub, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "app.css"), []byte("body{margin:0}"), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := &ServerConfig{DecoyDir: dir}
	cfg.decoyFS = newDecoyFileServer(cfg.DecoyDir)
	if cfg.decoyFS == nil {
		t.Fatal("newDecoyFileServer returned nil for valid dir")
	}

	// 1. Root serves index.html.
	rec := httptest.NewRecorder()
	serveDecoy(rec, httptest.NewRequest(http.MethodGet, "/", nil), cfg)
	if rec.Code != http.StatusOK || rec.Body.String() != "<h1>Welcome</h1>" {
		t.Errorf("GET /: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// 2. Static file serves normally.
	rec = httptest.NewRecorder()
	serveDecoy(rec, httptest.NewRequest(http.MethodGet, "/assets/app.css", nil), cfg)
	if rec.Code != http.StatusOK || rec.Body.String() != "body{margin:0}" {
		t.Errorf("GET /assets/app.css: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// 3. Directory without index.html must return 404 (no directory listing leak).
	rec = httptest.NewRecorder()
	serveDecoy(rec, httptest.NewRequest(http.MethodGet, "/assets/", nil), cfg)
	if rec.Code != http.StatusNotFound {
		t.Errorf("GET /assets/: code=%d, want 404 (directory listing must be disabled)", rec.Code)
	}
}
