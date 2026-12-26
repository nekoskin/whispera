package protocol

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	stdlog "log"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
)

// SNICloneProfile holds real wire measurements of the legitimate HTTPS service
// named in a tunnel's SNI (negotiated ALPN, TLS version, protocol grammar, and
// empirical packet/TLS-record size+timing MimicProfileSpec) so the tunnel can
// clone that exact service's external traffic fingerprint ("под копирку").
type SNICloneProfile struct {
	Host           string           `json:"host"`
	MimicName      string           `json:"mimic_name"`
	ALPN           []string         `json:"alpn"`
	NegotiatedALPN string           `json:"negotiated_alpn"`
	Grammar        string           `json:"grammar"`
	TLSVersion     uint16           `json:"tls_version"`
	PadTarget      int              `json:"pad_target,omitempty"`
	Source         string           `json:"source"` // "active_probe", "live_passive", "active+passive"
	MeasuredAt     int64            `json:"measured_at"`
	Samples        int              `json:"samples"`
	SizeP50        int              `json:"size_p50"`
	GapP50Ms       float64          `json:"gap_p50_ms"`
	Spec           MimicProfileSpec `json:"spec"`
}

func sniMimicName(host string) string {
	host = normalizeDomain(host)
	clean := strings.NewReplacer(".", "_", "-", "_").Replace(host)
	if len(clean) > 26 {
		clean = clean[:26]
	}
	return sanitizeMimicName("sni_" + clean)
}

type sniCloneDisk struct {
	Version  int                         `json:"v"`
	Updated  int64                       `json:"updated"`
	Profiles map[string]*SNICloneProfile `json:"profiles"`
}

// SNICloneProfiler maintains real cloned traffic profiles per SNI hostname,
// persisted in %APPDATA%\whispera\sni-clones.json and registered in MimicRegistry.
type SNICloneProfiler struct {
	mu           sync.RWMutex
	path         string
	profiles     map[string]*SNICloneProfile
	tracked      map[string]bool
	inFlight     map[string]bool
	failedAt     map[string]time.Time
	probeFunc    func(ctx context.Context, host string) (*SNICloneProfile, error)
	fallbackDial func(ctx context.Context, network, addr string) (net.Conn, error)
	ttl          time.Duration
	failBackoff  time.Duration
}

var (
	sharedSNICloneOnce sync.Once
	sharedSNICloneInst *SNICloneProfiler
)

func SharedSNICloneProfiler() *SNICloneProfiler {
	sharedSNICloneOnce.Do(func() {
		sharedSNICloneInst = NewSNICloneProfiler("")
	})
	return sharedSNICloneInst
}

func NewSNICloneProfiler(path string) *SNICloneProfiler {
	p := &SNICloneProfiler{
		path:        path,
		profiles:    map[string]*SNICloneProfile{},
		tracked:     map[string]bool{},
		inFlight:    map[string]bool{},
		failedAt:    map[string]time.Time{},
		probeFunc:   probeSNIServiceWire,
		ttl:         24 * time.Hour,
		failBackoff: 60 * time.Second,
	}
	if path != "" {
		_ = p.Load(path)
	}
	return p
}

// SetFallbackDialer configures an alternate dialer (e.g., the active VPN tunnel)
// used when the SNI host cannot be reached or resolved directly from the ISP.
func (p *SNICloneProfiler) SetFallbackDialer(fn func(ctx context.Context, network, addr string) (net.Conn, error)) {
	p.mu.Lock()
	p.fallbackDial = fn
	p.mu.Unlock()
}

func (p *SNICloneProfiler) SetPath(path string) {
	p.mu.Lock()
	p.path = path
	p.mu.Unlock()
	if path != "" {
		_ = p.Load(path)
	}
}

func (p *SNICloneProfiler) Load(path string) error {
	var disk sniCloneDisk
	if err := ReadJSONWithBackup(path, &disk); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	reg := SharedMimicRegistry()
	for host, prof := range disk.Profiles {
		if prof == nil || host == "" {
			continue
		}
		h := normalizeDomain(host)
		prof.Host = h
		prof.Spec.Sanitize()
		p.profiles[h] = prof
		p.tracked[h] = true
		if prof.Spec.Phase0Max > 0 || prof.Spec.Phase1Max > 0 {
			reg.Register(prof.Spec)
		}
	}
	return nil
}

func (p *SNICloneProfiler) Save() error {
	p.mu.RLock()
	path := p.path
	if path == "" {
		p.mu.RUnlock()
		return nil
	}
	disk := sniCloneDisk{
		Version:  1,
		Updated:  time.Now().Unix(),
		Profiles: p.profiles,
	}
	data, err := json.MarshalIndent(disk, "", "  ")
	p.mu.RUnlock()
	if err != nil {
		return err
	}
	return AtomicWriteFile(path, data, 0o600)
}

func (p *SNICloneProfiler) IsTracked(host string) bool {
	host = normalizeDomain(host)
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.tracked[host]
}

// Get returns a cached real SNICloneProfile for host if available.
func (p *SNICloneProfiler) Get(host string) (*SNICloneProfile, bool) {
	host = normalizeDomain(host)
	if host == "" {
		return nil, false
	}
	p.mu.RLock()
	prof, ok := p.profiles[host]
	p.mu.RUnlock()
	if !ok || prof == nil {
		return nil, false
	}
	cp := *prof
	cp.ALPN = append([]string(nil), prof.ALPN...)
	return &cp, true
}

// All returns all cloned SNI profiles sorted by host.
func (p *SNICloneProfiler) All() []SNICloneProfile {
	p.mu.RLock()
	defer p.mu.RUnlock()
	out := make([]SNICloneProfile, 0, len(p.profiles))
	for _, prof := range p.profiles {
		if prof != nil {
			cp := *prof
			cp.ALPN = append([]string(nil), prof.ALPN...)
			out = append(out, cp)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Host < out[j].Host })
	return out
}

// EnsureAsync marks host as an active tunnel SNI and schedules a non-blocking
// real probe if no fresh profile exists yet. Never blocks the tunnel dial path.
func (p *SNICloneProfiler) EnsureAsync(host string) {
	host = normalizeDomain(host)
	if isPrivateOrIPLiteral(host) || !strings.Contains(host, ".") {
		return
	}
	p.mu.Lock()
	p.tracked[host] = true
	if prof, ok := p.profiles[host]; ok && prof != nil && time.Since(time.Unix(prof.MeasuredAt, 0)) < p.ttl {
		p.mu.Unlock()
		return
	}
	if p.inFlight[host] {
		p.mu.Unlock()
		return
	}
	if failedAt, ok := p.failedAt[host]; ok && time.Since(failedAt) < p.failBackoff {
		p.mu.Unlock()
		return
	}
	if os.Getenv("WHISPERA_SNI_PROBE") == "0" {
		p.mu.Unlock()
		return
	}
	p.inFlight[host] = true
	fn := p.probeFunc
	fbDial := p.fallbackDial
	p.mu.Unlock()

	go func() {
		defer func() {
			p.mu.Lock()
			delete(p.inFlight, host)
			p.mu.Unlock()
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		prof, err := fn(ctx, host)
		cancel()
		if (err != nil || prof == nil) && fbDial != nil {
			fbCtx, fbCancel := context.WithTimeout(context.Background(), 7*time.Second)
			fbProf, fbErr := probeSNIServiceWireWithDial(fbCtx, host, fbDial, "tunnel_probe")
			fbCancel()
			if fbErr == nil && fbProf != nil {
				prof, err = fbProf, nil
			} else if fbErr != nil {
				err = fmt.Errorf("direct: %v; tunnel: %v", err, fbErr)
			}
		}
		if err != nil || prof == nil {
			// Fall back to passive samples if user already visited this host.
			if samps, frames, flows := SharedLiveMimicLearner().HostSamples(host); len(samps) >= 16 {
				name := sniMimicName(host)
				desc := fmt.Sprintf("Live passive clone of %s (%d frames, %d flows)", host, frames, flows)
				if spec, p50, gap50, ok := SynthesizeMimicFromSamples(name, desc, samps); ok {
					p.UpdateFromPassive(host, spec, int(frames), p50, gap50)
					stdlog.Printf("[SNI-CLONE] passive clone saved for %s (%d frames)", host, frames)
					return
				}
			}
			stdlog.Printf("[SNI-CLONE] probe %s failed: %v", host, err)
			p.mu.Lock()
			p.failedAt[host] = time.Now()
			p.mu.Unlock()
			return
		}
		p.Store(*prof)
		stdlog.Printf("[MASK] cloned TLS profile for %s (%s)", prof.Host, prof.NegotiatedALPN)
	}()
}

// ProbeSync runs an immediate synchronous probe of host:443 and persists the
// cloned SNI profile (used by CLI / API / tests).
func (p *SNICloneProfiler) ProbeSync(ctx context.Context, host string) (SNICloneProfile, error) {
	host = normalizeDomain(host)
	if isPrivateOrIPLiteral(host) || !strings.Contains(host, ".") {
		return SNICloneProfile{}, fmt.Errorf("invalid SNI hostname %q", host)
	}
	p.mu.Lock()
	p.tracked[host] = true
	fn := p.probeFunc
	fbDial := p.fallbackDial
	p.mu.Unlock()

	prof, err := fn(ctx, host)
	if (err != nil || prof == nil) && fbDial != nil {
		fbProf, fbErr := probeSNIServiceWireWithDial(ctx, host, fbDial, "tunnel_probe")
		if fbErr == nil && fbProf != nil {
			prof, err = fbProf, nil
		}
	}
	if err != nil {
		return SNICloneProfile{}, err
	}
	p.Store(*prof)
	stdlog.Printf("[MASK] cloned TLS profile for %s (%s)", prof.Host, prof.NegotiatedALPN)
	return *prof, nil
}

// Store persists a measured SNICloneProfile and registers its MimicProfileSpec
// in SharedMimicRegistry so it executes genuinely on the wire.
func (p *SNICloneProfiler) Store(prof SNICloneProfile) {
	prof.Host = normalizeDomain(prof.Host)
	if prof.Host == "" {
		return
	}
	if prof.Spec.Phase0Max > 0 || prof.Spec.Phase1Max > 0 {
		if prof.MimicName == "" {
			prof.MimicName = sniMimicName(prof.Host)
		}
		prof.Spec.Name = prof.MimicName
		prof.Spec.Sanitize()
		savedSpec := SharedMimicRegistry().Register(prof.Spec)
		prof.Spec = savedSpec
	} else {
		prof.MimicName = ""
	}
	if prof.MeasuredAt == 0 {
		prof.MeasuredAt = time.Now().Unix()
	}

	p.mu.Lock()
	p.tracked[prof.Host] = true
	cp := prof
	p.profiles[prof.Host] = &cp
	delete(p.failedAt, prof.Host)
	// Keep at most 64 SNI profiles (evict oldest).
	if len(p.profiles) > 64 {
		var oldestHost string
		var oldestAt int64 = 1<<62 - 1
		for h, pr := range p.profiles {
			if pr.MeasuredAt < oldestAt {
				oldestAt = pr.MeasuredAt
				oldestHost = h
			}
		}
		if oldestHost != "" && oldestHost != prof.Host {
			delete(p.profiles, oldestHost)
		}
	}
	p.mu.Unlock()
	_ = p.Save()
}

// UpdateFromPassive refines an SNICloneProfile with richer real passive user
// traffic measurements collected by LiveMimicLearner.
func (p *SNICloneProfiler) UpdateFromPassive(host string, spec MimicProfileSpec, samples, p50 int, gapP50 float64) {
	host = normalizeDomain(host)
	if host == "" {
		return
	}
	p.mu.Lock()
	existing := p.profiles[host]
	prof := SNICloneProfile{
		Host:       host,
		MimicName:  spec.Name,
		ALPN:       []string{"h2", "http/1.1"},
		Grammar:    "masked_tls",
		Source:     "live_passive",
		MeasuredAt: time.Now().Unix(),
		Samples:    samples,
		SizeP50:    p50,
		GapP50Ms:   gapP50,
		Spec:       spec,
	}
	if existing != nil {
		if len(existing.ALPN) > 0 {
			prof.ALPN = append([]string(nil), existing.ALPN...)
		}
		prof.NegotiatedALPN = existing.NegotiatedALPN
		if existing.Grammar != "" {
			prof.Grammar = existing.Grammar
		}
		prof.TLSVersion = existing.TLSVersion
		prof.PadTarget = existing.PadTarget
		if existing.Source == "active_probe" || existing.Source == "active+passive" {
			prof.Source = "active+passive"
		}
	}
	p.mu.Unlock()
	p.Store(prof)
}

// wireTapConn records raw encrypted TLS record lengths and inter-record gaps on
// the real TCP wire underneath a uTLS probe connection.
type wireTapConn struct {
	net.Conn
	mu          sync.Mutex
	samples     []pcapSample
	lastReadNs  int64
	lastWriteNs int64
}

func (w *wireTapConn) tap(dir string, lastNs *int64, data []byte) {
	sizes := extractTLSDataSizes(data)
	if len(sizes) == 0 {
		return
	}
	now := time.Now().UnixNano()
	w.mu.Lock()
	defer w.mu.Unlock()
	gapMs := -1.0
	if *lastNs > 0 && now > *lastNs {
		g := float64(now-*lastNs) / 1e6
		if g >= 0.05 && g <= 500.0 {
			gapMs = g
		}
	}
	*lastNs = now
	for i, sz := range sizes {
		g := -1.0
		if i == 0 {
			g = gapMs
		}
		w.samples = append(w.samples, pcapSample{flowKey: dir, size: sz, gapMs: g})
	}
}

func (w *wireTapConn) Read(p []byte) (int, error) {
	n, err := w.Conn.Read(p)
	if n > 0 {
		w.tap("down", &w.lastReadNs, p[:n])
	}
	return n, err
}

func (w *wireTapConn) Write(p []byte) (int, error) {
	n, err := w.Conn.Write(p)
	if n > 0 {
		w.tap("up", &w.lastWriteNs, p[:n])
	}
	return n, err
}

// probeSNIServiceWire connects to host:443 with a real browser ClientHello,
// records its negotiated ALPN, TLS version, and real encrypted TLS Application
// Data record sizes/timings during an honest lightweight HTTPS request, and
// synthesizes an exact SNICloneProfile.
func probeSNIServiceWire(ctx context.Context, host string) (*SNICloneProfile, error) {
	dialer := &net.Dialer{Timeout: 3500 * time.Millisecond}
	return probeSNIServiceWireWithDial(ctx, host, dialer.DialContext, "active_probe")
}

func probeSNIServiceWireWithDial(ctx context.Context, host string, dialFn func(ctx context.Context, network, addr string) (net.Conn, error), probeSource string) (*SNICloneProfile, error) {
	rawConn, err := dialFn(ctx, "tcp", net.JoinHostPort(host, "443"))
	if err != nil {
		return nil, err
	}
	defer rawConn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	} else {
		_ = rawConn.SetDeadline(time.Now().Add(5 * time.Second))
	}

	tap := &wireTapConn{Conn: rawConn}
	uconn := utls.UClient(tap, &utls.Config{
		ServerName:         host,
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
	}, utls.HelloChrome_Auto)
	if err := uconn.HandshakeContext(ctx); err != nil {
		return nil, err
	}

	cs := uconn.ConnectionState()
	neg := strings.ToLower(strings.TrimSpace(cs.NegotiatedProtocol))
	alpn := []string{"h2", "http/1.1"}
	grammar := "masked_tls"
	switch neg {
	case "h2":
		alpn = []string{"h2", "http/1.1"}
		grammar = "http2_data"
	case "http/1.1":
		alpn = []string{"http/1.1"}
		grammar = "masked_tls"
	}

	// Perform a single honest lightweight request so we measure real TLS
	// Application Data records produced by this exact server.
	if neg == "h2" {
		// HTTP/2 client connection preface + empty SETTINGS frame + SETTINGS ACK.
		preface := "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
		settingsFrame := []byte{0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00}
		_, _ = uconn.Write(append([]byte(preface), settingsFrame...))
		// Send a minimal PING frame to elicit a real server frame burst.
		pingFrame := []byte{0x00, 0x00, 0x08, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 1, 2, 3, 4, 5, 6, 7, 8}
		_, _ = uconn.Write(pingFrame)
	} else {
		req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: Mozilla/5.0\r\nAccept: */*\r\nConnection: close\r\n\r\n", host)
		_, _ = uconn.Write([]byte(req))
	}

	_ = rawConn.SetReadDeadline(time.Now().Add(1500 * time.Millisecond))
	buf := make([]byte, 16384)
	totalRead := 0
	for totalRead < 64*1024 {
		n, rerr := uconn.Read(buf)
		if n > 0 {
			totalRead += n
		}
		if rerr != nil || rerr == io.EOF {
			break
		}
		// Once we have enough TLS data records, stop early.
		tap.mu.Lock()
		nSamp := len(tap.samples)
		tap.mu.Unlock()
		if nSamp >= 16 {
			break
		}
	}

	tap.mu.Lock()
	samples := append([]pcapSample(nil), tap.samples...)
	tap.mu.Unlock()

	name := sniMimicName(host)
	descPrefix := fmt.Sprintf("Cloned from real %s:443 (ALPN=%s, %d wire TLS records)", host, neg, len(samples))
	spec, p50, gap50, ok := SynthesizeMimicFromSamples(name, descPrefix, samples)
	// Build the mimic spec ONLY from genuinely observed wire TLS records.
	// If the server completed TLS+ALPN but yielded zero Application Data records
	// during the probe, we still keep its real measured ALPN+Grammar+TLSVersion
	// without fabricating a fake MimicProfileSpec!
	source := probeSource
	if source == "" {
		source = "active_probe"
	}
	if !ok {
		if passSamps, frames, flows := SharedLiveMimicLearner().HostSamples(host); len(passSamps) >= 8 {
			spec, p50, gap50, ok = SynthesizeMimicFromSamples(name,
				fmt.Sprintf("Cloned from %s:443 ALPN=%s + passive live (%d frames, %d flows)", host, neg, frames, flows), passSamps)
			if ok {
				source = "active+passive"
			}
		}
	}
	if !ok {
		var szs []int
		for _, s := range samples {
			if s.size > 0 {
				szs = append(szs, s.size)
			}
		}
		sort.Ints(szs)
		if len(szs) > 0 {
			lo := clampInt(szs[0], 64, 1400)
			hi := clampInt(szs[len(szs)-1], lo+64, framedMaxData)
			med := szs[len(szs)/2]
			p50 = med
			spec = MimicProfileSpec{
				Name:            name,
				Description:     fmt.Sprintf("Cloned from %s:443 (ALPN=%s, %d wire records, median=%dB)", host, neg, len(szs), med),
				Phase0Min:       lo,
				Phase0Max:       clampInt(med, lo, 1400),
				Phase0BurstMin:  2,
				Phase0BurstMax:  6,
				Phase0PaceMinMs: 1,
				Phase0PaceMaxMs: 4,
				Phase1Min:       clampInt(med, 128, hi),
				Phase1Max:       hi,
				Phase1BurstMin:  1,
				Phase1BurstMax:  4,
				Phase1PaceMinMs: 0,
				Phase1PaceMaxMs: 3,
				MaxPad:          256,
			}
			spec.Sanitize()
		} else {
			// Honest handshake-only result: ALPN & Grammar are real, no fake mimic sizes.
			name = ""
			spec = MimicProfileSpec{}
			p50 = 0
			gap50 = 0
			source = "active_handshake_only"
		}
	}

	return &SNICloneProfile{
		Host:           host,
		MimicName:      name,
		ALPN:           alpn,
		NegotiatedALPN: neg,
		Grammar:        grammar,
		TLSVersion:     cs.Version,
		Source:         source,
		MeasuredAt:     time.Now().Unix(),
		Samples:        len(samples),
		SizeP50:        p50,
		GapP50Ms:       gap50,
		Spec:           spec,
	}, nil
}
