package client

import (
	"context"
	"flag"
	stdlog "log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	logger "github.com/nekoskin/whispera/common/log"
	"github.com/nekoskin/whispera/common/runtime/lifecycle"
	"github.com/nekoskin/whispera/core/config"
	"github.com/nekoskin/whispera/core/killswitch"
	"github.com/nekoskin/whispera/core/protocol"
	"github.com/nekoskin/whispera/core/protocol/fingerprint"
	"github.com/nekoskin/whispera/core/socks5"
	"github.com/nekoskin/whispera/core/tunnel"

	"go.uber.org/automaxprocs/maxprocs"
)

func init() { _, _ = maxprocs.Set() }

var log = logger.Module("client")

var Version = "app/v0.9.15"

type clientRuntimeParams struct {
	mu               sync.RWMutex
	serverAddress    string
	asnBypassEnabled bool
	whisperaSecret   []byte
	tunnelPSK        []byte
	transports       []string
}

func (p *clientRuntimeParams) serverAddr() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.serverAddress
}

func (p *clientRuntimeParams) setServerAddr(addr string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if addr == "" || addr == p.serverAddress {
		return false
	}
	p.serverAddress = addr
	return true
}

var (
	configPath       = flag.String("config", "", "Path to configuration file")
	serverAddr       = flag.String("server", "", "Server address (host:port)")
	socksAddr        = flag.String("socks", "127.0.0.1:10800", "SOCKS5 listen address the external router connects to")
	connKey          = flag.String("key", "", "Connection key (whispera://...)")
	transport        = flag.String("transport", "tcp", "Transport mode: auto|tcp|udp")
	asnBypass        = flag.Bool("asn-bypass", false, "Enable ASN bypass for VPN/datacenter IP evasion")
	tlsFingerprint   = flag.String("tls-fingerprint", "chrome", "TLS fingerprint for ASN bypass: chrome, firefox, safari, ios, android")
	enableKillSwitch = flag.Bool("kill-switch", false, "Enable kill switch to prevent traffic leaks")
	allowLAN         = flag.Bool("allow-lan", true, "Allow LAN traffic when kill switch is enabled")
	userKey          = flag.String("user-key", "", "User private key (base64) for ML-mode auth — sets PSK without a full connection key")
	noInternalTun    = flag.Bool("no-tun", true, "Disable internal TUN (use external like Mihomo)")
	russianService   = flag.String("russian-service", "", "Enable Russian Service masquerading (e.g. vk_video)")
	controlPort      = flag.String("control-port", "10801", "Control server port (default 10801)")
	splitRulesJSON   = flag.String("split-rules", "", "Split tunnel rules as JSON, same format the host app uses")
	dnsUpstream      = flag.String("dns", "", "DNS upstream: host:port for UDP (8.8.8.8:53), https://... for DoH (https://1.1.1.1/dns-query). Empty = 1.1.1.1:53. 'system' = ISP resolver")
	tlsFragSize      = flag.Int("tls-fragment", 0, "TLS ClientHello fragment size in bytes (0=default 40, range 16-200). Smaller = harder for DPI but more RTT")
	tlsFragCount     = flag.Int("tls-fragment-count", 0, "How many records the ClientHello may become (0=default: 4-8, drawn per connection). Fewer records with a longer delay separate more than many with a short one")
	tlsFragCap       = flag.Int("tls-fragment-cap", 0, "Hard ceiling on ClientHello records whatever the dial policy picks (0 = no ceiling, the policy's record budget goes out as chosen)")
	tlsFragDelay     = flag.String("tls-fragment-delay", "", "Pause between hello fragments, milliseconds, as min-max (default 1-4). \"0\" splits without waiting: keeps the record split, drops up to 28ms per new connection")
	helloFrag        = flag.Bool("hello-frag", true, "Split the ClientHello across TLS records. Off sends it in one packet, the way a browser does; an inspector that counts packets before the server replies cannot tell us apart there")
	helloTCPSplit    = flag.Bool("hello-tcp-split", os.Getenv("WHISPERA_TCP_SPLIT") == "1", "Split the single ClientHello TLS record across TCP segments without adding extra TLS record headers")
	autoEvolve       = flag.Bool("auto-evolve", os.Getenv("WHISPERA_AUTO_EVOLVE") != "0", "Automatically evolve ClientHello bypass shapes when standard handshake arms are blocked")
	logFilePath      = flag.String("log-file", "", "Write logs to file (default: in-memory only, no disk storage)")
	forceSNIFlag     = flag.String("sni", "", "Force custom SNI in TLS ClientHello for all connections (e.g. www.google.com). Overrides asn-bypass SNI")
	subURL           = flag.String("sub-url", "", "Subscription URL for automatic key refresh (checked every 24h)")
	subInterval      = flag.Duration("sub-interval", 24*time.Hour, "Subscription refresh interval")
	bypassDNS        = flag.String("bypass-dns", "77.88.8.8:53", "DNS server used for bypass resolver (never goes through tunnel)")
	hwidFlag         = flag.Bool("hwid", true, "Send a persistent per-device ID in the handshake (false = random ID per connection)")
	ipv6Fallback     = flag.Bool("ipv6-fallback", true, "Dial the server's IPv6 address while connects to its IPv4 address get no answer, and go back once IPv4 answers again (needs whispera_ipv6 in the key)")
	ipv6Only         = flag.Bool("ipv6-only", false, "Dial the server only at its IPv6 address (needs whispera_ipv6 in the key)")
	forceFingerprint = flag.String("force-fingerprint", "", "Force a specific TLS fingerprint for the main tunnel handshake: chrome, chrome_120, chrome_115, firefox, firefox_120, safari, ios, android, edge. Empty = auto/random (default)")
	verbose          = flag.Bool("verbose", false, "Log every connection. Off keeps only failures and lifecycle events, so a page opening many connections a second does not flood the log")
	dialTraceMB      = flag.Int("dial-trace-mb", 0, "How many megabytes of dial history dials.csv keeps for training (0=default 4, negative keeps every line). Past it the oldest lines are dropped")
	pcapIface        = flag.String("pcap-iface", "", "Capture interface for the policy net's packet capture (empty = the interface that routes to the server, followed when the route moves)")
	pcapFilter       = flag.String("pcap-filter", "", "BPF filter for the policy net's packet capture (empty = the server's host and port)")
	pcapLog          = flag.Bool("pcap-log", false, "Log captured packets, at most a fixed number a second, into a separate <log-file>-packets log that is trimmed often")
	policyTrainer    = flag.String("policy-trainer", os.Getenv("WHISPERA_POLICY_TRAINER"), "PyTorch script that fine-tunes the policy net on this machine as dials come in (neural/mutate.py); empty keeps the shipped weights")
	policyPython     = flag.String("policy-python", envOr("WHISPERA_POLICY_PYTHON", "python"), "Python with PyTorch installed that runs -policy-trainer")
	patternDumps     = flag.String("pattern-dumps", os.Getenv("WHISPERA_PATTERN_DUMPS"), "Directory where the first dial of every block pattern the policy net never trained on is saved as a classic pcap (empty = dumps beside the client state)")
	stateDirFlag     = flag.String("state-dir", os.Getenv("WHISPERA_STATE_DIR"), "Directory for neural policy, dial trace, device ID, and pattern dumps")
	udpHold          = flag.Duration("udp-hold", envDuration("WHISPERA_UDP_HOLD", 80*time.Millisecond), "Longest a UDP datagram waits to leave together with the next ones, drawn at random per batch, so a call's steady rhythm does not show on the wire (0 = off). Adds up to this much one-way delay")
	udpHoldAlways    = flag.Bool("udp-hold-always", os.Getenv("WHISPERA_UDP_HOLD_ALWAYS") == "1", "Hold every UDP flow; off holds only flows to a target whose earlier flow was frozen")
	prewarmConns     = flag.Int("prewarm-conns", envInt("WHISPERA_PREWARM_CONNS", tunnel.DefaultPrewarmConns), "How many ready connections prewarm mode keeps open on a network that freezes connections after about 16 KB, opened one at a time (0 = never prewarm; at most -idle-conns)")
	cpuProfile       = flag.String("cpu-profile", os.Getenv("WHISPERA_CPU_PROFILE"), "Write a CPU profile of the first ten minutes here, as input for a profile-guided build (empty = off)")
	idleConns        = flag.Int("idle-conns", envInt("WHISPERA_IDLE_CONNS", tunnel.DefaultIdleConns), "How many finished connections stay open for the next flows to reuse (0 = close each one after its flow)")
	udpHoldFrozen    = flag.Bool("udp-hold-after-freeze", os.Getenv("WHISPERA_UDP_HOLD_AFTER_FREEZE") != "0", "Hold new UDP flows to a target whose earlier flow was frozen; off leaves that choice to the policy net alone")
)

func envOr(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}

func envInt(name string, fallback int) int {
	if n, err := strconv.Atoi(os.Getenv(name)); err == nil {
		return n
	}
	return fallback
}

func envDuration(name string, fallback time.Duration) time.Duration {
	if d, err := time.ParseDuration(os.Getenv(name)); err == nil {
		return d
	}
	return fallback
}

const (
	onlinePolicyFile  = "policy-online.json"
	genePoolFile      = "genes.json"
	thinkerStateFile  = "policy-thinker.json"
	synthConfigsFile  = "synthesized-configs.json"
	aiJournalFile     = "ai-journal.log"
	aiVocabFile       = "vocab.json"
	aiLLMFile         = "llm.json"
	aiMimicsFile      = "mimics.json"
	sniClonesFile     = "sni-clones.json"
	sigGuardFile      = "signature-guard.json"
	vmInventionsFile  = "invented-programs.json"
	dialTraceFile     = "dials.csv"
	patternDumpsDir   = "dumps"

	cpuProfileSpan = 10 * time.Minute

	gcPercentEnv       = "GOGC"
	memoryLimitEnv     = "GOMEMLIMIT"
	defaultGCPercent   = 100
	defaultMemoryLimit = 96 << 20
)

func loadOnlinePolicy(ctx context.Context) (*protocol.HandshakeStrategy, func()) {
	strategy := protocol.NewHandshakeStrategy()
	policyPath := onlinePolicyPath()
	if policyPath == "" {
		return strategy, func() {}
	}
	genePath := filepath.Join(filepath.Dir(policyPath), genePoolFile)
	thinkerPath := filepath.Join(filepath.Dir(policyPath), thinkerStateFile)
	synthCfgPath := filepath.Join(filepath.Dir(policyPath), synthConfigsFile)
	journalPath := filepath.Join(filepath.Dir(policyPath), aiJournalFile)
	vocabPath := filepath.Join(filepath.Dir(policyPath), aiVocabFile)
	llmPath := filepath.Join(filepath.Dir(policyPath), aiLLMFile)
	mimicsPath := filepath.Join(filepath.Dir(policyPath), aiMimicsFile)
	sniClonesPath := filepath.Join(filepath.Dir(policyPath), sniClonesFile)
	sigGuardPath := filepath.Join(filepath.Dir(policyPath), sigGuardFile)
	vmInvPath := filepath.Join(filepath.Dir(policyPath), vmInventionsFile)
	otaPath := filepath.Join(filepath.Dir(policyPath), "policy-ota.bin")
	tunnel.SetOTASavePath(otaPath)
	if v, err := protocol.LoadSavedOTA(otaPath, nil); err == nil && v > 0 {
		stdlog.Printf("[OTA] loaded saved signed weights v%d", v)
	}
	protocol.SharedThinker().ConfigurePaths(thinkerPath, synthCfgPath)
	if runtime.GOOS != "android" {
		protocol.SharedAIJournal().SetPath(journalPath)
		protocol.SharedLexicon().SetPath(vocabPath)
		protocol.SharedLLMBridge().SetPath(llmPath)
	}
	protocol.SharedMimicRegistry().SetPath(mimicsPath)
	protocol.SharedSNICloneProfiler().SetPath(sniClonesPath)
	protocol.SharedSignatureGuard().SetPath(sigGuardPath)
	protocol.SharedVMInventor().ConfigurePath(vmInvPath)

	save := func() {
		if err := protocol.SaveOnlinePolicy(policyPath); err != nil {
			stdlog.Printf("online policy save: %v", err)
		}
		if err := protocol.SaveGenePool(genePath); err != nil {
			stdlog.Printf("gene pool save: %v", err)
		}
		if err := protocol.SharedThinker().Save(); err != nil {
			stdlog.Printf("thinker state save: %v", err)
		}
		if err := protocol.SharedThinker().ConfigStore().Save(); err != nil {
			stdlog.Printf("synthesized configs save: %v", err)
		}
		if err := protocol.SharedMimicRegistry().Save(); err != nil {
			stdlog.Printf("mimic registry save: %v", err)
		}
		if err := protocol.SharedSNICloneProfiler().Save(); err != nil {
			stdlog.Printf("sni clones save: %v", err)
		}
		if err := protocol.SharedSignatureGuard().Save(); err != nil {
			stdlog.Printf("signature guard save: %v", err)
		}
		if err := protocol.SharedVMInventor().Save(); err != nil {
			stdlog.Printf("vm inventions save: %v", err)
		}
	}
	if err := os.MkdirAll(filepath.Dir(policyPath), 0o700); err != nil {
		stdlog.Printf("online policy dir: %v", err)
	}
	if err := protocol.LoadOnlinePolicy(policyPath); err != nil {
		if os.IsNotExist(err) {
			protocol.ResetOnlinePolicy()
		} else {
			stdlog.Printf("online policy load: %v", err)
		}
	}
	if err := protocol.LoadGenePool(genePath); err != nil {
		if os.IsNotExist(err) {
			protocol.ResetGenePool()
			tunnel.ResetAutoEvolve()
		} else {
			stdlog.Printf("gene pool load: %v", err)
		}
	}
	protocol.SetPolicyTrainer(*policyPython, *policyTrainer)

	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				save()
			}
		}
	}()
	return strategy, save
}

type clientRuntime struct {
	cfg       *config.ClientConfig
	ctx       context.Context
	handshake *protocol.HandshakeStrategy
	params    *clientRuntimeParams
}

func (r *clientRuntime) tunnelCfg(transport, addr string, tc map[string]interface{}) *tunnel.Config {
	c := &tunnel.Config{
		HandshakeStrategy:   r.handshake,
		ServerAddr:          addr,
		Transport:           transport,
		PSK:                 r.params.tunnelPSK,
		KeepaliveInterval:   30 * time.Second,
		EnableASNBypass:     r.params.asnBypassEnabled,
		WhisperaOptions:     whisperaOptions(r.cfg, r.params.whisperaSecret),
		TransportConfig:     tc,
		ForceSNI:            getGlobalSNI(),
		TLSFragmentSize:     *tlsFragSize,
		TLSFragmentCount:    *tlsFragCount,
		TLSFragmentCap:      *tlsFragCap,
		TLSFragmentDisabled: !*helloFrag,
		TLSTCPSplit:         *helloTCPSplit,
		AutoEvolveDisabled:  !*autoEvolve,
		PrewarmConns:        *prewarmConns,
		IdleConns:           *idleConns,
		ConnsSet:            true,
	}
	c.TLSFragmentDelayMinMs, c.TLSFragmentDelayMaxMs, c.TLSFragmentDelaySet = parseFragmentDelay(*tlsFragDelay)
	return c
}

func (r *clientRuntime) newTunnel(transport string) *tunnel.Manager {
	c := r.tunnelCfg(transport, r.params.serverAddr(), r.cfg.TransportConfig)
	c.TransportWhitelist = r.cfg.TransportWhitelist
	c.TransportBlacklist = r.cfg.TransportBlacklist
	m, _ := tunnel.New(c)
	return m
}

func (r *clientRuntime) entryCfg(e *TransportEntry) *tunnel.Config {
	e.mu.Lock()
	transport := e.Transport
	force := e.ForceObfuscation
	profile := e.BehavioralProfile
	customSNI := e.SNI
	noSNI := e.NoSNI
	rateLimitKB := e.RateLimitKB
	e.mu.Unlock()

	if customSNI == "" {
		customSNI = getGlobalSNI()
	}

	tc := r.cfg.TransportConfig
	if customSNI != "" && !noSNI {
		tc = make(map[string]interface{}, len(r.cfg.TransportConfig)+1)
		for k, v := range r.cfg.TransportConfig {
			tc[k] = v
		}
		tc["sni"] = customSNI
	}

	c := r.tunnelCfg(transport, r.params.serverAddr(), tc)
	c.ForceObfuscation = force
	c.BehavioralProfile = profile
	c.CustomSNI = customSNI
	c.NoSNI = noSNI
	c.RateLimitKB = rateLimitKB
	return c
}

func newPoolEntry(id, transport, server string, status connStatus, m *tunnel.Manager) *TransportEntry {
	return &TransportEntry{
		ID:               id,
		Transport:        transport,
		Server:           server,
		Enabled:          true,
		Obfuscated:       true,
		ForceObfuscation: true,
		Status:           status,
		mgr:              m,
	}
}

func (r *clientRuntime) addStandbyTransports() {
	addr := r.params.serverAddr()
	for _, transport := range r.params.transports[1:] {
		m := r.newTunnel(transport)
		e := newPoolEntry(pool.NextID(), transport, addr, connStatusStandby, m)
		pool.Add(e)
	}
}

func (r *clientRuntime) startSubscription() *config.SubscriptionManager {
	url := *subURL
	if url == "" && r.cfg != nil {
		url = r.cfg.SubscriptionURL
	}
	if url == "" && *connKey != "" {
		if ck, err := config.ParseConnectionKey(*connKey); err == nil {
			url = ck.SubscriptionURL
		}
	}
	if url == "" {
		return nil
	}

	stdlog.Printf("Subscription URL: %s (refresh every %s)", url, *subInterval)
	mgr := config.NewSubscriptionManager(url, *subInterval, func(keys []*config.ConnectionKey) {
		if len(keys) == 0 {
			return
		}
		best := keys[0]
		stdlog.Printf("Subscription updated: %d keys available, using %q (server=%s)", len(keys), best.Name, best.Server)
		if r.params.setServerAddr(best.Server) {
			stdlog.Printf("Subscription: server address updated to %s", best.Server)
		}
	})
	mgr.Start()
	return mgr
}

func newKillSwitch() *killswitch.KillSwitch {
	if !*enableKillSwitch {
		return nil
	}
	ks, err := killswitch.New(&killswitch.Config{
		Enabled:  true,
		AllowLAN: *allowLAN,
		AllowDNS: true,
	})
	if err != nil {
		stdlog.Printf("WARNING: Failed to create kill switch: %v", err)
		return nil
	}
	return ks
}

func armKillSwitch(ks *killswitch.KillSwitch, serverAddress string) {
	host, portStr, err := net.SplitHostPort(serverAddress)
	if err != nil {
		return
	}
	ip := net.ParseIP(host)
	if ks == nil || ip == nil {
		return
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return
	}
	ks.SetVPNServer(ip, port)
	if err := ks.Enable(); err != nil {
		stdlog.Printf("WARNING: Failed to enable kill switch: %v", err)
		return
	}
	stdlog.Printf("Kill Switch ENABLED - traffic blocked except to %s", host)
}

func (r *clientRuntime) connectPrimary(primary *TransportEntry, ks *killswitch.KillSwitch) {
	primary.mu.Lock()
	mgr := primary.mgr
	primary.mu.Unlock()

	setStatus := func(status connStatus, err error) {
		primary.mu.Lock()
		defer primary.mu.Unlock()

		if primary.mgr != mgr {
			return
		}

		primary.Status = status
		if err != nil {
			primary.Error = err.Error()
		} else {
			primary.ConnectedAt = time.Now()
		}
	}

	if err := mgr.Connect(r.ctx); err != nil {
		stdlog.Printf("Connect failed: %v", err)
		setStatus(connStatusFailed, err)
		if !pool.AnyConnected() {
			stdlog.Printf("Tunnel offline (fail-closed, will retry on next request)")
		}
		return
	}

	setStatus(connStatusConnected, nil)
	addr := r.params.serverAddr()
	stdlog.Printf("Connected to %s (%s)", addr, r.params.transports[0])

	if !*noInternalTun {
		return
	}

	armKillSwitch(ks, addr)
}

func newLifecycle() *lifecycle.Manager {
	mobileMu.Lock()
	lc := pkgLC
	mobileMu.Unlock()
	if lc != nil {
		return lc
	}
	return lifecycle.NewManager(lifecycle.Config{
		ShutdownTimeout: 30 * time.Second,
	})
}

func stopPool(socksMod *socks5.Module) {
	socksMod.Stop()
	for _, e := range pool.List() {
		e.mu.Lock()
		cancel := e.cancel
		mgr := e.mgr
		e.cancel = nil
		e.mu.Unlock()
		if cancel != nil {
			cancel()
		}
		if mgr != nil {
			mgr.Stop()
		}
	}
	pool.Reset()
}

func startCPUProfile(path string) func() {
	if path == "" {
		return func() {}
	}
	f, err := os.Create(path)
	if err == nil {
		err = pprof.StartCPUProfile(f)
	}
	if err != nil {
		stdlog.Printf("CPU profile %s: %v", path, err)
		if f != nil {
			f.Close()
		}
		return func() {}
	}
	stdlog.Printf("CPU profile of the next %s goes to %s", cpuProfileSpan, path)
	var once sync.Once
	stop := func() {
		once.Do(func() {
			pprof.StopCPUProfile()
			f.Close()
			stdlog.Printf("CPU profile written to %s", path)
		})
	}
	time.AfterFunc(cpuProfileSpan, stop)
	return stop
}

func waitForShutdown(ctx context.Context) {
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigChan)
	select {
	case <-sigChan:
	case <-ctx.Done():
	}
}

func RunMain() {
	if os.Getenv(gcPercentEnv) == "" {
		debug.SetGCPercent(defaultGCPercent)
	}
	if os.Getenv(memoryLimitEnv) == "" {
		debug.SetMemoryLimit(defaultMemoryLimit)
	}
	if !mobileMode {
		flag.Parse()
	}
	fingerprint.SetForced(*forceFingerprint)

	setupLogging()
	defer func() {
		if r := recover(); r != nil {
			stdlog.Printf("[Error] app/client: FATAL PANIC: %v\n%s", r, debug.Stack())
			panic(r)
		}
	}()
	defer startCPUProfile(*cpuProfile)()
	cfg := loadClientConfig()

	lc := newLifecycle()
	defer lc.Stop()
	ctx := lc.Context()

	migrateLegacyStateDir()
	logDeviceID()
	if mobileMode {
		tunnel.SetDialTracePath(statePath(dialTraceFile))
	}
	checkAutoResetOnStartup(cfg.Server)
	strategy, flushPolicy := loadOnlinePolicy(ctx)
	defer flushPolicy()

	socksMod, dnsMod, stm := setupNetworking(cfg)
	defer stopPool(socksMod)

	r := &clientRuntime{
		cfg:       cfg,
		ctx:       ctx,
		handshake: strategy,
		params:    resolveRuntimeParams(cfg),
	}
	tunnel.SetControlEndpoints(*bypassDNS, defaultDNSUpstream)
	if tunnel.CaptureBuilt() {
		if *pcapLog && *logFilePath != "" {
			packets, err := newTrimmingLog(packetLogPath(*logFilePath), packetLogLimits)
			if err != nil {
				fatalf("Packet log: %v", err)
			}
			defer func() {
				tunnel.SetPacketLog(nil)
				if packets.f != nil {
					_ = packets.f.Close()
				}
			}()
			tunnel.SetPacketLog(packets)
		}
		pcapCfg := tunnel.PcapConfig{Interface: *pcapIface, Filter: *pcapFilter, Server: r.params.serverAddr(), LogPackets: *pcapLog}
		if err := tunnel.StartPcap(pcapCfg); err != nil {
			fatalf("Packet capture for the policy net: %v", err)
		}
		dumps := *patternDumps
		if dumps == "" {
			dumps = statePath(patternDumpsDir)
		}
		tunnel.SetPatternDumps(dumps)
	}

	tunnels := newTunnelPool(
		func(e *TransportEntry, c *tunnel.Config) bool {
			return restartTransportEntry(ctx, e, c)
		},
		r.entryCfg,
	)
	dnsMod.SetDialContext(tunnels.DialStream)
	protocol.SharedSNICloneProfiler().SetFallbackDialer(tunnels.DialStream)
	defer protocol.SharedSNICloneProfiler().SetFallbackDialer(nil)
	startGeoIPRefresh(ctx, stm, dnsMod, tunnels.DialStream)
	socksMod.SetTunnel(tunnels)
	if err := socksMod.Start(); err != nil {
		fatalf("Failed to start SOCKS5: %v", err)
	}

	primary := newPoolEntry(pool.NextID(), r.params.transports[0], r.params.serverAddr(),
		connStatusConnecting, r.newTunnel(r.params.transports[0]))
	pool.Add(primary)
	r.addStandbyTransports()

	controlAddr = "127.0.0.1:" + *controlPort
	globalDNS = dnsMod

	reconnectEntry = func(e *TransportEntry) {
		restartTransportEntry(ctx, e, r.entryCfg(e))
	}

	if subMgr := r.startSubscription(); subMgr != nil {
		defer subMgr.Stop()
	}

	startControlServer(ctx)
	if err := lc.Start(); err != nil {
		fatalf("Failed to start: %v", err)
	}

	ks := newKillSwitch()
	if ks != nil {
		defer func() {
			if err := ks.Disable(); err != nil {
				stdlog.Printf("WARNING: Failed to disable kill switch: %v", err)
			}
		}()
	}
	r.connectPrimary(primary, ks)

	_ = controlAddr

	waitForShutdown(ctx)
}

// parseFragmentDelay reads "min-max", "n" or "0" milliseconds. An empty or
// unreadable value leaves the tunnel default in place; "0" is a real answer
// and means no wait at all.
func parseFragmentDelay(spec string) (minMs, maxMs int, set bool) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return 0, 0, false
	}
	lo, hi, ranged := strings.Cut(spec, "-")
	minMs, err := strconv.Atoi(strings.TrimSpace(lo))
	if err != nil || minMs < 0 {
		return 0, 0, false
	}
	if !ranged {
		return minMs, minMs, true
	}
	maxMs, err = strconv.Atoi(strings.TrimSpace(hi))
	if err != nil || maxMs < minMs {
		return minMs, minMs, true
	}
	return minMs, maxMs, true
}
