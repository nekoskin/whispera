package tunnel

import (
	"context"
	"fmt"
	stdlog "log"
	"net"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	logger "github.com/nekoskin/whispera/common/log"
	"github.com/nekoskin/whispera/common/runtime/base"
	"github.com/nekoskin/whispera/common/runtime/events"
	"github.com/nekoskin/whispera/common/runtime/interfaces"
	asnbypass "github.com/nekoskin/whispera/core/asn_bypass"
	"github.com/nekoskin/whispera/core/killswitch"

	xmux "github.com/sagernet/sing-mux"
	"github.com/sagernet/sing/common/control"
)

var log = logger.Module("tunnel")

var _ interfaces.Module = (*Manager)(nil)

func safeGo(name string, fn func()) {
	go func() {
		defer func() {
			if r := recover(); r != nil {
				stack := debug.Stack()
				stdlog.Printf("[Error] transport/tunnel: PANIC in %s: %v\n%s", name, r, stack)
				log.Error("PANIC in %s: %v\n%s", name, r, stack)
			}
		}()
		fn()
	}()
}

const (
	ModuleName    = "tunnel.manager"
	ModuleVersion = "1.0.0"

	FrameHeaderSize  = 8
	FrameTypeConnect = 0x01
	FrameTypeData    = 0x04
	FrameTypeClose   = 0x05
)

type Manager struct {
	*base.Module
	config *Config

	sm *tunnelStateMachine

	smClient        *xmux.Client
	smUDPClient     *xmux.Client
	smMu            sync.Mutex
	muxRefusals     atomic.Int32
	muxRetries      atomic.Int32
	muxRefusedFlows atomic.Int64
	muxOverflowed   atomic.Bool
	muxProven       atomic.Bool

	// SYN-storm protection: bounds concurrent per-flow direct TCP dials and
	// temporarily diverts bursts to stream-mux after repeated connect timeouts.
	perFlowDialing  atomic.Int32
	synFailStreak   atomic.Int32
	synStormUntil   atomic.Int64
	synStormLogged  atomic.Bool

	overQUIC    fallback
	overIPv6    fallback
	ipv6Missing atomic.Bool
	quicNoFlows atomic.Bool

	idle idleSet

	modes                 modeSelector
	prewarming            atomic.Bool
	prewarmConns          int
	prewarmKick           chan struct{}
	stopped               chan struct{}
	stopCtx               context.Context
	stopCancel            context.CancelFunc
	stopOnce              sync.Once
	prewarmWanted         atomic.Int64
	prewarmHeldUntil      atomic.Int64
	muxLastRead           atomic.Int64
	serverSupportsGrammar atomic.Bool
	swarmSyncedAt         atomic.Int64

	connMu    sync.RWMutex
	sessionID uint32

	currentSNI string

	reconnectAttempts uint32
	reconnecting      int32
	bytesUp           uint64
	bytesDown         uint64
	connectedAt       time.Time

	reconnectDone chan struct{}

	onStateChange func(TunnelState)

	killSwitch killSwitchController

	obfuscator      interfaces.Obfuscator
	asnBypassDialer tcpBypassDialer

	selector *selector

	boFailCount     int32
	boLastSuccessAt int64

	connCfg connConfig

	failure atomic.Pointer[FailureCause]

	lastGoodMu        sync.RWMutex
	lastGoodSNI       string
	lastGoodTransport string

	qualityRTTEWMA int64
	missedKAs      int32
}

const (
	defaultFragmentDelayMinMs = 1
	defaultFragmentDelayMaxMs = 4
)

func newASNBypassDialer(cfg *Config) *asnbypass.Dialer {
	minMs, maxMs := defaultFragmentDelayMinMs, defaultFragmentDelayMaxMs
	if cfg.TLSFragmentDelaySet {
		minMs, maxMs = cfg.TLSFragmentDelayMinMs, cfg.TLSFragmentDelayMaxMs
	}
	return asnbypass.NewDialer(&asnbypass.Config{
		EnableTLSFragmentation: !cfg.TLSFragmentDisabled && os.Getenv("WHISPERA_HELLO_FRAG") != "0",
		TCPSplitOnly:           cfg.TLSTCPSplit || os.Getenv("WHISPERA_TCP_SPLIT") == "1",
		TLSFragmentSize:        cfg.TLSFragmentSize,
		FragmentDelayMinMs:     minMs,
		FragmentDelayMaxMs:     maxMs,
		MaxFragments:           cfg.TLSFragmentCount,
		MaxHelloRecords:        cfg.TLSFragmentCap,
		Control:                bindDefaultRoute,
	})
}

var (
	serverInterface atomic.Value
	bindFailed      atomic.Bool
	mssClampFailed  atomic.Bool
)

const serverMSSClampDefault = 1360

func serverMSSClamp() int {
	if v := strings.TrimSpace(os.Getenv("WHISPERA_MSS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			return n
		}
	}
	return serverMSSClampDefault
}

func bindDefaultRoute(network, address string, c syscall.RawConn) error {
	if err := clampServerMSS(network, c, serverMSSClamp()); err != nil && mssClampFailed.CompareAndSwap(false, true) {
		stdlog.Printf("[WARN] could not clamp the server connection MSS, so a middle hop with a smaller MTU and filtered ICMP can black-hole large transfers: %v", err)
	}
	index, name := defaultRouteInterface()
	if index == 0 {
		return nil
	}
	if err := control.BindToInterface(nil, name, index)(network, address, c); err != nil {
		if bindFailed.CompareAndSwap(false, true) {
			stdlog.Printf("[WARN] could not bind connections to the server to %s, they follow the routing table, so another VPN's routes can take them: %v", name, err)
		}
		return nil
	}
	if old, _ := serverInterface.Swap(name).(string); old != name {
		stdlog.Printf("[NET] outbound interface: %s", name)
	}
	return nil
}

func (m *Manager) attachKillSwitch(cfg *Config) {
	ks, err := killswitch.New(&killswitch.Config{
		Enabled:      cfg.KillSwitchEnabled,
		AllowLAN:     cfg.KillSwitchAllowLAN,
		AllowDNS:     cfg.KillSwitchAllowDNS,
		PersistRules: false,
	})
	if err != nil {
		return
	}
	m.killSwitch = ks
	ks.OnStateChange(func(state killswitch.State) {
		m.PublishEvent("killswitch.state_changed", map[string]interface{}{
			"state": state.String(),
		})
	})
}

func New(cfg *Config) (*Manager, error) {
	if cfg == nil {
		cfg = DefaultConfig()
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	stopCtx, stopCancel := context.WithCancel(context.Background())
	m := &Manager{
		Module:        base.NewModule(ModuleName, ModuleVersion, []string{"handshake.handler"}),
		config:        cfg,
		reconnectDone: make(chan struct{}),
		prewarmKick:   make(chan struct{}, 1),
		stopped:       make(chan struct{}),
		stopCtx:       stopCtx,
		stopCancel:    stopCancel,
		prewarmConns:  DefaultPrewarmConns,
	}
	if cfg.ConnsSet {
		m.idle.setLimit(cfg.IdleConns)
		m.prewarmConns = min(max(cfg.PrewarmConns, 0), m.idle.limit())
	}
	var forceObfs int32
	if cfg.ForceObfuscation {
		forceObfs = 1
	}
	m.connCfg.forceObfuscation.Store(forceObfs)
	m.selector = newSelector(m)
	m.sm = newTunnelStateMachine(m.onStateTransition)
	close(m.reconnectDone)

	if cfg.EnableASNBypass || cfg.ForceSNI != "" {
		m.asnBypassDialer = newASNBypassDialer(cfg)
	}
	if cfg.KillSwitchEnabled {
		m.attachKillSwitch(cfg)
	}

	if cfg.CustomSNI != "" {
		if cfg.TransportConfig == nil {
			cfg.TransportConfig = make(map[string]interface{})
		}
		if _, exists := cfg.TransportConfig["sni"]; !exists {
			cfg.TransportConfig["sni"] = cfg.CustomSNI
		}
	}
	if cfg.RateLimitKB > 0 {
		m.connCfg.SetRateLimitKB(cfg.RateLimitKB)
	}
	return m, nil
}
func (m *Manager) Start() error {
	if err := m.Module.Start(); err != nil {
		return err
	}
	m.SetHealthy(true, "tunnel manager running")
	m.PublishEvent(events.EventTypeModuleStarted, nil)

	safeGo("Reconnect", func() { m.Reconnect(m.Context()) })

	return nil
}

func (m *Manager) Stop() error {
	m.stopOnce.Do(func() {
		close(m.stopped)
		m.stopCancel()
	})
	m.Disconnect()
	m.PublishEvent(events.EventTypeModuleStopped, nil)
	return m.Module.Stop()
}

func (m *Manager) PreWarm() {
	safeGo("PreWarm", func() {
		ctx, cancel := context.WithTimeout(m.stopCtx, 10*time.Second)
		defer cancel()

		_ = m.Connect(ctx)
	})
}

func (m *Manager) Connect(ctx context.Context) error {
	if _, blocked := m.sm.CompareAndSet(StateConnecting, StateConnecting, StateConnected); blocked {
		return nil
	}

	m.teardownResources()

	return m.connectInternal(ctx, false)
}

func (m *Manager) connectInternal(ctx context.Context, isRotation bool) error {
	if !isRotation {
		m.setState(StateConnecting)
	} else {
		m.setState(StateRotating)
	}

	if m.useStreamMux() {
		return m.connectStreamMux(ctx)
	}
	return m.connectPerFlow(ctx)
}

func (m *Manager) teardownResources() {
	m.idle.closeAll()
	m.resetStreamMux()
	if m.selector != nil {
		m.selector.closeLane()
	}
	if m.killSwitch != nil {
		m.killSwitch.Disable()
	}
}

func (m *Manager) Disconnect() {
	m.teardownResources()

	m.setState(StateDisconnected)
	m.PublishEvent("tunnel.disconnected", nil)
}

func (m *Manager) waitForOngoingReconnect(ctx context.Context) error {
	m.connMu.RLock()
	done := m.reconnectDone
	m.connMu.RUnlock()
	select {
	case <-done:
	case <-ctx.Done():
		return ctx.Err()
	}
	return nil
}

const reconnectFallbackAfterAttempts = 3

type reconnectState struct {
	originalTransport string
	fellBackToAuto    bool
	transportModified bool
	zeroRTTSNI        string
	zeroRTTTransport  string
	delay             time.Duration
	attempts          int
}

func (m *Manager) beginReconnect() (chan struct{}, *reconnectState) {
	done := make(chan struct{})
	m.connMu.Lock()
	m.reconnectDone = done
	origTransport := m.config.Transport
	m.connMu.Unlock()

	m.lastGoodMu.RLock()
	sni, transport := m.lastGoodSNI, m.lastGoodTransport
	m.lastGoodMu.RUnlock()

	return done, &reconnectState{
		originalTransport: origTransport,
		zeroRTTSNI:        sni,
		zeroRTTTransport:  transport,
		delay:             m.config.ReconnectInterval,
	}
}

func (m *Manager) prepareAttempt(st *reconnectState) {
	if st.attempts == reconnectFallbackAfterAttempts+1 &&
		st.originalTransport != "" && st.originalTransport != "auto" && !st.fellBackToAuto {
		st.fellBackToAuto = true
		st.transportModified = true
		m.SetTransport("auto")
	}

	m.Disconnect()

	m.connMu.Lock()
	defer m.connMu.Unlock()
	if st.attempts == 1 && st.zeroRTTSNI != "" {
		m.currentSNI = st.zeroRTTSNI
		if st.zeroRTTTransport != "" {
			st.transportModified = true
			m.config.Transport = st.zeroRTTTransport
		}
		return
	}
	m.currentSNI = ""
}

func (m *Manager) nextBackoff(st *reconnectState) time.Duration {
	wait := st.delay
	st.delay = time.Duration(float64(st.delay) * 2)
	if st.delay > m.config.ReconnectMaxDelay {
		st.delay = m.config.ReconnectMaxDelay
	}
	return wait
}

func (m *Manager) Reconnect(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if !atomic.CompareAndSwapInt32(&m.reconnecting, 0, 1) {
		return m.waitForOngoingReconnect(ctx)
	}

	done, st := m.beginReconnect()
	defer func() {
		if st.transportModified {
			m.SetTransport(st.originalTransport)
		}
		close(done)
		atomic.StoreInt32(&m.reconnecting, 0)
	}()

	m.setState(StateReconnecting)

	for {
		st.attempts++
		atomic.StoreUint32(&m.reconnectAttempts, uint32(st.attempts))

		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		if m.config.MaxReconnectAttempts > 0 && st.attempts > m.config.MaxReconnectAttempts {
			err := fmt.Errorf("max reconnect attempts exceeded")
			m.setError(err)
			return err
		}

		m.prepareAttempt(st)

		var err error
		if st.attempts == 1 && st.zeroRTTSNI != "" {
			err = m.connectInternal(ctx, false)
		} else {
			err = m.Connect(ctx)
		}
		if err == nil {
			atomic.StoreInt32(&m.boFailCount, 0)
			atomic.StoreInt64(&m.boLastSuccessAt, time.Now().Unix())
			return nil
		}

		atomic.AddInt32(&m.boFailCount, 1)

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(m.nextBackoff(st)):
		}
	}
}

func (m *Manager) LastError() error { return m.sm.LastError() }

func (m *Manager) IsConnected() bool { return m.sm.IsConnected() }

func (m *Manager) Ready() <-chan struct{} { return m.sm.Ready() }

func (m *Manager) GetSessionID() uint32 { return m.sessionID }

func (m *Manager) OnStateChange(callback func(TunnelState)) {
	m.connMu.Lock()
	m.onStateChange = callback
	m.connMu.Unlock()
}

func (m *Manager) setState(state TunnelState) { m.sm.Set(state) }

func (m *Manager) setError(err error) {
	m.sm.SetError(err)
	m.SetHealthy(false, err.Error())
}

func (m *Manager) onStateTransition(old, new TunnelState) {
	m.connMu.RLock()
	cb := m.onStateChange
	m.connMu.RUnlock()
	if cb != nil {
		cb(new)
	}
	m.PublishEvent("tunnel.state_changed", map[string]interface{}{
		"old_state": old.String(),
		"new_state": new.String(),
	})
	if m.obfuscator != nil {
		type connActiveSet interface{ SetConnectionActive(bool) }
		if setter, ok := m.obfuscator.(connActiveSet); ok {
			setter.SetConnectionActive(new == StateConnected)
		}
	}
}

func (m *Manager) DialStream(ctx context.Context, network, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("dial stream: invalid addr %q: %w", addr, err)
	}
	var port uint16
	if _, err := fmt.Sscanf(portStr, "%d", &port); err != nil || port == 0 {
		return nil, fmt.Errorf("dial stream: invalid port in %q", addr)
	}

	proto := byte(protoTCP)
	if network == "udp" {
		proto = protoUDP
	}

	return m.OpenStream(ctx, proto, host, port)
}
