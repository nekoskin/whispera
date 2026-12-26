package tunnel

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	mrand "math/rand"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"

	"sync/atomic"
	"time"

	"github.com/nekoskin/whispera/core/protocol"
	"github.com/nekoskin/whispera/core/protocol/fingerprint"
	"github.com/nekoskin/whispera/core/protocol/quic"
	"github.com/nekoskin/whispera/core/transport/grpc"

	quicgo "github.com/quic-go/quic-go"
)

func poisonEnabled() bool { return os.Getenv("WHISPERA_POISON") == "1" }

type poisonState struct {
	mu        sync.Mutex
	rng       *mrand.Rand
	countdown int
}

var poison = &poisonState{rng: mrand.New(mrand.NewSource(time.Now().UnixNano())), countdown: -1}

func (p *poisonState) drawGap() int {
	lo, hi := 15, 120
	if v := os.Getenv("WHISPERA_POISON_GAP"); v != "" {
		if i := strings.IndexByte(v, ','); i > 0 {
			if a, err := strconv.Atoi(v[:i]); err == nil {
				if b, err := strconv.Atoi(v[i+1:]); err == nil && a >= 1 && b >= a {
					lo, hi = a, b
				}
			}
		}
	}
	return lo + p.rng.Intn(hi-lo+1)
}

func poisonPreset(current, presets int) (int, bool) {
	if !poisonEnabled() || presets < 2 {
		return 0, false
	}
	poison.mu.Lock()
	defer poison.mu.Unlock()
	if poison.countdown < 0 {
		poison.countdown = poison.drawGap()
		return 0, false
	}
	if poison.countdown > 0 {
		poison.countdown--
		return 0, false
	}
	poison.countdown = poison.drawGap()
	alt := poison.rng.Intn(presets - 1)
	if alt >= current {
		alt++
	}
	return alt, !fingerprint.PresetRetired(alt)
}

const altTransportSessionIDLen = 8

func sendAltTransportAuth(conn net.Conn, psk []byte) error {
	if len(psk) != 32 {
		conn.Close()
		return fmt.Errorf("alt transport auth: PSK not available")
	}
	sessionID := make([]byte, altTransportSessionIDLen)
	if _, err := rand.Read(sessionID); err != nil {
		conn.Close()
		return err
	}
	token := protocol.ClientAuthToken(psk, sessionID)
	hdr := make([]byte, 1+altTransportSessionIDLen+2+len(token))
	hdr[0] = byte(altTransportSessionIDLen)
	copy(hdr[1:1+altTransportSessionIDLen], sessionID)
	binary.BigEndian.PutUint16(hdr[1+altTransportSessionIDLen:1+altTransportSessionIDLen+2], uint16(len(token)))
	copy(hdr[1+altTransportSessionIDLen+2:], token)
	if _, err := conn.Write(hdr); err != nil {
		conn.Close()
		return err
	}
	return nil
}

const datagramDialTimeout = 15 * time.Second

type datagramLane struct {
	mu      sync.Mutex
	quicGD  *quic.DatagramClient
	quic    *protocol.QUICLane
	dialing chan struct{}
}

var errNoQUICLane = errors.New("whispera: no QUIC lane to the server")

var closedChan = func() chan struct{} {
	c := make(chan struct{})
	close(c)
	return c
}()

type selector struct {
	m *Manager

	sessionCache  any
	lane          datagramLane
	grpcMu        sync.Mutex
	grpcTransport *grpc.Transport
	strategy      *protocol.HandshakeStrategy
	wantedFlow    atomic.Pointer[protocol.ConnLevers]
	wantedCall    atomic.Pointer[protocol.ConnLevers]
}

type resumedArmKey struct{}

func withResumedArm(ctx context.Context, arm int) context.Context {
	return context.WithValue(ctx, resumedArmKey{}, arm)
}

func resumedArm(ctx context.Context) (int, bool) {
	arm, ok := ctx.Value(resumedArmKey{}).(int)
	return arm, ok
}

func armLevers(arm, presets int) *protocol.ConnLevers {
	return &protocol.ConnLevers{Migrate: protocol.JointArmMigrates(arm, presets), Shaped: protocol.JointArmShaped(arm, presets),
		Hold: protocol.JointArmHolds(arm, presets)}
}

const callNetworkTag = "/udp"

type udpFlowKey struct{}

func withUDPFlow(ctx context.Context) context.Context {
	return context.WithValue(ctx, udpFlowKey{}, true)
}

func carriesUDP(ctx context.Context) bool {
	udp, _ := ctx.Value(udpFlowKey{}).(bool)
	return udp
}

func callNetwork(ctx context.Context, network string) string {
	if carriesUDP(ctx) {
		return network + callNetworkTag
	}
	return network
}

func (s *selector) wanted(call bool) *atomic.Pointer[protocol.ConnLevers] {
	if call {
		return &s.wantedCall
	}
	return &s.wantedFlow
}

func (s *selector) preferLevers(ctx string, presets int, fragmented, migrate, call bool) {
	arm, ok := s.strategy.SelectJointOnline(ctx, presets, fragmented, migrate, call, -1)
	if _, pinned := pinnedArm(arm, presets); ok && !pinned {
		s.wanted(call).Store(armLevers(arm, presets))
	}
}

func (s *selector) leversFit(call bool) func(net.Conn) bool {
	want := s.wanted(call).Load()
	return func(c net.Conn) bool {
		if want == nil {
			return true
		}
		have, _ := protocol.LeversOf(c)
		return have.MatchesBase(*want)
	}
}

func newSelector(m *Manager) *selector {
	strategy := m.config.HandshakeStrategy
	if strategy == nil {
		strategy = protocol.NewHandshakeStrategy()
	}
	return &selector{
		m:            m,
		sessionCache: protocol.SharedSessionCache(),
		strategy:     strategy,
	}
}

func (s *selector) serverTarget() (addr, sni string) {
	addr = s.m.config.WhisperaAddr
	if addr == "" {
		addr = s.m.config.ServerAddr
	}
	sni = s.m.config.WhisperaSNI
	if net.ParseIP(sni) != nil {
		sni = ""
	}
	return addr, sni
}

func (s *selector) serverAddr(ctx context.Context) (string, bool) {
	addr, _ := s.serverTarget()
	if s.m.dialsIPv6(ctx) {
		return s.m.onIPv6(addr), true
	}
	return addr, false
}

func (s *selector) whisperaDial() (func(context.Context) (net.Conn, error), bool) {
	m := s.m
	if !m.config.EnableWhispera || len(m.config.WhisperaSecret) == 0 {
		return nil, false
	}
	addr, sni := s.serverTarget()
	var tcpDialer func(context.Context, string, string) (net.Conn, error)
	if m.asnBypassDialer != nil {
		tcpDialer = m.asnBypassDialer.DialTCP
	}
	_, openingCap, _ := openingShape()
	cCfg := &protocol.ClientConfig{
		ServerAddr:       addr,
		ServerName:       sni,
		SharedSecret:     m.config.WhisperaSecret,
		ServerCertPin:    m.config.WhisperaCertPin,
		ServerIDPub:      m.config.WhisperaIDPub,
		ServerSelPub:     m.config.WhisperaSelPub,
		DropECH:          m.config.DropECH,
		SessionCache:     s.sessionCache,
		TCPDialer:        tcpDialer,
		Control:          bindDefaultRoute,
		OpeningRecordCap: openingCap,
	}
	strategy := s.strategy
	fragDialer := m.asnBypassDialer
	if m.config.TLSFragmentCount > 0 {
		fragDialer = nil
	}
	fragmented := fragDialer != nil && fragDialer.Fragmenting()
	return func(ctx context.Context) (net.Conn, error) {
		c := *cCfg
		addr, overIPv6 := s.serverAddr(ctx)
		c.ServerAddr = addr
		if c.ServerSelPub == "" {
			c.ServerSelPub = protocol.LearnedSelPub(c.ServerIDPub)
		}
		c.OnServerSelPub = func(selPub string) {
			protocol.RememberSelPub(c.ServerIDPub, selPub)
		}
		presets := fingerprint.PresetCount()
		baseNet := networkKey(ctx, addr)
		network := callNetwork(ctx, baseNet)
		jointCtx := armContext(sni, network, "joint")
		baseJointCtx := armContext(sni, baseNet, "joint")
		helloKey := armContext(sni, addr, "hello")

		if held, holding := sharedHellos.heldFingerprint(helloKey); holding {
			if aliveArm, ok := strategy.JointLastAlive(jointCtx, presets, fragmented); ok && !protocol.JointArmMatchesFingerprint(aliveArm, presets, held.preset, held.dropPQ) {
				sharedHellos.releaseHold(helloKey)
			}
		}

		autoEvolve := autoEvolveEnabled(m.config.AutoEvolveDisabled)
		release, err := sharedHellos.admit(ctx, helloKey, func() bool {
			return strategy.JointAnyAlive(jointCtx, presets, fragmented) || hasEvolvedWinner(baseJointCtx, autoEvolve)
		})
		if err != nil {
			return nil, err
		}
		defer release()
		mark, err := sharedHellos.start(ctx, helloKey)
		if err != nil {
			return nil, err
		}
		strategy.SetJointChain(jointCtx, mark.pos, mark.gap)
		migrate := (m.modes.volumeFrozen(baseNet) || protocol.MigrateEnabled()) && !chainGuarded(ctx) && !sharedHellos.limited(helloKey)

		a, resuming := resumedArm(ctx)
		onlineChose, isPinned := resuming, false
		held, holding := sharedHellos.heldFingerprint(helloKey)
		if !resuming {
			if carriesUDP(ctx) && !holding {
				if seeded, ok := strategy.JointSeedHello(jointCtx, baseJointCtx, presets, fragmented); ok {
					a, onlineChose = seeded, true
				}
			}
			allowHold := carriesUDP(ctx) && m.modes.volumeFrozen(baseNet)
			if holding && !onlineChose {
				a, onlineChose = strategy.SelectJointOnlineHeld(jointCtx, presets, fragmented, migrate, allowHold, protocol.MovedOffArm(ctx), held.preset, held.dropPQ)
				if !strategy.JointAnyAliveHeld(jointCtx, presets, fragmented, held.preset, held.dropPQ) {
					alt, altOK := strategy.SelectJointOnline(jointCtx, presets, fragmented, migrate, allowHold, protocol.MovedOffArm(ctx))
					if strategy.JointAnyAlive(jointCtx, presets, fragmented) || ((held.dropPQ || sharedHellos.droppedCount(helloKey) >= 2) && altOK && (!onlineChose || strategy.JointPredict(jointCtx, alt) > strategy.JointPredict(jointCtx, a))) {
						sharedHellos.releaseHold(helloKey)
						holding, a, onlineChose = false, alt, altOK
					}
				}
			}
			if !onlineChose {
				a, onlineChose = strategy.SelectJointOnline(jointCtx, presets, fragmented, migrate, allowHold, protocol.MovedOffArm(ctx))
			}
			a, isPinned = pinnedArm(a, presets)
			if holding && onlineChose && !isPinned {
				a = protocol.JointArmWithFingerprint(a, held.preset, held.dropPQ)
			}
		}
		jointArm := a
		preset, budget := protocol.JointArmParts(a, presets)
		sentPreset := preset
		c.DropPQ = protocol.JointArmDropPQ(a, presets)
		if onlineChose || isPinned {
			c.Levers = armLevers(a, presets)
		}
		if onlineChose && !isPinned && !resuming && c.Levers != nil {
			if !carriesUDP(ctx) {
				if predCap, conf, ok := strategy.JointPredictedCap(jointCtx); ok && conf >= 0.70 {
					m.modes.setPreferredDownCap(network, predCap)
					if migrate {
						c.Levers.Migrate = true
					}
				}
			}
			if !carriesUDP(ctx) && m.modes.volumeFrozen(baseNet) {
				if advice := strategy.JointShaping(jointCtx); advice.Padding {
					c.Levers.Shaped = true
				}
				modeHint := strategy.JointMode(jointCtx)
				m.modes.applyHint(network, modeHint)
				if modeHint.Mode == protocol.ModePrewarm && m.prewarmConns > 0 {
					m.wantPrewarm()
				}
			}
			if strategy.JointRegimeShift(jointCtx) >= 0.70 && m.prewarmConns > 0 {
				m.wantPrewarm()
			}
			if camo := strategy.JointCamo(jointCtx); camo.Active() {
				c.Levers.Camo = camo
			}
		}
		if onlineChose && !isPinned && !resuming {
			s.wanted(carriesUDP(ctx)).Store(c.Levers)
		}
		if alt, ok := poisonPreset(preset, presets); ok && !isPinned && !resuming && !holding {
			budget, jointArm, sentPreset = 1, -1, alt
			c.HelloID = fingerprint.PresetAt(alt)
		} else {
			c.HelloID = fingerprint.PresetAt(preset)
			if onlineChose && !resuming && strategy.JointAliveArms(jointCtx, presets, fragmented) > 1 {
				c.HandshakeTimeout = protocol.FastRotateHandshakeTimeout
			}
			if fragmented {
				c.TCPDialer = func(ctx context.Context, network, addr string) (net.Conn, error) {
					return fragDialer.DialTCPWithFragments(ctx, network, addr, budget)
				}
			}
		}

		c.Arm = jointArm
		gene, activeRecipe, geneUsed := applyBypassPlan(baseJointCtx, strategy, &c, m.asnBypassDialer, presets, fragmented, autoEvolve, carriesUDP(ctx), m.modes.volumeFrozen(baseNet))
		if activeRecipe != nil && !carriesUDP(ctx) {
			if activeRecipe.Post.VolumeCapBytes > 0 {
				// Record preferred cap without prematurely forcing per-flow ModeCap
				// before an actual volume freeze is observed on this session.
				m.modes.setPreferredDownCap(network, activeRecipe.Post.VolumeCapBytes)
			}
			switch activeRecipe.Post.Mode {
			case "split", "cap":
				// Only apply ModeCap hint if this network has already experienced
				// a live volume freeze, avoiding cold-start per-flow SYN storms.
				if m.modes.volumeFrozen(network) {
					m.modes.applyHint(network, protocol.ModeAdvice{Mode: protocol.ModeCap, Confidence: 0.90})
				}
			case "prewarm":
				if m.modes.volumeFrozen(network) {
					m.modes.applyHint(network, protocol.ModeAdvice{Mode: protocol.ModePrewarm, Confidence: 0.90})
				}
			case "mux":
				m.modes.applyHint(network, protocol.ModeAdvice{Mode: protocol.ModeMux, Confidence: 0.90})
			}
		}
		if geneUsed && presets > 0 {
			sentPreset = gene.Ident % presets
			if sentPreset < 0 {
				sentPreset += presets
			}
		}

		sentJA4 := ""
		if len(c.HelloRaw) > 0 {
			sentJA4 = fingerprint.ComputeJA4(c.HelloRaw)
		} else if sentPreset >= 0 {
			sentJA4 = fingerprint.PresetJA4(sentPreset)
		}
		sentGrammar := "tls_classic"
		sentMimic := "off"
		if c.Levers != nil {
			sentGrammar = c.Levers.Camo.Grammar.String()
			if c.Levers.Camo.CustomMimic != nil && c.Levers.Camo.CustomMimic.Name != "" {
				sentMimic = c.Levers.Camo.CustomMimic.Name
			} else {
				sentMimic = c.Levers.Camo.Mimic.String()
			}
		}

		var flowLocal, flowRemote net.Addr
		var flowConnect time.Duration
		var dialID atomic.Uint64
		var netSet string
		predicted := strategy.JointPredict(jointCtx, jointArm)
		dialReason, dialSeq := "", uint64(0)
		if jointArm >= 0 && !resuming {
			dialReason, dialSeq = pickDialReason(jointCtx, jointArm)
		}
		trace := func(result protocol.HandshakeResult, stage string, latency time.Duration, symptom protocol.Symptom, down int64, wire protocol.WireVerdict, measure protocol.DialMeasure) {
			if jointArm >= 0 && !resuming {
				if stage == dialStageHandshake || stage == dialStageConnect {
					noteDialSymptom(jointCtx, dialSeq, symptom)
				}
				trust, check := strategy.JointTrust(jointCtx)
				recordDial(dialRow{ctx: jointCtx, arm: jointArm, result: result, stage: stage, latency: latency, connect: flowConnect, symptom: symptom, down: down, wire: wire, measure: measure, trust: trust, check: check, set: netSet, predict: predicted, reason: dialReason})
			}
		}
		liveDeath := func(down int64, lived time.Duration, tail []protocol.WirePacket) {
			protocol.SharedSignatureGuard().Observe(jointCtx, c.ServerName, sentJA4, sentGrammar, sentMimic, false, protocol.SymptomLiveReset, protocol.WireCutOff)
			if id := dialID.Load(); id != 0 {
				strategy.NoteJointLiveDeath(jointCtx, id, down, lived, tail)
				allowMigrate := (m.modes.volumeFrozen(baseNet) || protocol.MigrateEnabled()) && !chainGuarded(ctx) && !sharedHellos.limited(helloKey)
				s.preferLevers(jointCtx, presets, fragmented, allowMigrate, carriesUDP(ctx))
			}
		}

		observe := func(result protocol.HandshakeResult, symptom protocol.Symptom, latency time.Duration, wire protocol.WireVerdict, measure protocol.DialMeasure) {
			if result == protocol.HandshakeLocal {
				trace(result, dialStageHandshake, latency, symptom, 0, wire, measure)
				return
			}
			protocol.SharedSignatureGuard().Observe(jointCtx, c.ServerName, sentJA4, sentGrammar, sentMimic, result == protocol.HandshakeOK, symptom, wire)
			if geneUsed {
				observeBypassPlan(baseJointCtx, strategy, presets, gene, activeRecipe, result == protocol.HandshakeOK, latency, symptom, wire, measure, overIPv6)
				// Also record live outcome into onlinePolicy so the 252k neural window
				// stays fresh (seeing real recoveries & goodput instead of freezing on
				// the old pre-bypass failures).
				recArm := jointArm
				if recArm < 0 {
					recArm = protocol.GeneArm(gene, presets)
				}
				if recArm >= 0 && !resuming {
					dialID.Store(strategy.NoteJointOnline(jointCtx, recArm, protocol.DialNote{
						Alive:   result == protocol.HandshakeOK,
						Strong:  protocol.HandshakeBlocked(result),
						Wire:    wire,
						Slow:    protocol.PolicySlowness(latency, flowConnect),
						Measure: measure,
					}))
				}
				trace(result, dialStageHandshake, latency, symptom, 0, wire, measure)
				return
			}
			sharedEvolve.noteStandard(baseJointCtx, result == protocol.HandshakeOK)
			if jointArm < 0 || resuming {
				return
			}
			dialID.Store(strategy.NoteJointOnline(jointCtx, jointArm, protocol.DialNote{
				Alive:   result == protocol.HandshakeOK,
				Strong:  protocol.HandshakeBlocked(result),
				Wire:    wire,
				Slow:    protocol.PolicySlowness(latency, flowConnect),
				Measure: measure,
			}))
			trace(result, dialStageHandshake, latency, symptom, 0, wire, measure)
		}

		netArm := onlineChose && jointArm >= 0
		choice := dialChoice{
			fingerprint:    c.HelloID.Str(),
			netFingerprint: netArm && !isPinned,
			netRecords:     netArm && fragmented,
			netDropPQ:      netArm && !fingerprint.DropPQEnabled(),
		}
		netSet = netSetFields(choice, jointArm, presets, netArm && !isPinned)
		c.OnConnected = func(local, remote net.Addr, connect time.Duration) {
			flowLocal, flowRemote, flowConnect = local, remote, connect
			sharedWire.watch(local, remote, choice)
			strategy.SetJointPassport(jointCtx, protocol.NetPassport{IPv6: overIPv6, BaseRTT: connect})
		}
		c.OnHelloSent = func() { sharedHellos.sent(helloKey) }
		handshake, connectFailed := protocol.HandshakeLocal, false
		c.OnHandshake = func(result protocol.HandshakeResult, symptom protocol.Symptom, latency time.Duration) {
			handshake = result
			wire, measure, frames := sharedWire.settle(flowLocal, flowRemote, flowConnect, result == protocol.HandshakeOK)
			measure.ChainPos, measure.ChainGap = mark.pos, mark.gap
			strategy.SetJointPassport(jointCtx, protocol.PassportFromMeasure(overIPv6, measure))
			observe(result, symptom, latency, wire, measure)
			switch result {
			case protocol.HandshakeOK:
				m.clearFailure()
				sharedAutoReset.noteOK()
			case protocol.HandshakeLocal:
			default:
				m.holdPrewarm()
				if symptom == protocol.SymptomHelloSilent || symptom == protocol.SymptomHelloReset {
					sharedAutoReset.noteHelloSilent(baseJointCtx)
				}
				pattern := noteBlockPattern(protocol.DialHandshakeDead, wire, measure.Packets, frames)
				m.noteFailure(FailureCause{Cause: CauseHandshakeBlocked, Symptom: string(symptom), Wire: wire.String(), Pattern: pattern, AtMs: time.Now().UnixMilli()})
			}
		}
		c.OnConnectFail = func(result protocol.HandshakeResult, symptom protocol.Symptom, latency time.Duration) {
			connectFailed = true
			if cause, known := connectFailure(symptom); known {
				m.noteFailure(cause)
				if cause.Cause != CauseNetworkDown {
					sharedAutoReset.noteConnDead(baseJointCtx, true)
				}
			}
			trace(result, dialStageConnect, latency, symptom, 0, protocol.WireNoSignature, protocol.DialMeasure{})
		}
		c.OnLiveReset = func() {
			tail, frames := sharedWire.tail(flowLocal, flowRemote)
			liveDeath(0, 0, tail)
			pattern := noteBlockPattern(protocol.DialLiveDead, protocol.WireNoSignature, tail, frames)
			m.noteFailure(FailureCause{Cause: CauseLiveBlocked, Symptom: string(protocol.SymptomLiveReset), Pattern: pattern, AtMs: time.Now().UnixMilli()})
			trace(protocol.HandshakeResetFast, dialStageLiveReset, 0, protocol.SymptomLiveReset, 0, protocol.WireNoSignature, protocol.DialMeasure{Packets: tail})
		}
		c.OnLiveEnd = func(end protocol.LiveEnd) {
			if !end.Stalled || end.Reset {
				const minGoodputMeasureBytes = 256 << 10
				if !end.Stalled && !end.Reset {
					if id := dialID.Load(); id != 0 {
						if end.ActiveDur > 0 && end.ActiveDown >= minGoodputMeasureBytes {
							strategy.NoteJointLiveGoodput(jointCtx, id, end.ActiveDown, end.ActiveDur)
						}
						if end.Dur >= 2*time.Minute || end.Down >= 2<<20 {
							strategy.NoteJointLiveSurvival(jointCtx, id, end.Down, end.Dur)
						}
					}
					if activeRecipe != nil && end.ActiveDur > 0 && end.ActiveDown >= minGoodputMeasureBytes {
						bps := int64(float64(end.ActiveDown) / end.ActiveDur.Seconds())
						protocol.SharedThinker().Observe(baseJointCtx, protocol.ThinkOutcome{
							Recipe:     *activeRecipe,
							Alive:      true,
							GoodputBps: bps,
						})
					}
				}
				sharedWire.drop(flowLocal, flowRemote)
				return
			}
			tail, frames := sharedWire.tail(flowLocal, flowRemote)
			if symptom := end.Symptom(); symptom == protocol.SymptomStallVolume || symptom == protocol.SymptomStallUnanswered {
				if symptom == protocol.SymptomStallVolume && !carriesUDP(ctx) {
					m.modes.sawVolumeFreezeAt(network, end.Down)
				}
				if activeRecipe != nil {
					protocol.SharedThinker().Observe(baseJointCtx, protocol.ThinkOutcome{
						Recipe:     *activeRecipe,
						Alive:      true,
						Symptom:    symptom,
						Packets:    tail,
						LiveDiedAt: end.Down,
					})
				}
				liveDeath(end.Down, end.Dur, tail)
				pattern := noteBlockPattern(protocol.DialLiveDead, protocol.WireNoSignature, tail, frames)
				m.noteFailure(FailureCause{Cause: CauseLiveBlocked, Symptom: string(end.Symptom()), Pattern: pattern, Down: end.Down, AtMs: time.Now().UnixMilli()})
			}
			trace(protocol.HandshakeIncomplete, dialStageLiveEnd, end.Dur, end.Symptom(), end.Down, protocol.WireNoSignature, protocol.DialMeasure{Packets: tail})
		}
		conn, err := protocol.Client(ctx, &c)
		sharedHellos.settle(helloKey, mark, handshake, connectFailed, helloFingerprint{preset: sentPreset, dropPQ: c.DropPQ})
		if err == nil {
			m.noteServerAnswered(overIPv6)
		} else if !errors.Is(ctx.Err(), context.Canceled) {
			m.noteDialFailed(overIPv6, connectFailed, sharedHellos.failed(helloKey) && strategy.JointAliveArms(jointCtx, presets, fragmented) == 0)
		}
		return conn, err
	}, true
}

func (s *selector) startDatagramLane() { s.laneDial() }

func (s *selector) currentLane() *protocol.QUICLane {
	s.lane.mu.Lock()
	defer s.lane.mu.Unlock()
	return s.lane.quic
}

func (s *selector) recipeDisablesQUIC() bool {
	_, sni := s.serverTarget()
	netName := currentNetwork()
	store := protocol.SharedThinker().ConfigStore()
	for _, ctxKey := range []string{
		armContext(sni, netName+callNetworkTag, "joint"),
		armContext(sni, netName, "joint"),
	} {
		if cfg, ok := store.Active(ctxKey); ok && cfg != nil && cfg.Recipe.Post.DisableQUIC {
			return true
		}
	}
	return false
}

func (s *selector) quicLane(ctx context.Context) (*protocol.QUICLane, error) {
	if s.recipeDisablesQUIC() {
		return nil, errNoQUICLane
	}
	if lane := s.currentLane(); lane != nil {
		return lane, nil
	}
	if s.strategy != nil {
		_, sni := s.serverTarget()
		udpCtx := armContext(sni, currentNetwork()+callNetworkTag, "joint")
		if mode := s.strategy.JointMode(udpCtx); !mode.QUICOK {
			return nil, errNoQUICLane
		}
	}
	done, ok := s.laneDial()
	if !ok {
		return nil, errNoQUICLane
	}
	select {
	case <-done:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if lane := s.currentLane(); lane != nil {
		return lane, nil
	}
	return nil, errNoQUICLane
}

func (s *selector) laneDial() (<-chan struct{}, bool) {
	m := s.m
	if !m.config.EnableWhispera || m.config.WhisperaQUICAddr == "" || len(m.config.WhisperaSecret) == 0 {
		return nil, false
	}

	s.lane.mu.Lock()
	defer s.lane.mu.Unlock()
	if s.lane.quic != nil {
		return closedChan, true
	}
	if s.lane.dialing != nil {
		return s.lane.dialing, true
	}
	done := make(chan struct{})
	s.lane.dialing = done

	sni := m.config.WhisperaSNI
	if net.ParseIP(sni) != nil {
		sni = ""
	}
	cfg := &protocol.ClientConfig{
		ServerAddr:    m.config.WhisperaAddr,
		ServerName:    sni,
		SharedSecret:  m.config.WhisperaSecret,
		ServerCertPin: m.config.WhisperaCertPin,
		ServerIDPub:   m.config.WhisperaIDPub,
		ServerSelPub:  m.config.WhisperaSelPub,
		QUICAddr:      m.quicAddr(),
		OnQUICConn:    s.adoptDatagramConn,
		Control:       bindDefaultRoute,
	}

	go func() {
		baseCtx := m.stopCtx
		if baseCtx == nil {
			baseCtx = context.Background()
		}
		ctx, cancel := context.WithTimeout(baseCtx, datagramDialTimeout)
		defer cancel()

		lane, err := protocol.DialQUICLane(ctx, cfg)
		if err != nil {
			log.Warn("QUIC lane unavailable, UDP stays on the tunnel and TCP flows have no QUIC to fall back to: %v", err)
		}
		stopped := baseCtx.Err() != nil
		s.lane.mu.Lock()
		s.lane.dialing = nil
		if !stopped {
			s.lane.quic = lane
		}
		s.lane.mu.Unlock()
		close(done)
		if lane == nil {
			return
		}
		if stopped {
			lane.Close()
			return
		}
		m.noteQUICLaneUp(lane)
		<-lane.Done()
		s.lane.mu.Lock()
		if s.lane.quic == lane {
			s.lane.quic = nil
		}
		s.lane.mu.Unlock()
	}()
	return done, true
}

func (s *selector) closeLane() {
	s.lane.mu.Lock()
	lane := s.lane.quic
	gd := s.lane.quicGD
	s.lane.quic = nil
	s.lane.quicGD = nil
	s.lane.mu.Unlock()
	if gd != nil {
		gd.Close()
	}
	if lane != nil {
		lane.Close()
	}
}

func (s *selector) adoptDatagramConn(c *quicgo.Conn) {
	gd := quic.NewDatagramClient(c)

	s.lane.mu.Lock()
	old := s.lane.quicGD
	s.lane.quicGD = gd
	s.lane.mu.Unlock()
	if old != nil {
		old.Close()
	}

	go func() {
		<-c.Context().Done()
		s.lane.mu.Lock()
		if s.lane.quicGD == gd {
			s.lane.quicGD = nil
		}
		s.lane.mu.Unlock()
		gd.Close()
	}()
}

func (s *selector) grpcDial() (func(context.Context) (net.Conn, error), bool) {
	m := s.m
	if !m.config.EnableGRPC || m.config.GRPCAddr == "" {
		return nil, false
	}
	s.grpcMu.Lock()
	t := s.grpcTransport
	if t == nil {
		var err error
		t, err = grpc.New(&grpc.Config{
			ListenAddr: "127.0.0.1:0",
			ServerName: m.config.GRPCServerName,
			UseTLS:     m.config.GRPCUseTLS,
		})
		if err != nil {
			s.grpcMu.Unlock()
			return nil, false
		}
		s.grpcTransport = t
	}
	s.grpcMu.Unlock()
	addr := m.config.GRPCAddr
	psk := m.config.PSK
	return func(ctx context.Context) (net.Conn, error) {
		conn, err := t.Dial(ctx, addr)
		if err != nil {
			return nil, err
		}
		if err := sendAltTransportAuth(conn, psk); err != nil {
			return nil, err
		}
		return conn, nil
	}, true
}

func (s *selector) httpPollDial() (func(context.Context) (net.Conn, error), bool) {
	m := s.m
	if !m.config.EnableHTTPPoll || len(m.config.WhisperaSecret) != 32 {
		return nil, false
	}
	addr := m.config.WhisperaAddr
	if addr == "" {
		addr = m.config.ServerAddr
	}
	if addr == "" {
		return nil, false
	}
	sni := m.config.WhisperaSNI
	if m.config.ForceSNI != "" {
		sni = m.config.ForceSNI
	}
	if sni == "" {
		if h, _, err := net.SplitHostPort(addr); err == nil {
			sni = h
		} else {
			sni = addr
		}
	}
	frontHost := m.config.HTTPPollHost
	if frontHost == "" {
		frontHost = m.config.DomainFrontHost
	}
	pollPath := m.config.HTTPPollPath
	secret := m.config.WhisperaSecret
	certPin := m.config.WhisperaCertPin
	idPub := m.config.WhisperaIDPub
	return func(ctx context.Context) (net.Conn, error) {
		return protocol.DialHTTPPoll(ctx, protocol.ClientConfig{
			ServerAddr:    addr,
			ServerName:    sni,
			FrontHost:     frontHost,
			HTTPPollPath:  pollPath,
			SharedSecret:  secret,
			ServerCertPin: certPin,
			ServerIDPub:   idPub,
			Control:       bindDefaultRoute,
		})
	}, true
}

func (s *selector) dial() func(context.Context) (net.Conn, error) {
	if d, ok := s.httpPollDial(); ok {
		return d
	}
	if d, ok := s.whisperaDial(); ok {
		return d
	}
	if d, ok := s.grpcDial(); ok {
		return d
	}
	return nil
}

func (m *Manager) DatagramClient(addr string) (*quic.DatagramClient, bool) {
	if !m.config.EnableWhispera {
		return nil, false
	}
	s := &m.selector.lane
	s.mu.Lock()
	gd := s.quicGD
	s.mu.Unlock()
	return gd, gd != nil
}
