package tunnel

import (
	"context"
	"encoding/binary"
	stdlog "log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/nekoskin/whispera/core/protocol"
)

const (
	swarmSyncInterval = 60 * time.Second
	swarmRPCTimeout   = 5 * time.Second
	otaRPCTimeout     = 10 * time.Second
)

var (
	otaSavePathMu sync.RWMutex
	otaSavePath   string
)

func SetOTASavePath(path string) {
	otaSavePathMu.Lock()
	otaSavePath = path
	otaSavePathMu.Unlock()
}

func getOTASavePath() string {
	otaSavePathMu.RLock()
	p := otaSavePath
	otaSavePathMu.RUnlock()
	return p
}

func forcedWireGrammar() (protocol.WireGrammar, bool) {
	raw := strings.TrimSpace(os.Getenv("WHISPERA_GRAMMAR"))
	if raw == "" {
		return protocol.GrammarTLSClassic, false
	}
	return protocol.ParseWireGrammar(raw)
}

func (m *Manager) grammarAllowed() bool {
	if _, forced := forcedWireGrammar(); forced {
		return true
	}
	return m.serverSupportsGrammar.Load()
}

func (m *Manager) applyStreamCamo(up *protocol.FramedConn, levers protocol.ConnLevers) {
	if m != nil && m.selector != nil {
		if _, sni := m.selector.serverTarget(); sni != "" {
			up.SetSNI(sni)
		}
	}
	up.ShapeRecords(levers.Shaped)
	camo := levers.Camo
	if g, forced := forcedWireGrammar(); forced {
		camo.Grammar = g
	}
	if camo.Active() {
		up.SetCamoProfile(camo)
	}
	if camo.Grammar != protocol.GrammarTLSClassic && m.grammarAllowed() {
		_ = up.SetGrammar(camo.Grammar)
	}
}

func (m *Manager) kickSwarmSync() {
	if m == nil || m.selector == nil || m.selector.strategy == nil {
		return
	}
	if os.Getenv("WHISPERA_SWARM") == "0" {
		return
	}
	now := time.Now().UnixNano()
	last := m.swarmSyncedAt.Load()
	if last > 0 && now-last < int64(swarmSyncInterval) {
		return
	}
	if !m.swarmSyncedAt.CompareAndSwap(last, now) {
		return
	}
	safeGo("SwarmSync", func() {
		m.runSwarmSync()
	})
}

func (m *Manager) runSwarmSync() {
	dial := m.dial()
	if dial == nil {
		return
	}
	addr, sni := m.selector.serverTarget()
	netKey := networkKey(context.Background(), addr)
	jointCtx := armContext(sni, netKey, "joint")
	report, ok := m.selector.strategy.BuildSwarmReport(jointCtx)
	if !ok {
		report = protocol.SwarmReport{
			Bucket:     "probe",
			OTAVersion: protocol.OTAVersion(),
		}
	}

	ctx, cancel := context.WithTimeout(m.liveContext(), swarmRPCTimeout)
	defer cancel()
	conn, err := m.takeOrDialControl(ctx, dial)
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(swarmRPCTimeout))

	hdr := [3]byte{protocol.ProtoSwarmSync, 0, 0}
	if _, err := conn.Write(hdr[:]); err != nil {
		return
	}
	if err := protocol.WriteControlJSON(conn, report); err != nil {
		return
	}
	var reply protocol.SwarmReply
	if err := protocol.ReadControlJSON(conn, 64<<10, &reply); err != nil {
		return
	}
	if reply.SupportsGrammar {
		m.serverSupportsGrammar.Store(true)
		m.selector.strategy.SetGrammarNegotiated(jointCtx, true)
	}
	if reply.Antibody != nil && m.selector.strategy.ApplySwarmAntibody(jointCtx, reply.Antibody) {
		stdlog.Printf("[SWARM] applied antibody for %s (peers=%d diag=%s gene=%s)",
			reply.Antibody.Bucket, reply.Antibody.Contributors, reply.Antibody.Diag, reply.Antibody.BestGene)
	}
	if reply.OTAVersion > protocol.OTAVersion() && protocol.OTAPublicKey() != nil {
		m.fetchOTAWeights(dial, reply.OTAVersion)
	}
}

func (m *Manager) takeOrDialControl(ctx context.Context, dial func(context.Context) (net.Conn, error)) (net.Conn, error) {
	if c := m.idle.take(func(net.Conn) bool { return true }); c != nil {
		return c, nil
	}
	return dial(withChainGuard(ctx, chainOverflow))
}

func (m *Manager) fetchOTAWeights(dial func(context.Context) (net.Conn, error), serverVersion uint32) {
	ctx, cancel := context.WithTimeout(m.liveContext(), otaRPCTimeout)
	defer cancel()
	conn, err := m.takeOrDialControl(ctx, dial)
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(otaRPCTimeout))

	var req [7]byte
	req[0] = protocol.ProtoOTAFetch
	binary.BigEndian.PutUint32(req[3:7], protocol.OTAVersion())
	if _, err := conn.Write(req[:]); err != nil {
		return
	}
	raw, err := protocol.ReadControlFrame(conn, 2<<20)
	if err != nil || len(raw) == 0 {
		return
	}
	v, err := protocol.ApplyOTABundle(raw, nil, getOTASavePath())
	if err != nil {
		stdlog.Printf("[OTA] rejected weights v%d: %v", serverVersion, err)
		return
	}
	stdlog.Printf("[OTA] hot-reloaded signed neural weights v%d (%d bytes)", v, len(raw))
}
