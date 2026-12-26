package relay

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/nekoskin/whispera/core/protocol"
)

const (
	controlStreamWait    = 5 * time.Second
	swarmCorpusMaxBytes  = 20 << 20
	defaultSwarmCorpusOS = "/var/lib/whispera/swarm-corpus.jsonl"
)

type swarmCorpusEntry struct {
	TS        int64                    `json:"ts"`
	Bucket    string                   `json:"bucket"`
	BestGene  string                   `json:"best_gene,omitempty"`
	Diag      protocol.CensorClass     `json:"diag,omitempty"`
	Steps     int                      `json:"steps,omitempty"`
	ArmDeltas []protocol.SwarmArmDelta `json:"arm_deltas,omitempty"`
}

var swarmCorpusMu sync.Mutex

func swarmCorpusPath() string {
	if p := os.Getenv("WHISPERA_SWARM_CORPUS"); p != "" {
		if p == "0" || p == "off" {
			return ""
		}
		return p
	}
	if runtime.GOOS == "linux" {
		return defaultSwarmCorpusOS
	}
	return ""
}

func recordSwarmCorpus(req protocol.SwarmReport) {
	if req.Bucket == "" || req.Bucket == "probe" || (req.Steps <= 0 && req.BestGene == "") {
		return
	}
	path := swarmCorpusPath()
	if path == "" {
		return
	}
	entry := swarmCorpusEntry{
		TS:        time.Now().Unix(),
		Bucket:    req.Bucket,
		BestGene:  req.BestGene,
		Diag:      req.Diag,
		Steps:     req.Steps,
		ArmDeltas: req.ArmDeltas,
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return
	}
	line = append(line, '\n')

	swarmCorpusMu.Lock()
	defer swarmCorpusMu.Unlock()
	if fi, err := os.Stat(path); err == nil && fi.Size() >= swarmCorpusMaxBytes {
		return
	}
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = f.Write(line)
	_ = f.Close()
}

func (s *Server) handleSwarmSync(clientID string, stream net.Conn) {
	_ = stream.SetDeadline(time.Now().Add(controlStreamWait))
	var req protocol.SwarmReport
	if err := protocol.ReadControlJSON(stream, 64<<10, &req); err != nil {
		return
	}
	recordSwarmCorpus(req)
	var ab *protocol.SwarmAntibody
	if s.swarm != nil {
		ab = s.swarm.Ingest(clientID, req)
	}
	reply := protocol.SwarmReply{
		SupportsGrammar: true,
		OTAVersion:      s.ota.Version(),
		Antibody:        ab,
	}
	_ = protocol.WriteControlJSON(stream, reply)
}

func (s *Server) handleOTAFetch(stream net.Conn) {
	_ = stream.SetDeadline(time.Now().Add(10 * time.Second))
	var hdr [4]byte
	if _, err := io.ReadFull(stream, hdr[:]); err != nil {
		return
	}
	have := binary.BigEndian.Uint32(hdr[:])
	raw := s.ota.RawIfNewer(have)
	_ = protocol.WriteControlFrame(stream, raw)
}

func (s *Server) LoadOTAFile(path string) (uint32, error) {
	if s.ota == nil {
		s.ota = protocol.NewOTAStore()
	}
	return s.ota.LoadFile(path, protocol.OTAPublicKey())
}
