package protocol

import (
	"bytes"
	crand "crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"io"
	mrand "math/rand"
	"net"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	quicgo "github.com/quic-go/quic-go"
	utls "github.com/refraction-networking/utls"

	logger "github.com/nekoskin/whispera/common/log"
)

func logTransportMode(string) {}

type UserEntry struct {
	UserID string
	PSK    []byte
}

var traceLog = logger.Trace()

func NewSessionCache(capacity int) any {
	return utls.NewLRUClientSessionCache(capacity)
}

var sharedSessionCache = NewSessionCache(256)

func SharedSessionCache() any { return sharedSessionCache }

var learnedSelPub sync.Map

func LearnedSelPub(idPub string) string {
	v, _ := learnedSelPub.Load(idPub)
	s, _ := v.(string)
	return s
}

func RememberSelPub(idPub, selPub string) {
	if idPub == "" || selPub == "" {
		return
	}
	learnedSelPub.Store(idPub, selPub)
}

const (
	rtDatagramTokenHeader   = "X-Client-Data"
	rtDatagramSessionHeader = "X-Request-Id"
	rtFlowTokenHeader       = "X-Upload-Token"
	rtFlowsHeader           = "X-Upload-Status"
	rtFlowsActive           = "active"
)

const perflowMagic byte = 0xE7

const perflowPreambleTimeout = 15 * time.Second

func perflowEnabled() bool { return os.Getenv("WHISPERA_PERFLOW") != "0" }

const SpliceProtoBit byte = 0x80

const TorrentProtoBit byte = 0x40

const MigrateProtoBit byte = 0x10

const FlowTokenLen = 16

func MigrateEnabled() bool { return os.Getenv("WHISPERA_MIGRATE") == "1" }

func NewFlowToken() ([]byte, error) {
	t := make([]byte, FlowTokenLen)
	if _, err := io.ReadFull(crand.Reader, t); err != nil {
		return nil, err
	}
	return t, nil
}

func FullFrameEnabled() bool { return os.Getenv("WHISPERA_FULL_FRAME") == "1" }

var (
	spliceBroken atomic.Bool
	spliceFails  atomic.Int32
)

func SpliceEnabled() bool {
	return runtime.GOOS == "linux" && perflowEnabled() && os.Getenv("WHISPERA_SPLICE") == "1" && !spliceBroken.Load()
}

func MessageSpliceResult(received bool) {
	if received {
		spliceFails.Store(0)
		return
	}

	if spliceFails.Add(1) >= 2 {
		spliceBroken.Store(true)
	}
}

func StreamMuxEnabled() bool { return os.Getenv("WHISPERA_STREAM_MUX") == "1" }

func KeepAliveEnabled() bool { return os.Getenv("WHISPERA_KEEPALIVE") != "0" }

type CamoProfile struct {
	RecordCap   int               `json:"record_cap,omitempty"`
	PadRatio    float64           `json:"pad_ratio,omitempty"`
	DecoyMs     int               `json:"decoy_ms,omitempty"`
	Mimic       MimicMode         `json:"mimic,omitempty"`
	CustomMimic *MimicProfileSpec `json:"custom_mimic,omitempty"`
	Grammar     WireGrammar       `json:"grammar,omitempty"`
}

func (p CamoProfile) Active() bool {
	return p.RecordCap > 0 || p.PadRatio > 0 || p.DecoyMs > 0 || p.Mimic != MimicOff || p.CustomMimic != nil || p.Grammar != GrammarTLSClassic
}

type ConnLevers struct {
	Migrate bool
	Shaped  bool
	Hold    bool
	Camo    CamoProfile
}

func (a ConnLevers) MatchesBase(b ConnLevers) bool {
	return a.Migrate == b.Migrate && a.Shaped == b.Shaped && a.Hold == b.Hold
}

type leverConn struct {
	net.Conn
	levers ConnLevers
	arm    int
}

func (c *leverConn) NetConn() net.Conn { return NetConnOf(c.Conn) }

func (c *leverConn) pendingWrites() *pendingConn { return pendingOf(c.Conn) }

func LeversOf(c net.Conn) (ConnLevers, bool) {
	switch l := c.(type) {
	case *leverConn:
		return l.levers, true
	case interface{ Levers() (ConnLevers, bool) }:
		return l.Levers()
	}
	return ConnLevers{}, false
}

func ArmOf(c net.Conn) (int, bool) {
	switch l := c.(type) {
	case *leverConn:
		return l.arm, l.arm >= 0
	case interface{ Arm() (int, bool) }:
		return l.Arm()
	}
	return 0, false
}

func NetConnOf(c net.Conn) net.Conn {
	if nc, ok := c.(interface{ NetConn() net.Conn }); ok {
		if raw := nc.NetConn(); raw != nil {
			return raw
		}
	}
	return nil
}

const quicV2EnvVar = "WHISPERA_QUIC_V2"

func quicVersionWanted() quicgo.Version {
	if os.Getenv(quicV2EnvVar) == "1" {
		return quicgo.Version2
	}
	return quicgo.Version1
}

func chromeLikeQUICConfig(versions ...quicgo.Version) *quicgo.Config {
	if len(versions) == 0 {
		versions = []quicgo.Version{quicgo.Version1}
	}
	return &quicgo.Config{
		Versions:                       versions,
		MaxIdleTimeout:                 30 * time.Second,
		HandshakeIdleTimeout:           10 * time.Second,
		InitialStreamReceiveWindow:     6 * 1024 * 1024,
		MaxStreamReceiveWindow:         6 * 1024 * 1024,
		InitialConnectionReceiveWindow: 15 * 1024 * 1024,
		MaxConnectionReceiveWindow:     15 * 1024 * 1024,
		KeepAlivePeriod:                15 * time.Second,
		MaxIncomingStreams:             300,
		MaxIncomingUniStreams:          100,
		Allow0RTT:                      true,
		EnableDatagrams:                true,
	}
}

func validSNI(s string) bool {
	return s != "" && net.ParseIP(s) == nil
}

func pickSNI(cfg *ClientConfig) string {
	pool := make([]string, 0, len(cfg.ServerNames)+1)
	for _, s := range cfg.ServerNames {
		if validSNI(s) {
			pool = append(pool, s)
		}
	}
	if len(pool) == 0 && validSNI(cfg.ServerName) {
		pool = append(pool, cfg.ServerName)
	}
	if len(pool) == 0 {
		return ""
	}
	return pool[mrand.Intn(len(pool))]
}

func hasConfiguredSNI(cfg *ClientConfig) bool {
	for _, s := range cfg.ServerNames {
		if validSNI(s) {
			return true
		}
	}
	return validSNI(cfg.ServerName)
}

var (
	sessionSNIMu  sync.Mutex
	sessionSNIVal string
)

func sessionSNI(cfg *ClientConfig) string {
	sessionSNIMu.Lock()
	defer sessionSNIMu.Unlock()
	if sessionSNIVal != "" {
		return sessionSNIVal
	}
	s := pickSNI(cfg)
	if hasConfiguredSNI(cfg) {
		sessionSNIVal = s
	}
	return s
}

func SPKIPin(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return base64.StdEncoding.EncodeToString(sum[:])
}

var denialMagic = [4]byte{0xFF, 'W', 'D', 'N'}

const denialMaxLen = 512

func WriteDenial(w io.Writer, msg string) {
	if len(msg) > denialMaxLen {
		msg = msg[:denialMaxLen]
	}
	buf := make([]byte, 0, len(denialMagic)+2+len(msg))
	buf = append(buf, denialMagic[:]...)
	buf = binary.BigEndian.AppendUint16(buf, uint16(len(msg)))
	buf = append(buf, msg...)
	_, _ = w.Write(buf)
}

func ParseDenial(b []byte) (string, bool) {
	if len(b) < len(denialMagic)+2 || !bytes.Equal(b[:len(denialMagic)], denialMagic[:]) {
		return "", false
	}
	n := int(binary.BigEndian.Uint16(b[len(denialMagic):]))
	body := b[len(denialMagic)+2:]
	if n == 0 || n > len(body) {
		return "", false
	}
	return string(body[:n]), true
}
