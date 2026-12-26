package protocol

import (
	"bytes"
	"compress/gzip"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
	"sync"
	"time"
)

const otaMaxBundleBytes = 2 << 20

type OTAPayload struct {
	Version    uint32                 `json:"v"`
	CreatedAt  int64                  `json:"t"`
	Anchor     float64                `json:"a"`
	WeightsBin []byte                 `json:"wb,omitempty"`
	Params     map[string][][]float64 `json:"p,omitempty"`
	Novelty    polNovelty             `json:"n,omitempty"`
}

type OTABundle struct {
	Payload   []byte `json:"payload"`
	Signature []byte `json:"sig"`
}

var (
	otaKeyMu sync.RWMutex
	otaPub   ed25519.PublicKey
)

func SetOTAPublicKey(pub ed25519.PublicKey) {
	otaKeyMu.Lock()
	if len(pub) == ed25519.PublicKeySize {
		otaPub = append(ed25519.PublicKey(nil), pub...)
	} else {
		otaPub = nil
	}
	otaKeyMu.Unlock()
}

func OTAPublicKey() ed25519.PublicKey {
	otaKeyMu.RLock()
	pub := otaPub
	otaKeyMu.RUnlock()
	if len(pub) == ed25519.PublicKeySize {
		return pub
	}
	raw := strings.TrimSpace(os.Getenv("WHISPERA_OTA_PUBKEY"))
	if raw == "" {
		return nil
	}
	b, err := hex.DecodeString(raw)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil
	}
	return ed25519.PublicKey(b)
}

func otaDigest(payload []byte) []byte {
	h := sha256.Sum256(payload)
	return h[:]
}

func SignOTABundle(f FittedPolicy, version uint32, priv ed25519.PrivateKey) ([]byte, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("whispera: invalid ed25519 private key")
	}
	if version == 0 || f.p == nil {
		return nil, errors.New("whispera: invalid OTA policy payload")
	}
	wb, err := encodeBinaryWeights(f)
	if err != nil {
		return nil, err
	}
	p := OTAPayload{
		Version:    version,
		CreatedAt:  time.Now().Unix(),
		Anchor:     f.anchor,
		WeightsBin: wb,
	}
	rawPayload, err := json.Marshal(p)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, otaDigest(rawPayload))
	bundle, err := json.Marshal(OTABundle{Payload: rawPayload, Signature: sig})
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	if _, err := gz.Write(bundle); err != nil {
		return nil, err
	}
	if err := gz.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func VerifyOTABundle(gzData []byte, pub ed25519.PublicKey) (*OTAPayload, *polParams, error) {
	if len(pub) != ed25519.PublicKeySize {
		return nil, nil, errors.New("whispera: missing OTA public key")
	}
	if len(gzData) == 0 || len(gzData) > otaMaxBundleBytes {
		return nil, nil, errors.New("whispera: invalid OTA bundle size")
	}
	gr, err := gzip.NewReader(bytes.NewReader(gzData))
	if err != nil {
		return nil, nil, err
	}
	defer gr.Close()
	raw, err := io.ReadAll(io.LimitReader(gr, otaMaxBundleBytes*4))
	if err != nil {
		return nil, nil, err
	}
	var b OTABundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return nil, nil, err
	}
	if len(b.Signature) != ed25519.SignatureSize || len(b.Payload) == 0 {
		return nil, nil, errors.New("whispera: malformed OTA signature")
	}
	if !ed25519.Verify(pub, otaDigest(b.Payload), b.Signature) {
		return nil, nil, errors.New("whispera: invalid OTA signature")
	}
	var p OTAPayload
	if err := json.Unmarshal(b.Payload, &p); err != nil {
		return nil, nil, err
	}
	if p.Version == 0 || math.IsNaN(p.Anchor) || math.IsInf(p.Anchor, 0) || p.Anchor < 0 {
		return nil, nil, errors.New("whispera: invalid OTA metadata")
	}
	var params *polParams
	if len(p.WeightsBin) > 0 {
		decoded, nov, _, err := decodeBinaryWeights(p.WeightsBin)
		if err != nil {
			return nil, nil, fmt.Errorf("whispera: invalid binary OTA weights: %w", err)
		}
		params = decoded
		p.Novelty = nov
	} else {
		var ok bool
		params, ok = polParamsFrom(p.Params)
		if !ok {
			return nil, nil, errors.New("whispera: OTA weights shape mismatch")
		}
	}
	return &p, params, nil
}

func hashParams(p *polParams) string {
	h := sha256.New()
	var buf [8]byte
	p.each(func(name string, m [][]float64) {
		h.Write([]byte(name))
		for _, row := range m {
			binary.LittleEndian.PutUint64(buf[:], uint64(len(row)))
			h.Write(buf[:])
			for _, v := range row {
				binary.LittleEndian.PutUint64(buf[:], math.Float64bits(v))
				h.Write(buf[:])
			}
		}
	})
	return hex.EncodeToString(h.Sum(nil))
}

func (o *onlinePolicy) frozenHashLocked() string {
	if o.frozenHash != "" {
		return o.frozenHash
	}
	return polFrozenFingerprint()
}

func (o *onlinePolicy) applyOTA(gzData []byte, pub ed25519.PublicKey, savePath string) (uint32, error) {
	payload, params, err := VerifyOTABundle(gzData, pub)
	if err != nil {
		return 0, err
	}
	o.mu.Lock()
	if payload.Version <= o.otaVersion {
		cur := o.otaVersion
		o.mu.Unlock()
		return cur, nil
	}
	o.frozen = params.clone()
	o.live = params
	o.novelty = payload.Novelty
	if payload.Anchor > 0 {
		o.anchor = payload.Anchor
	}
	o.otaVersion = payload.Version
	o.frozenHash = hashParams(o.frozen)
	o.tuned = false
	o.adapters = map[string]*netAdapter{}
	o.rev++
	o.mu.Unlock()

	if savePath != "" {
		tmp := savePath + ".tmp"
		if err := os.WriteFile(tmp, gzData, 0o600); err == nil {
			_ = os.Rename(tmp, savePath)
		}
	}
	return payload.Version, nil
}

func ApplyOTABundle(gzData []byte, pub ed25519.PublicKey, savePath string) (uint32, error) {
	if pub == nil {
		pub = OTAPublicKey()
	}
	return sharedOnlinePolicy().applyOTA(gzData, pub, savePath)
}

func LoadSavedOTA(path string, pub ed25519.PublicKey) (uint32, error) {
	if path == "" {
		return 0, nil
	}
	if pub == nil {
		pub = OTAPublicKey()
	}
	if pub == nil {
		return 0, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return sharedOnlinePolicy().applyOTA(data, pub, "")
}

func OTAVersion() uint32 {
	o := sharedOnlinePolicy()
	o.mu.Lock()
	v := o.otaVersion
	o.mu.Unlock()
	return v
}

type OTAStore struct {
	mu      sync.RWMutex
	version uint32
	raw     []byte
}

func NewOTAStore() *OTAStore {
	return &OTAStore{}
}

func (s *OTAStore) LoadFile(path string, pub ed25519.PublicKey) (uint32, error) {
	if path == "" {
		return 0, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	if pub != nil {
		p, _, err := VerifyOTABundle(data, pub)
		if err != nil {
			return 0, err
		}
		s.mu.Lock()
		s.version = p.Version
		s.raw = data
		s.mu.Unlock()
		return p.Version, nil
	}
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return 0, err
	}
	defer gr.Close()
	raw, err := io.ReadAll(io.LimitReader(gr, otaMaxBundleBytes*4))
	if err != nil {
		return 0, err
	}
	var b OTABundle
	if err := json.Unmarshal(raw, &b); err != nil {
		return 0, err
	}
	var p OTAPayload
	if err := json.Unmarshal(b.Payload, &p); err != nil {
		return 0, err
	}
	if p.Version == 0 {
		return 0, errors.New("whispera: zero OTA version")
	}
	s.mu.Lock()
	s.version = p.Version
	s.raw = data
	s.mu.Unlock()
	return p.Version, nil
}

func (s *OTAStore) Version() uint32 {
	if s == nil {
		return 0
	}
	s.mu.RLock()
	v := s.version
	s.mu.RUnlock()
	return v
}

func (s *OTAStore) RawIfNewer(have uint32) []byte {
	if s == nil {
		return nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.version == 0 || s.version <= have || len(s.raw) == 0 {
		return nil
	}
	return s.raw
}
