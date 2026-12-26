package fingerprint

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
	utls "github.com/refraction-networking/utls"
)

// CollectedMeta describes one real ClientHello currently in the fingerprint pool.
type CollectedMeta struct {
	Key      string   `json:"key"`
	JA4      string   `json:"ja4"`
	Family   string   `json:"family"`
	HelloLen int      `json:"hello_len"`
	HasPQ    bool     `json:"has_pq"`
	HasECH   bool     `json:"has_ech"`
	ALPN     []string `json:"alpn,omitempty"`
	Live     bool     `json:"live"`
	AddedAt  int64    `json:"added_at"`
}

// ComputeJA4 computes the real JA4 TLS ClientHello fingerprint
// (t{ver}{sni}{ciphers:02d}{exts:02d}{alpn}_{sha256_ciphers[:12]}_{sha256_exts_sigs[:12]})
// directly from raw ClientHello wire bytes (with or without the 5-byte TLS record header).
func ComputeJA4(raw []byte) string {
	b := raw
	if len(b) >= 5 && b[0] == 0x16 {
		b = b[5:]
	}
	if len(b) < 38 || b[0] != 0x01 {
		return ""
	}
	b = b[4:] // skip handshake type(1)+len(3)
	legacyVer := uint16(b[0])<<8 | uint16(b[1])
	b = b[34:] // version(2) + random(32)
	if len(b) < 1 || len(b) < 1+int(b[0]) {
		return ""
	}
	b = b[1+int(b[0]):] // session id
	if len(b) < 2 {
		return ""
	}
	csLen := int(b[0])<<8 | int(b[1])
	if len(b) < 2+csLen || csLen%2 != 0 {
		return ""
	}
	var ciphers []uint16
	for i := 0; i < csLen; i += 2 {
		c := uint16(b[2+i])<<8 | uint16(b[2+i+1])
		if !isGREASE(c) {
			ciphers = append(ciphers, c)
		}
	}
	b = b[2+csLen:]
	if len(b) < 1 || len(b) < 1+int(b[0]) {
		return ""
	}
	b = b[1+int(b[0]):] // compression
	if len(b) < 2 {
		return ""
	}
	extTotal := int(b[0])<<8 | int(b[1])
	b = b[2:]
	if len(b) < extTotal {
		extTotal = len(b)
	}
	b = b[:extTotal]

	var exts []uint16
	var sigAlgs []uint16
	hasSNI := false
	alpnFirst := "00"
	maxVer := legacyVer
	extCount := 0

	for len(b) >= 4 {
		typ := uint16(b[0])<<8 | uint16(b[1])
		l := int(b[2])<<8 | int(b[3])
		if len(b) < 4+l {
			break
		}
		body := b[4 : 4+l]
		b = b[4+l:]
		if isGREASE(typ) {
			continue
		}
		extCount++
		if typ == 0x0000 {
			hasSNI = true
		} else if typ == 0x0010 && len(body) >= 3 { // ALPN
			protoLen := int(body[2])
			if protoLen > 0 && 3+protoLen <= len(body) {
				p := string(body[3 : 3+protoLen])
				if len(p) == 1 {
					alpnFirst = p + p
				} else {
					alpnFirst = string([]byte{p[0], p[len(p)-1]})
				}
			}
		} else if typ == 0x002b && len(body) >= 3 { // supported_versions
			vLen := int(body[0])
			for i := 1; i+1 < len(body) && i < 1+vLen; i += 2 {
				v := uint16(body[i])<<8 | uint16(body[i+1])
				if !isGREASE(v) && v > maxVer {
					maxVer = v
				}
			}
		} else if typ == 0x000d && len(body) >= 2 { // signature_algorithms
			sLen := int(body[0])<<8 | int(body[1])
			for i := 2; i+1 < len(body) && i < 2+sLen; i += 2 {
				sigAlgs = append(sigAlgs, uint16(body[i])<<8|uint16(body[i+1]))
			}
		}
		if typ != 0x0000 && typ != 0x0010 {
			exts = append(exts, typ)
		}
	}

	verStr := "00"
	switch maxVer {
	case 0x0304:
		verStr = "13"
	case 0x0303:
		verStr = "12"
	case 0x0302:
		verStr = "11"
	case 0x0301:
		verStr = "10"
	}
	sniCh := "i"
	if hasSNI {
		sniCh = "d"
	}
	cCnt := min(len(ciphers), 99)
	eCnt := min(extCount, 99)
	ja4a := fmt.Sprintf("t%s%s%02d%02d%s", verStr, sniCh, cCnt, eCnt, alpnFirst)

	sort.Slice(ciphers, func(i, j int) bool { return ciphers[i] < ciphers[j] })
	cParts := make([]string, len(ciphers))
	for i, c := range ciphers {
		cParts[i] = fmt.Sprintf("%04x", c)
	}
	cHash := sha256.Sum256([]byte(strings.Join(cParts, ",")))
	ja4b := hex.EncodeToString(cHash[:])[:12]

	sort.Slice(exts, func(i, j int) bool { return exts[i] < exts[j] })
	eParts := make([]string, len(exts))
	for i, e := range exts {
		eParts[i] = fmt.Sprintf("%04x", e)
	}
	sParts := make([]string, len(sigAlgs))
	for i, s := range sigAlgs {
		sParts[i] = fmt.Sprintf("%04x", s)
	}
	extStr := strings.Join(eParts, ",")
	if len(sParts) > 0 {
		extStr += "_" + strings.Join(sParts, ",")
	}
	eHash := sha256.Sum256([]byte(extStr))
	ja4c := hex.EncodeToString(eHash[:])[:12]

	return ja4a + "_" + ja4b + "_" + ja4c
}

func buildCollectedMeta(key string, spec *utls.ClientHelloSpec, raw []byte, live bool) CollectedMeta {
	meta := CollectedMeta{
		Key:      key,
		JA4:      ComputeJA4(raw),
		Family:   classifyBrowserFamily(raw),
		HelloLen: len(raw),
		Live:     live,
		AddedAt:  time.Now().Unix(),
	}
	if meta.Family == "" {
		meta.Family = "other"
	}
	if spec != nil {
		for _, ext := range spec.Extensions {
			switch e := ext.(type) {
			case *utls.KeyShareExtension:
				for _, k := range e.KeyShares {
					if isPQCurve(k.Group) {
						meta.HasPQ = true
					}
				}
			case *utls.ALPNExtension:
				if len(e.AlpnProtocols) > 0 {
					meta.ALPN = append([]string(nil), e.AlpnProtocols...)
				}
			case *utls.GREASEEncryptedClientHelloExtension:
				meta.HasECH = true
			case *utls.GenericExtension:
				if e.Id == 0xfe0d {
					meta.HasECH = true
				}
			}
		}
	}
	return meta
}

// CollectedCatalog returns metadata for every real fingerprint currently in the pool.
func CollectedCatalog() []CollectedMeta {
	collectOnce.Do(initCollect)
	collectMu.RLock()
	defer collectMu.RUnlock()
	out := make([]CollectedMeta, len(collectMeta))
	for i, m := range collectMeta {
		cp := m
		cp.ALPN = append([]string(nil), m.ALPN...)
		out[i] = cp
	}
	return out
}

// PickFreshExcluding selects a real collected ClientHello whose JA4 is NOT in
// burnedJA4 (preferring newest live browser fingerprints and optionally matching
// preferFamily). Used by Anti-Signature defense to rotate away from burned JA4s.
func PickFreshExcluding(burnedJA4 map[string]bool, preferFamily string) (raw []byte, ja4 string, ok bool) {
	collectOnce.Do(initCollect)
	collectMu.RLock()
	defer collectMu.RUnlock()
	if len(collectRaw) == 0 {
		return nil, "", false
	}
	// Pass 1: newest live matching family not burned.
	// Pass 2: newest live any family not burned.
	// Pass 3: any non-burned collected fingerprint.
	for pass := 0; pass < 3; pass++ {
		for i := len(collectRaw) - 1; i >= 0; i-- {
			m := collectMeta[i]
			if burnedJA4 != nil && m.JA4 != "" && burnedJA4[m.JA4] {
				continue
			}
			if pass == 0 && (!m.Live || preferFamily == "" || m.Family != preferFamily) {
				continue
			}
			if pass == 1 && !m.Live {
				continue
			}
			return append([]byte(nil), collectRaw[i]...), m.JA4, true
		}
	}
	return nil, "", false
}

// CollectFromPcap scans a real .pcap or .pcapng capture for TLS ClientHello
// records, ingests them into the live fingerprint pool (and persists them to
// the fingerprints directory), and returns counts + distinct JA4s found.
func CollectFromPcap(path string) (added int, totalHellos int, ja4s []string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, 0, nil, err
	}
	defer f.Close()

	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		return 0, 0, nil, fmt.Errorf("read pcap header: %w", err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return 0, 0, nil, err
	}

	var src gopacket.PacketDataSource
	var linkType layers.LinkType
	if bytes.Equal(magic[:], []byte{0x0a, 0x0d, 0x0d, 0x0a}) {
		ngr, nerr := pcapgo.NewNgReader(f, pcapgo.DefaultNgReaderOptions)
		if nerr != nil {
			return 0, 0, nil, nerr
		}
		src, linkType = ngr, ngr.LinkType()
	} else {
		pr, perr := pcapgo.NewReader(f)
		if perr != nil {
			return 0, 0, nil, perr
		}
		src, linkType = pr, pr.LinkType()
	}

	beforeCount := PoolSize()
	seenJA4 := map[string]bool{}
	for {
		data, _, rerr := src.ReadPacketData()
		if rerr != nil {
			break
		}
		pkt := gopacket.NewPacket(data, linkType, gopacket.NoCopy)
		tcp, ok := pkt.TransportLayer().(*layers.TCP)
		if !ok || len(tcp.Payload) < 48 {
			continue
		}
		p := tcp.Payload
		if p[0] != 0x16 || p[1] != 0x03 || p[5] != 0x01 {
			continue
		}
		recLen := int(binary.BigEndian.Uint16(p[3:5]))
		if recLen <= 0 || 5+recLen > len(p) {
			continue
		}
		rec := append([]byte(nil), p[:5+recLen]...)
		totalHellos++
		if ja4 := ComputeJA4(rec); ja4 != "" && !seenJA4[ja4] {
			seenJA4[ja4] = true
			ja4s = append(ja4s, ja4)
		}
		_ = CollectRawClientHello(rec)
	}
	afterCount := PoolSize()
	if afterCount > beforeCount {
		added = afterCount - beforeCount
	}
	sort.Strings(ja4s)
	return added, totalHellos, ja4s, nil
}

var (
	presetJA4Mu    sync.RWMutex
	presetJA4Cache = map[int]string{}
)

// PresetJA4 returns the cached real JA4 fingerprint of preset i (building its
// real ClientHello bytes once so anti-signature tracking knows which preset
// matches a burned JA4).
func PresetJA4(i int) string {
	presetJA4Mu.RLock()
	if j, ok := presetJA4Cache[i]; ok {
		presetJA4Mu.RUnlock()
		return j
	}
	presetJA4Mu.RUnlock()

	spec, err := SpecFor(PresetAt(i))
	if err != nil || spec == nil {
		return ""
	}
	c0, c1 := net.Pipe()
	defer c0.Close()
	defer c1.Close()
	u := utls.UClient(c0, &utls.Config{
		ServerName:                         "example.com",
		InsecureSkipVerify:                 true,
		PreferSkipResumptionOnNilExtension: true,
	}, utls.HelloCustom)
	if err := u.ApplyPreset(spec); err != nil {
		return ""
	}
	if err := u.BuildHandshakeState(); err != nil {
		return ""
	}
	ja4 := ComputeJA4(u.HandshakeState.Hello.Raw)
	if ja4 != "" {
		presetJA4Mu.Lock()
		presetJA4Cache[i] = ja4
		presetJA4Mu.Unlock()
	}
	return ja4
}
