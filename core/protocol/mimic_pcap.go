package protocol

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcapgo"
)

// PcapMimicReport summarizes the real empirical packet statistics extracted
// from a .pcap or .pcapng capture when synthesizing a measured MimicProfileSpec.
type PcapMimicReport struct {
	Path          string           `json:"path"`
	SNIFilter     string           `json:"sni_filter,omitempty"`
	TotalPackets  int              `json:"total_packets"`
	UsedPackets   int              `json:"used_packets"`
	TLSFlows      int              `json:"tls_flows"`
	TopSNIs       []string         `json:"top_snis,omitempty"`
	SizeP15       int              `json:"size_p15"`
	SizeP50       int              `json:"size_p50"`
	SizeP85       int              `json:"size_p85"`
	GapP50Ms      float64          `json:"gap_p50_ms"`
	GapP85Ms      float64          `json:"gap_p85_ms"`
	Spec          MimicProfileSpec `json:"spec"`
}

func extractSNIFromTLS(payload []byte) string {
	// TLS record header (5 bytes): 0x16, 0x03, 0x01..0x03, len(2)
	if len(payload) < 48 || payload[0] != 0x16 || payload[1] != 0x03 {
		return ""
	}
	hs := payload[5:]
	if len(hs) < 42 || hs[0] != 0x01 { // ClientHello
		return ""
	}
	p := 4 + 2 + 32 // hs header + version + random
	if p >= len(hs) {
		return ""
	}
	sidLen := int(hs[p])
	p += 1 + sidLen
	if p+2 > len(hs) {
		return ""
	}
	csLen := int(binary.BigEndian.Uint16(hs[p : p+2]))
	p += 2 + csLen
	if p+1 > len(hs) {
		return ""
	}
	compLen := int(hs[p])
	p += 1 + compLen
	if p+2 > len(hs) {
		return ""
	}
	extTotal := int(binary.BigEndian.Uint16(hs[p : p+2]))
	p += 2
	end := p + extTotal
	if end > len(hs) {
		end = len(hs)
	}
	for p+4 <= end {
		typ := binary.BigEndian.Uint16(hs[p : p+2])
		sz := int(binary.BigEndian.Uint16(hs[p+2 : p+4]))
		body := p + 4
		if body+sz > end {
			break
		}
		if typ == 0 && sz >= 5 { // SNI extension
			nameLen := int(binary.BigEndian.Uint16(hs[body+3 : body+5]))
			if 5+nameLen <= sz && nameLen > 0 && nameLen <= 253 {
				return strings.ToLower(string(hs[body+5 : body+5+nameLen]))
			}
		}
		p = body + sz
	}
	return ""
}

// extractTLSDataSizes extracts TLS Application Data record lengths from a TCP
// payload if present; otherwise falls back to the raw payload length.
func extractTLSDataSizes(payload []byte) []int {
	if len(payload) == 0 {
		return nil
	}
	if len(payload) >= 5 && payload[0] == 0x17 && payload[1] == 0x03 && payload[2] <= 0x04 {
		var out []int
		p := 0
		for p+5 <= len(payload) && payload[p] == 0x17 && payload[p+1] == 0x03 && payload[p+2] <= 0x04 {
			rl := int(binary.BigEndian.Uint16(payload[p+3 : p+5]))
			if rl <= 0 || rl > 16640 {
				break
			}
			out = append(out, rl)
			p += 5 + rl
			if len(out) >= 16 {
				break
			}
		}
		if len(out) > 0 {
			return out
		}
	}
	// Skip pure handshake records (0x16) so we profile post-handshake data traffic.
	if len(payload) >= 5 && payload[0] == 0x16 && payload[1] == 0x03 && payload[2] <= 0x04 {
		return nil
	}
	return []int{len(payload)}
}

type pcapSample struct {
	flowKey string
	size    int
	gapMs   float64
	isSmall bool
}

func percentileInt(sorted []int, q float64) int {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1) * q)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func percentileFloat(sorted []float64, q float64) float64 {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1) * q)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

func openPcapSource(path string) (io.Closer, gopacket.PacketDataSource, layers.LinkType, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, nil, 0, err
	}
	var magic [4]byte
	if _, err := io.ReadFull(f, magic[:]); err != nil {
		f.Close()
		return nil, nil, 0, fmt.Errorf("read pcap header: %w", err)
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		f.Close()
		return nil, nil, 0, err
	}
	// pcapng Section Header Block magic: 0x0a0d0d0a
	if bytes.Equal(magic[:], []byte{0x0a, 0x0d, 0x0d, 0x0a}) {
		ngr, err := pcapgo.NewNgReader(f, pcapgo.DefaultNgReaderOptions)
		if err != nil {
			f.Close()
			return nil, nil, 0, fmt.Errorf("pcapng reader: %w", err)
		}
		return f, ngr, ngr.LinkType(), nil
	}
	pr, err := pcapgo.NewReader(f)
	if err != nil {
		f.Close()
		return nil, nil, 0, fmt.Errorf("pcap reader: %w", err)
	}
	return f, pr, pr.LinkType(), nil
}

// LearnMimicFromPcap reads a real .pcap or .pcapng capture, measures empirical
// packet/TLS-record sizes, burst lengths, and inter-packet timing gaps (without
// decrypting payload contents), registers the resulting MimicProfileSpec in
// SharedMimicRegistry, and returns a detailed measurement report.
func LearnMimicFromPcap(path, profileName, sniFilter string) (MimicProfileSpec, PcapMimicReport, error) {
	closer, src, linkType, err := openPcapSource(path)
	if err != nil {
		return MimicProfileSpec{}, PcapMimicReport{}, err
	}
	defer closer.Close()

	if profileName == "" {
		base := strings.TrimSuffix(filepath.Base(path), filepath.Ext(path))
		profileName = "pcap_" + base
	}
	profileName = sanitizeMimicName(profileName)
	sniFilter = strings.ToLower(strings.TrimSpace(sniFilter))

	type dirFlow struct {
		lastAt time.Time
	}
	flowSNI := map[string]string{}
	sniCounts := map[string]int{}
	dirState := map[string]*dirFlow{}
	tlsFlows := map[string]bool{}

	type rawObs struct {
		dirKey string
		flowID string
		sizes  []int
		gapMs  float64
	}
	var allObs []rawObs
	totalPkts := 0

	for {
		data, ci, rerr := src.ReadPacketData()
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			break
		}
		totalPkts++
		pkt := gopacket.NewPacket(data, linkType, gopacket.NoCopy)
		netLayer := pkt.NetworkLayer()
		if netLayer == nil {
			continue
		}
		srcIP := netLayer.NetworkFlow().Src().String()
		dstIP := netLayer.NetworkFlow().Dst().String()

		var srcPort, dstPort uint16
		var payload []byte
		if tcp, ok := pkt.TransportLayer().(*layers.TCP); ok {
			srcPort, dstPort = uint16(tcp.SrcPort), uint16(tcp.DstPort)
			payload = tcp.Payload
		} else if udp, ok := pkt.TransportLayer().(*layers.UDP); ok {
			srcPort, dstPort = uint16(udp.SrcPort), uint16(udp.DstPort)
			// Only include QUIC/HTTPS UDP (port 443) when profiling UDP
			if srcPort != 443 && dstPort != 443 {
				continue
			}
			payload = udp.Payload
		} else {
			continue
		}
		if len(payload) == 0 {
			continue
		}

		// Canonical bidirectional flow ID (for matching SNI across both directions).
		a := fmt.Sprintf("%s:%d", srcIP, srcPort)
		b := fmt.Sprintf("%s:%d", dstIP, dstPort)
		flowID := a + "<->" + b
		if b < a {
			flowID = b + "<->" + a
		}
		dirKey := a + "->" + b

		if sni := extractSNIFromTLS(payload); sni != "" {
			flowSNI[flowID] = sni
			sniCounts[sni]++
			tlsFlows[flowID] = true
		}

		sizes := extractTLSDataSizes(payload)
		if len(sizes) == 0 {
			continue
		}
		if srcPort == 443 || dstPort == 443 {
			tlsFlows[flowID] = true
		}

		gapMs := -1.0
		if ds, ok := dirState[dirKey]; ok && !ds.lastAt.IsZero() && ci.Timestamp.After(ds.lastAt) {
			g := float64(ci.Timestamp.Sub(ds.lastAt).Microseconds()) / 1000.0
			if g >= 0.05 && g <= 500.0 {
				gapMs = g
			}
		} else {
			dirState[dirKey] = &dirFlow{}
		}
		dirState[dirKey].lastAt = ci.Timestamp

		allObs = append(allObs, rawObs{
			dirKey: dirKey,
			flowID: flowID,
			sizes:  sizes,
			gapMs:  gapMs,
		})
	}

	// Filter observations by SNI if requested.
	var samples []pcapSample
	var allSizes []int
	var allGaps []float64
	matchedFlows := map[string]bool{}

	for _, o := range allObs {
		if sniFilter != "" {
			sni := flowSNI[o.flowID]
			if !strings.Contains(sni, sniFilter) {
				continue
			}
		}
		matchedFlows[o.flowID] = true
		for idx, sz := range o.sizes {
			g := -1.0
			if idx == 0 {
				g = o.gapMs
			}
			samples = append(samples, pcapSample{flowKey: o.dirKey, size: sz, gapMs: g})
			allSizes = append(allSizes, sz)
			if g >= 0 {
				allGaps = append(allGaps, g)
			}
		}
	}
	if len(samples) < 8 {
		return MimicProfileSpec{}, PcapMimicReport{}, fmt.Errorf("too few matching data packets in %s (%d found, filter=%q)", path, len(samples), sniFilter)
	}

	sort.Ints(allSizes)
	sort.Float64s(allGaps)
	p15 := percentileInt(allSizes, 0.15)
	p50 := percentileInt(allSizes, 0.50)
	p85 := percentileInt(allSizes, 0.85)
	gapP50 := percentileFloat(allGaps, 0.50)
	gapP85 := percentileFloat(allGaps, 0.85)

	// Split sizes into two empirical regimes (small interactive/ack frames vs large burst frames).
	threshold := p50
	if p15 < 600 && p85 > 900 {
		threshold = 650
	}
	var smallSizes, largeSizes []int
	var smallGaps, largeGaps []float64
	for i := range samples {
		if samples[i].size <= threshold {
			samples[i].isSmall = true
			smallSizes = append(smallSizes, samples[i].size)
			if samples[i].gapMs >= 0 {
				smallGaps = append(smallGaps, samples[i].gapMs)
			}
		} else {
			largeSizes = append(largeSizes, samples[i].size)
			if samples[i].gapMs >= 0 {
				largeGaps = append(largeGaps, samples[i].gapMs)
			}
		}
	}
	if len(smallSizes) == 0 {
		smallSizes = allSizes
	}
	if len(largeSizes) == 0 {
		largeSizes = allSizes
	}
	sort.Ints(smallSizes)
	sort.Ints(largeSizes)
	sort.Float64s(smallGaps)
	sort.Float64s(largeGaps)

	// Measure empirical consecutive burst lengths for small vs large phases per directional flow.
	var smallBursts, largeBursts []int
	curFlow := ""
	curSmall := false
	curRun := 0
	flushRun := func() {
		if curRun <= 0 {
			return
		}
		if curSmall {
			smallBursts = append(smallBursts, curRun)
		} else {
			largeBursts = append(largeBursts, curRun)
		}
	}
	for _, s := range samples {
		if s.flowKey == curFlow && s.isSmall == curSmall {
			curRun++
		} else {
			flushRun()
			curFlow, curSmall, curRun = s.flowKey, s.isSmall, 1
		}
	}
	flushRun()
	sort.Ints(smallBursts)
	sort.Ints(largeBursts)

	bMin := func(arr []int, def int) int {
		if len(arr) == 0 {
			return def
		}
		return clampInt(percentileInt(arr, 0.25), 1, 12)
	}
	bMax := func(arr []int, lo, def int) int {
		if len(arr) == 0 {
			return max(lo, def)
		}
		return clampInt(percentileInt(arr, 0.80), lo, 16)
	}
	paceFrom := func(gaps []float64) (int, int) {
		if len(gaps) == 0 {
			return 0, 2
		}
		lo := int(percentileFloat(gaps, 0.25))
		hi := int(percentileFloat(gaps, 0.70) + 0.5)
		lo = clampInt(lo, 0, 12)
		hi = clampInt(hi, lo, 20)
		return lo, hi
	}

	p0PaceLo, p0PaceHi := paceFrom(smallGaps)
	p1PaceLo, p1PaceHi := paceFrom(largeGaps)
	p0BurstLo := bMin(smallBursts, 2)
	p0BurstHi := bMax(smallBursts, p0BurstLo, 6)
	p1BurstLo := bMin(largeBursts, 1)
	p1BurstHi := bMax(largeBursts, p1BurstLo, 4)

	iqr := percentileInt(allSizes, 0.75) - percentileInt(allSizes, 0.25)
	maxPad := clampInt(iqr/2, 96, 512)

	// Collect top SNIs seen in the capture.
	type sc struct {
		s string
		n int
	}
	var sniList []sc
	for s, n := range sniCounts {
		sniList = append(sniList, sc{s, n})
	}
	sort.Slice(sniList, func(i, j int) bool { return sniList[i].n > sniList[j].n })
	var topSNIs []string
	for i := 0; i < len(sniList) && i < 8; i++ {
		topSNIs = append(topSNIs, fmt.Sprintf("%s (%d)", sniList[i].s, sniList[i].n))
	}

	filterDesc := "all TLS/HTTPS flows"
	if sniFilter != "" {
		filterDesc = "sni~" + sniFilter
	}
	spec := MimicProfileSpec{
		Name: profileName,
		Description: fmt.Sprintf("Measured from %s (%d data frames, %d flows, %s; median=%dB, gap=%.1fms)",
			filepath.Base(path), len(samples), len(matchedFlows), filterDesc, p50, gapP50),
		Phase0Min:       percentileInt(smallSizes, 0.15),
		Phase0Max:       percentileInt(smallSizes, 0.85),
		Phase0BurstMin:  p0BurstLo,
		Phase0BurstMax:  p0BurstHi,
		Phase0PaceMinMs: p0PaceLo,
		Phase0PaceMaxMs: p0PaceHi,
		Phase1Min:       percentileInt(largeSizes, 0.15),
		Phase1Max:       percentileInt(largeSizes, 0.85),
		Phase1BurstMin:  p1BurstLo,
		Phase1BurstMax:  p1BurstHi,
		Phase1PaceMinMs: p1PaceLo,
		Phase1PaceMaxMs: p1PaceHi,
		MaxPad:          maxPad,
	}
	saved := SharedMimicRegistry().Register(spec)

	rep := PcapMimicReport{
		Path:         path,
		SNIFilter:    sniFilter,
		TotalPackets: totalPkts,
		UsedPackets:  len(samples),
		TLSFlows:     len(matchedFlows),
		TopSNIs:      topSNIs,
		SizeP15:      p15,
		SizeP50:      p50,
		SizeP85:      p85,
		GapP50Ms:     gapP50,
		GapP85Ms:     gapP85,
		Spec:         saved,
	}
	return saved, rep, nil
}
