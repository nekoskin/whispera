package protocol

import (
	"fmt"
	"net"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// LiveMimicCategoryStats reports real observed frame/flow counts for one
// passively learned traffic category (live_ai, live_video, live_chat, live_web).
type LiveMimicCategoryStats struct {
	Category    string   `json:"category"`
	TotalFrames int64    `json:"total_frames"`
	TotalFlows  int64    `json:"total_flows"`
	SampleCount int      `json:"sample_count"`
	TopHosts    []string `json:"top_hosts,omitempty"`
	LastUpdated int64    `json:"last_updated,omitempty"`
	Registered  bool     `json:"registered"`
}

type liveSample struct {
	dirFlow uint64
	size    int
	gapMs   float64
}

type liveCategoryBucket struct {
	ring             []liveSample
	head             int
	count            int
	totalFrames      int64
	totalFlows       int64
	framesSinceSynth int
	hosts            map[string]int
	lastSynth        time.Time
	registered       bool
}

// LiveMimicLearner passively measures chunk sizes, burst lengths, and
// inter-frame timing gaps on proxied client TCP/TLS connections (without
// decrypting payload contents) to synthesize real empirical MimicProfileSpecs
// into MimicRegistry (mimics.json) and feed exact per-SNI host samples to
// SNICloneProfiler.
type LiveMimicLearner struct {
	mu          sync.Mutex
	registry    *MimicRegistry
	buckets     map[string]*liveCategoryBucket
	hostBuckets map[string]*liveCategoryBucket
	nextFlowID  atomic.Uint64

	minSamples  int
	minFlows    int64
	maxRing     int
	minInterval time.Duration
	minDelta    int
	hostMinSamp int
}

var (
	sharedLiveMimicOnce sync.Once
	sharedLiveMimicInst *LiveMimicLearner
)

func SharedLiveMimicLearner() *LiveMimicLearner {
	sharedLiveMimicOnce.Do(func() {
		sharedLiveMimicInst = NewLiveMimicLearner(SharedMimicRegistry())
	})
	return sharedLiveMimicInst
}

func NewLiveMimicLearner(reg *MimicRegistry) *LiveMimicLearner {
	if reg == nil {
		reg = SharedMimicRegistry()
	}
	return &LiveMimicLearner{
		registry:    reg,
		buckets:     map[string]*liveCategoryBucket{},
		hostBuckets: map[string]*liveCategoryBucket{},
		minSamples:  120,
		minFlows:    2,
		maxRing:     512,
		minInterval: 2 * time.Minute,
		minDelta:    80,
		hostMinSamp: 48,
	}
}

var (
	liveAIHosts = []string{
		"openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
		"anthropic.com", "claude.ai", "gemini.google.com", "generativelanguage.googleapis.com",
		"aistudio.google.com", "deepseek.com", "perplexity.ai", "mistral.ai",
		"x.ai", "grok.com", "cohere.com", "groq.com", "openrouter.ai",
		"huggingface.co", "cursor.sh", "cursor.com", "copilot.github.com",
		"api.githubcopilot.com", "poe.com", "character.ai",
	}
	liveVideoHosts = []string{
		"youtube.com", "googlevideo.com", "ytimg.com", "twitch.tv", "ttvnw.net",
		"vkvideo.ru", "vimeo.com", "rutube.ru", "netflix.com", "nflxvideo.net",
		"kinopoisk.ru", "okko.tv", "ivi.ru", "tiktok.com", "tiktokcdn.com",
		"bilibili.com", "kick.com",
	}
	liveChatHosts = []string{
		"telegram.org", "t.me", "discord.com", "discordapp.com", "discord.gg",
		"discord.media", "whatsapp.net", "whatsapp.com", "signal.org",
		"slack.com", "teams.microsoft.com", "zoom.us", "vk.com", "max.ru",
	}
)

func normalizeDomain(host string) string {
	host = strings.TrimSpace(strings.ToLower(host))
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(host, ".")
	return host
}

func isPrivateOrIPLiteral(host string) bool {
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".lan") {
		return true
	}
	return net.ParseIP(host) != nil
}

func matchesHostList(host string, list []string) bool {
	for _, pat := range list {
		if host == pat || strings.HasSuffix(host, "."+pat) {
			return true
		}
	}
	return false
}

// ClassifyLiveMimicHost maps a target hostname + port to one of the real live
// traffic categories (live_ai, live_video, live_chat, live_web) or "" if the
// host is an IP literal / local address.
func ClassifyLiveMimicHost(host string, port uint16) string {
	host = normalizeDomain(host)
	if isPrivateOrIPLiteral(host) || !strings.Contains(host, ".") {
		return ""
	}
	if matchesHostList(host, liveAIHosts) {
		return "live_ai"
	}
	if matchesHostList(host, liveVideoHosts) {
		return "live_video"
	}
	if matchesHostList(host, liveChatHosts) {
		return "live_chat"
	}
	if port == 443 || port == 8443 || port == 80 || port == 0 {
		return "live_web"
	}
	return ""
}

func (l *LiveMimicLearner) bucketLocked(m map[string]*liveCategoryBucket, key string, capSize int) *liveCategoryBucket {
	b, ok := m[key]
	if !ok {
		b = &liveCategoryBucket{
			ring:  make([]liveSample, 0, capSize),
			hosts: map[string]int{},
		}
		m[key] = b
	}
	return b
}

func (b *liveCategoryBucket) push(s liveSample, capSize int) {
	if len(b.ring) < capSize {
		b.ring = append(b.ring, s)
		b.count = len(b.ring)
	} else {
		b.ring[b.head] = s
		b.head = (b.head + 1) % capSize
		b.count = capSize
	}
	b.totalFrames++
	b.framesSinceSynth++
}

func (b *liveCategoryBucket) orderedSamples() []pcapSample {
	if b.count == 0 {
		return nil
	}
	out := make([]pcapSample, 0, b.count)
	n := len(b.ring)
	start := 0
	if n == b.count && b.head > 0 && b.head < n {
		start = b.head
	}
	for i := 0; i < b.count; i++ {
		s := b.ring[(start+i)%n]
		out = append(out, pcapSample{
			flowKey: fmt.Sprintf("%d", s.dirFlow),
			size:    s.size,
			gapMs:   s.gapMs,
		})
	}
	return out
}

func (b *liveCategoryBucket) topHosts(limit int) []string {
	type hc struct {
		h string
		n int
	}
	var list []hc
	for h, n := range b.hosts {
		list = append(list, hc{h, n})
	}
	sort.Slice(list, func(i, j int) bool {
		if list[i].n != list[j].n {
			return list[i].n > list[j].n
		}
		return list[i].h < list[j].h
	})
	if len(list) > limit {
		list = list[:limit]
	}
	out := make([]string, 0, len(list))
	for _, x := range list {
		out = append(out, x.h)
	}
	return out
}

// SynthesizeMimicFromSamples computes an empirical 2-regime MimicProfileSpec
// directly from measured frame sizes, burst runs, and inter-frame gaps.
func SynthesizeMimicFromSamples(name, descriptionPrefix string, samples []pcapSample) (MimicProfileSpec, int, float64, bool) {
	if len(samples) < 8 {
		return MimicProfileSpec{}, 0, 0, false
	}
	allSizes := make([]int, 0, len(samples))
	allGaps := make([]float64, 0, len(samples))
	for _, s := range samples {
		if s.size <= 0 {
			continue
		}
		allSizes = append(allSizes, s.size)
		if s.gapMs >= 0 {
			allGaps = append(allGaps, s.gapMs)
		}
	}
	if len(allSizes) < 8 {
		return MimicProfileSpec{}, 0, 0, false
	}
	sort.Ints(allSizes)
	sort.Float64s(allGaps)
	p15 := percentileInt(allSizes, 0.15)
	p50 := percentileInt(allSizes, 0.50)
	p85 := percentileInt(allSizes, 0.85)
	gapP50 := percentileFloat(allGaps, 0.50)

	threshold := p50
	if p15 < 600 && p85 > 900 {
		threshold = 650
	}
	var smallSizes, largeSizes []int
	var smallGaps, largeGaps []float64
	work := make([]pcapSample, len(samples))
	copy(work, samples)
	for i := range work {
		if work[i].size <= threshold {
			work[i].isSmall = true
			smallSizes = append(smallSizes, work[i].size)
			if work[i].gapMs >= 0 {
				smallGaps = append(smallGaps, work[i].gapMs)
			}
		} else {
			largeSizes = append(largeSizes, work[i].size)
			if work[i].gapMs >= 0 {
				largeGaps = append(largeGaps, work[i].gapMs)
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
	for _, s := range work {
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

	spec := MimicProfileSpec{
		Name:            name,
		Description:     fmt.Sprintf("%s (median=%dB, gap=%.1fms)", descriptionPrefix, p50, gapP50),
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
	spec.Sanitize()
	return spec, p50, gapP50, true
}

// Observe records real measured TLS Application Data record sizes and gap on a
// flow belonging to (category, host). Called on the hot path with minimal lock time.
func (l *LiveMimicLearner) Observe(category, host string, dirFlow uint64, sizes []int, gapMs float64, newFlow bool) {
	if category == "" || len(sizes) == 0 {
		return
	}
	host = normalizeDomain(host)

	var catSpec *MimicProfileSpec
	var hostSpec *MimicProfileSpec
	var hostP50 int
	var hostGap float64
	var hostSamples int

	l.mu.Lock()
	b := l.bucketLocked(l.buckets, category, l.maxRing)
	if newFlow {
		b.totalFlows++
		if host != "" {
			if _, ok := b.hosts[host]; ok || len(b.hosts) < 32 {
				b.hosts[host]++
			}
		}
	}
	for i, sz := range sizes {
		g := -1.0
		if i == 0 {
			g = gapMs
		}
		b.push(liveSample{dirFlow: dirFlow, size: sz, gapMs: g}, l.maxRing)
	}
	now := time.Now()
	readyFirst := !b.registered && b.count >= l.minSamples && b.totalFlows >= l.minFlows
	readyUpdate := b.registered && b.framesSinceSynth >= l.minDelta && now.Sub(b.lastSynth) >= l.minInterval
	if readyFirst || readyUpdate {
		samps := b.orderedSamples()
		top := strings.Join(b.topHosts(4), ", ")
		if top == "" {
			top = category
		}
		desc := fmt.Sprintf("Auto-learned live (%s): %d data frames across %d flows (hosts: %s)",
			category, b.totalFrames, b.totalFlows, top)
		if spec, _, _, ok := SynthesizeMimicFromSamples(category, desc, samps); ok {
			b.lastSynth = now
			b.framesSinceSynth = 0
			b.registered = true
			catSpec = &spec
		}
	}

	// Also accumulate exact per-host samples if SNICloneProfiler tracks this host
	// or if we have capacity (capped to 32 distinct hosts to keep RAM tiny).
	if host != "" && !isPrivateOrIPLiteral(host) {
		hb, exists := l.hostBuckets[host]
		if exists || len(l.hostBuckets) < 32 || SharedSNICloneProfiler().IsTracked(host) {
			if !exists {
				hb = l.bucketLocked(l.hostBuckets, host, 256)
			}
			if newFlow {
				hb.totalFlows++
			}
			for i, sz := range sizes {
				g := -1.0
				if i == 0 {
					g = gapMs
				}
				hb.push(liveSample{dirFlow: dirFlow, size: sz, gapMs: g}, 256)
			}
			hFirst := !hb.registered && hb.count >= l.hostMinSamp
			hUpdate := hb.registered && hb.framesSinceSynth >= l.minDelta && now.Sub(hb.lastSynth) >= l.minInterval
			if (hFirst || hUpdate) && SharedSNICloneProfiler().IsTracked(host) {
				samps := hb.orderedSamples()
				name := sniMimicName(host)
				desc := fmt.Sprintf("Live passive clone of %s (%d frames, %d flows)", host, hb.totalFrames, hb.totalFlows)
				if spec, p50, gap50, ok := SynthesizeMimicFromSamples(name, desc, samps); ok {
					hb.lastSynth = now
					hb.framesSinceSynth = 0
					hb.registered = true
					hostSpec = &spec
					hostP50 = p50
					hostGap = gap50
					hostSamples = int(hb.totalFrames)
				}
			}
		}
	}
	l.mu.Unlock()

	if catSpec != nil && l.registry != nil {
		l.registry.Register(*catSpec)
	}
	if hostSpec != nil {
		SharedSNICloneProfiler().UpdateFromPassive(host, *hostSpec, hostSamples, hostP50, hostGap)
	}
}

// HostSamples returns any passively captured samples for a specific domain host
// so SNICloneProfiler can reuse them immediately without waiting for a probe.
func (l *LiveMimicLearner) HostSamples(host string) ([]pcapSample, int64, int64) {
	host = normalizeDomain(host)
	l.mu.Lock()
	defer l.mu.Unlock()
	hb, ok := l.hostBuckets[host]
	if !ok || hb.count == 0 {
		return nil, 0, 0
	}
	return hb.orderedSamples(), hb.totalFrames, hb.totalFlows
}

// Stats returns live learning progress across all observed traffic categories.
func (l *LiveMimicLearner) Stats() []LiveMimicCategoryStats {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]LiveMimicCategoryStats, 0, len(l.buckets))
	for cat, b := range l.buckets {
		var upd int64
		if !b.lastSynth.IsZero() {
			upd = b.lastSynth.Unix()
		}
		out = append(out, LiveMimicCategoryStats{
			Category:    cat,
			TotalFrames: b.totalFrames,
			TotalFlows:  b.totalFlows,
			SampleCount: b.count,
			TopHosts:    b.topHosts(5),
			LastUpdated: upd,
			Registered:  b.registered,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Category < out[j].Category })
	return out
}

// WrapLiveMimicConn attaches a zero-content-inspection passive traffic profiler
// to a proxied client TCP connection. It preserves NetConn() unwrapping so
// zero-copy TCP splice (buf.RawTCP) keeps working transparently.
func WrapLiveMimicConn(conn net.Conn, targetHost string, targetPort uint16) net.Conn {
	return SharedLiveMimicLearner().WrapConn(conn, targetHost, targetPort)
}

func (l *LiveMimicLearner) WrapConn(conn net.Conn, targetHost string, targetPort uint16) net.Conn {
	if conn == nil {
		return nil
	}
	host := normalizeDomain(targetHost)
	cat := ClassifyLiveMimicHost(host, targetPort)
	// Skip non-HTTP/HTTPS raw IP traffic unless port 443/8443 (where ClientHello SNI can identify it).
	if cat == "" && targetPort != 443 && targetPort != 8443 {
		return conn
	}
	flowID := l.nextFlowID.Add(1)
	lc := &liveMimicConn{
		Conn:    conn,
		learner: l,
		port:    targetPort,
		flowID:  flowID,
	}
	if cat != "" {
		lc.meta.Store(&liveConnMeta{host: host, cat: cat})
	}
	return lc
}

type liveConnMeta struct {
	host string
	cat  string
}

type liveMimicConn struct {
	net.Conn
	learner     *LiveMimicLearner
	port        uint16
	flowID      uint64
	meta        atomic.Pointer[liveConnMeta]
	sniffed     atomic.Bool
	flowCounted atomic.Bool
	lastReadNs  atomic.Int64
	lastWriteNs atomic.Int64
}

// NetConn exposes the underlying net.Conn so buf.RawTCP can unwrap *net.TCPConn.
func (c *liveMimicConn) NetConn() net.Conn {
	return c.Conn
}

func (c *liveMimicConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		buf := p[:n]
		if !c.sniffed.Swap(true) && c.meta.Load() == nil {
			if sni := extractSNIFromTLS(buf); sni != "" {
				if cat := ClassifyLiveMimicHost(sni, c.port); cat != "" {
					c.meta.Store(&liveConnMeta{host: sni, cat: cat})
				}
			}
		}
		if m := c.meta.Load(); m != nil {
			c.record(m, c.flowID*2, &c.lastReadNs, buf)
		}
	}
	return n, err
}

func (c *liveMimicConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		if m := c.meta.Load(); m != nil {
			c.record(m, c.flowID*2+1, &c.lastWriteNs, p[:n])
		}
	}
	return n, err
}

func (c *liveMimicConn) record(m *liveConnMeta, dirFlow uint64, lastNs *atomic.Int64, data []byte) {
	sizes := extractTLSDataSizes(data)
	if len(sizes) == 0 {
		return
	}
	now := time.Now().UnixNano()
	prev := lastNs.Swap(now)
	gapMs := -1.0
	if prev > 0 && now > prev {
		g := float64(now-prev) / 1e6
		if g >= 0.05 && g <= 500.0 {
			gapMs = g
		}
	}
	newFlow := !c.flowCounted.Swap(true)
	c.learner.Observe(m.cat, m.host, dirFlow, sizes, gapMs, newFlow)
}
