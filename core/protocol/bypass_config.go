package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/nekoskin/whispera/core/asn_bypass"
	"github.com/nekoskin/whispera/core/protocol/fingerprint"
)

// HelloProgramSpec describes a composable, wire-executable ClientHello bypass
// program synthesized by the cognitive Thinker.
type HelloProgramSpec struct {
	Ident           int      `json:"ident"`
	SplitMode       int      `json:"split_mode"` // asn_bypass.SplitMode*
	SplitPos        int      `json:"split_pos"`  // asn_bypass.SplitPos*
	Records         int      `json:"records"`
	PauseMs         int      `json:"pause_ms"`
	CutPoints       []int    `json:"cut_points,omitempty"`        // asn_bypass.Cut*
	PauseScheduleMs []int    `json:"pause_schedule_ms,omitempty"` // per-cut pauses
	FirstChunkBytes int      `json:"first_chunk_bytes,omitempty"` // for TinyFirst / MultiCut
	TCPPerChunk     bool     `json:"tcp_per_chunk,omitempty"`     // pure TCP multi-cut
	Scramble        int      `json:"scramble,omitempty"`          // 0..3 ClientHello ext layout
	PhantomTTL      int      `json:"phantom_ttl,omitempty"`       // decoy packet TTL (0=off)
	DropPQ          bool     `json:"drop_pq,omitempty"`
	DropECH         bool     `json:"drop_ech,omitempty"`
	PadToMSS        bool     `json:"pad_to_mss,omitempty"`
	PadTarget       int      `json:"pad_target,omitempty"` // exact target size (e.g. 1560)
	ALPN            []string `json:"alpn,omitempty"`       // optional ALPN override
	SplitJitter     int                   `json:"split_jitter,omitempty"` // ±bytes per-dial cut jitter
	PauseJitter     int                   `json:"pause_jitter,omitempty"` // ±ms per-dial pause jitter
	PadJitter       int                   `json:"pad_jitter,omitempty"`   // ±bytes per-dial ClientHello pad jitter
	VM              *asn_bypass.VMProgram `json:"vm,omitempty"`           // optional autonomous BypassVM bytecode program
}

// PostHandshakeSpec controls live-flow evasion after TLS handshake completes.
type PostHandshakeSpec struct {
	Grammar        string            `json:"grammar,omitempty"` // tls_classic|http2_data|masked_tls|websocket
	Mimic          string            `json:"mimic,omitempty"`   // off|hls_video|webrtc_call|cloud_sync|ai_interaction|<custom>
	CustomMimic    *MimicProfileSpec `json:"custom_mimic,omitempty"`
	Mode           string            `json:"mode,omitempty"` // reuse|split|mux|prewarm
	DisableQUIC    bool              `json:"disable_quic,omitempty"`
	VolumeCapBytes int64             `json:"volume_cap_bytes,omitempty"`
	PadRecords     int               `json:"pad_records,omitempty"`
	PadMin         int               `json:"pad_min,omitempty"`
	PadMax         int               `json:"pad_max,omitempty"`
	ChunkMin       int               `json:"chunk_min,omitempty"`
	ChunkMax       int               `json:"chunk_max,omitempty"`
	FillerIdleMs   int               `json:"filler_idle_ms,omitempty"`
	OpeningFillMs  int               `json:"opening_fill_ms,omitempty"`
	OpeningSplit   int               `json:"opening_split,omitempty"`
	OpeningJitter  int               `json:"opening_jitter,omitempty"`
	JA4RotateProb  float64           `json:"ja4_rotate_prob,omitempty"`
}

// BypassRecipe is a full, self-contained bypass strategy synthesized, mutated,
// or discovered by the Thinker, executable directly on the wire and exportable
// as a portable client config overlay.
type BypassRecipe struct {
	ID         string            `json:"id"`
	Name       string            `json:"name"`
	Origin     string            `json:"origin"` // neural|thought|mutated|crossover|transferred|imported
	Hypothesis string            `json:"hypothesis,omitempty"`
	Hello      HelloProgramSpec  `json:"hello"`
	Post       PostHandshakeSpec `json:"post,omitempty"`
	Reasoning  string            `json:"reasoning,omitempty"`
	CreatedAt  int64             `json:"created_at,omitempty"`
}

// Key computes a deterministic structural fingerprint of the recipe's wire behavior
// so duplicates are deduplicated during Beam Search and episodic storage.
func (r BypassRecipe) Key() string {
	b, _ := json.Marshal(struct {
		H HelloProgramSpec  `json:"h"`
		P PostHandshakeSpec `json:"p"`
	}{r.Hello, r.Post})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:8])
}

// EnsureID populates ID and Name deterministically if empty.
func (r *BypassRecipe) EnsureID() {
	if r.ID == "" {
		r.ID = "rcp-" + r.Key()
	}
	if r.Name == "" {
		r.Name = r.Summary()
	}
	if r.CreatedAt == 0 {
		r.CreatedAt = time.Now().Unix()
	}
}

// ToGene projects the recipe's ClientHello parameters onto the compact Gene
// representation used by the neural scorer and GenePool.
func (r BypassRecipe) ToGene() Gene {
	recs := r.Hello.Records
	if recs < 1 {
		recs = 1
	}
	sm := r.Hello.SplitMode
	if sm < 0 {
		sm = 0
	}
	if sm > 2 {
		// Map extended wire programs onto the closest neural gene split family.
		sm = asn_bypass.SplitModeMixed
	}
	sp := r.Hello.SplitPos
	if sp < 0 || sp >= geneSplitPositions {
		sp = asn_bypass.SplitPosMidSNI
	}
	return Gene{
		Ident:      r.Hello.Ident,
		Records:    recs,
		PauseMs:    r.Hello.PauseMs,
		Scramble:   r.Hello.Scramble,
		PhantomTTL: r.Hello.PhantomTTL,
		SplitMode:  sm,
		SplitPos:   sp,
		DropPQ:     r.Hello.DropPQ,
		DropECH:    r.Hello.DropECH,
		PadToMSS:   r.Hello.PadToMSS || r.Hello.PadTarget >= 1460,
	}
}

// HelloShape converts the recipe into an executable asn_bypass.HelloShape.
func (r BypassRecipe) HelloShape() asn_bypass.HelloShape {
	return asn_bypass.HelloShape{
		SplitMode:        r.Hello.SplitMode,
		SplitPos:         r.Hello.SplitPos,
		Records:          r.Hello.Records,
		PauseMs:          r.Hello.PauseMs,
		CutPoints:        append([]int(nil), r.Hello.CutPoints...),
		PauseScheduleMs:  append([]int(nil), r.Hello.PauseScheduleMs...),
		FirstChunkBytes:  r.Hello.FirstChunkBytes,
		TCPPerChunk:      r.Hello.TCPPerChunk,
		SplitJitterBytes: r.Hello.SplitJitter,
		PauseJitterMs:    r.Hello.PauseJitter,
		VM:               r.Hello.VM.Clone(),
	}
}

// Summary produces a compact human-readable description of the bypass recipe.
func (r BypassRecipe) Summary() string {
	modeNames := [...]string{"rec", "tcp", "mix", "tiny", "mcut", "casc", "vm"}
	sm := "rec"
	if r.Hello.SplitMode >= 0 && r.Hello.SplitMode < len(modeNames) {
		sm = modeNames[r.Hello.SplitMode]
	}
	parts := []string{
		fmt.Sprintf("i%d", r.Hello.Ident),
	}
	if r.Hello.VM != nil {
		parts = append(parts, r.Hello.VM.Summary())
	} else {
		parts = append(parts, fmt.Sprintf("%s:r%d", sm, max(1, r.Hello.Records)))
	}
	if r.Hello.PauseMs > 0 {
		parts = append(parts, fmt.Sprintf("p%dms", r.Hello.PauseMs))
	}
	if len(r.Hello.CutPoints) > 0 {
		parts = append(parts, fmt.Sprintf("cuts=%d", len(r.Hello.CutPoints)))
	}
	if r.Hello.Scramble > 0 {
		parts = append(parts, fmt.Sprintf("scr%d", r.Hello.Scramble))
	}
	if r.Hello.PhantomTTL > 0 {
		parts = append(parts, fmt.Sprintf("ttl%d", r.Hello.PhantomTTL))
	}
	if r.Hello.DropPQ {
		parts = append(parts, "noPQ")
	}
	if r.Hello.DropECH {
		parts = append(parts, "noECH")
	}
	if r.Hello.PadToMSS || r.Hello.PadTarget > 0 {
		pt := r.Hello.PadTarget
		if pt <= 0 {
			pt = 1560
		}
		parts = append(parts, fmt.Sprintf("pad%d", pt))
	}
	if r.Post.Grammar != "" && r.Post.Grammar != "tls_classic" {
		parts = append(parts, "g:"+r.Post.Grammar)
	}
	if r.Post.Mimic != "" && r.Post.Mimic != "off" {
		parts = append(parts, "m:"+r.Post.Mimic)
	}
	if r.Post.DisableQUIC {
		parts = append(parts, "noQUIC")
	}
	return strings.Join(parts, "/")
}

// SynthesizedShapeOverlay matches config.ClientShapeProfile JSON fields so a
// discovered bypass config can be exported directly as a client config overlay.
type SynthesizedShapeOverlay struct {
	Name          string `json:"name,omitempty"`
	PadRecords    int    `json:"pad_records,omitempty"`
	PadMin        int    `json:"pad_min,omitempty"`
	PadMax        int    `json:"pad_max,omitempty"`
	FillerIdleMs  int    `json:"filler_idle_ms,omitempty"`
	ChunkMin      int    `json:"chunk_min,omitempty"`
	ChunkMax      int    `json:"chunk_max,omitempty"`
	OpeningFillMs int    `json:"opening_fill_ms,omitempty"`
}

// SynthesizedClientConfig is a portable, validated config document generated
// from a proven BypassRecipe.
type SynthesizedClientConfig struct {
	Version    int                      `json:"version"`
	Context    string                   `json:"context"`
	Generated  int64                    `json:"generated_unix"`
	Hypothesis string                   `json:"hypothesis"`
	Confidence float64                  `json:"confidence"`
	Survival   float64                  `json:"survival_ema"`
	Samples    int                      `json:"samples"`
	AvgLatMs   float64                  `json:"avg_latency_ms,omitempty"`
	DropECH    bool                     `json:"drop_ech,omitempty"`
	Recipe     BypassRecipe             `json:"recipe"`
	Shape      *SynthesizedShapeOverlay `json:"shape,omitempty"`
}

// ExportClientConfig converts a recipe and its observed telemetry into a
// portable SynthesizedClientConfig overlay.
func ExportClientConfig(ctx string, r BypassRecipe, hyp string, conf, survival float64, samples int, avgLatMs float64) SynthesizedClientConfig {
	r.EnsureID()
	cfg := SynthesizedClientConfig{
		Version:    1,
		Context:    ctx,
		Generated:  time.Now().Unix(),
		Hypothesis: hyp,
		Confidence: conf,
		Survival:   survival,
		Samples:    samples,
		AvgLatMs:   avgLatMs,
		DropECH:    r.Hello.DropECH,
		Recipe:     r,
	}
	if r.Post.PadRecords > 0 || r.Post.ChunkMin > 0 || r.Post.FillerIdleMs > 0 || r.Post.OpeningFillMs > 0 {
		cfg.Shape = &SynthesizedShapeOverlay{
			Name:          r.ID,
			PadRecords:    r.Post.PadRecords,
			PadMin:        r.Post.PadMin,
			PadMax:        r.Post.PadMax,
			FillerIdleMs:  r.Post.FillerIdleMs,
			ChunkMin:      r.Post.ChunkMin,
			ChunkMax:      r.Post.ChunkMax,
			OpeningFillMs: r.Post.OpeningFillMs,
		}
	}
	return cfg
}

// BypassConfigStore persists proven synthesized bypass configs on disk and
// allows safe lookup, import, and rollback if a newer config degrades.
type BypassConfigStore struct {
	mu      sync.Mutex
	path    string
	configs map[string]*SynthesizedClientConfig // context -> active proven config
	backup  map[string]*SynthesizedClientConfig // context -> previous proven config for rollback
	custom  []BypassRecipe                      // user/imported seed recipes
}

type bypassConfigDisk struct {
	Version int                                 `json:"v"`
	Updated int64                               `json:"updated"`
	Configs map[string]*SynthesizedClientConfig `json:"configs"`
	Custom  []BypassRecipe                      `json:"custom_recipes,omitempty"`
}

func NewBypassConfigStore(path string) *BypassConfigStore {
	s := &BypassConfigStore{
		path:    path,
		configs: map[string]*SynthesizedClientConfig{},
		backup:  map[string]*SynthesizedClientConfig{},
	}
	if path != "" {
		_ = s.Load(path)
	}
	return s
}

func (s *BypassConfigStore) SetPath(path string) {
	s.mu.Lock()
	s.path = path
	s.mu.Unlock()
	if path != "" {
		_ = s.Load(path)
	}
}

// ResetAll clears all active, backup, and custom synthesized configs in memory.
func (s *BypassConfigStore) ResetAll() {
	s.mu.Lock()
	s.configs = map[string]*SynthesizedClientConfig{}
	s.backup = map[string]*SynthesizedClientConfig{}
	s.custom = nil
	s.mu.Unlock()
}

func (s *BypassConfigStore) Load(path string) error {
	var disk bypassConfigDisk
	if err := ReadJSONWithBackup(path, &disk); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if disk.Configs != nil {
		s.configs = disk.Configs
	}
	if len(disk.Custom) > 0 {
		s.custom = disk.Custom
	}
	return nil
}

func (s *BypassConfigStore) Save() error {
	s.mu.Lock()
	path := s.path
	if path == "" {
		s.mu.Unlock()
		return nil
	}
	disk := bypassConfigDisk{
		Version: 1,
		Updated: time.Now().Unix(),
		Configs: s.configs,
		Custom:  s.custom,
	}
	data, err := json.MarshalIndent(disk, "", "  ")
	s.mu.Unlock()
	if err != nil {
		return err
	}
	return AtomicWriteFile(path, data, 0o600)
}

// Promote stores a newly proven config for ctx, keeping the previous one for rollback.
func (s *BypassConfigStore) Promote(cfg SynthesizedClientConfig) {
	s.mu.Lock()
	if prev, ok := s.configs[cfg.Context]; ok && prev != nil && prev.Recipe.Key() != cfg.Recipe.Key() {
		cp := *prev
		s.backup[cfg.Context] = &cp
	}
	cp := cfg
	s.configs[cfg.Context] = &cp
	// Cap stored contexts to 64 (evict oldest).
	if len(s.configs) > 64 {
		type kv struct {
			k string
			t int64
		}
		var all []kv
		for k, v := range s.configs {
			all = append(all, kv{k, v.Generated})
		}
		sort.Slice(all, func(i, j int) bool { return all[i].t < all[j].t })
		for i := 0; i < len(all)-64; i++ {
			delete(s.configs, all[i].k)
		}
	}
	s.mu.Unlock()
	_ = s.Save()
}

// Rollback reverts ctx to its previous proven config if one exists.
func (s *BypassConfigStore) Rollback(ctx string) (*SynthesizedClientConfig, bool) {
	s.mu.Lock()
	prev, ok := s.backup[ctx]
	if !ok || prev == nil {
		s.mu.Unlock()
		return nil, false
	}
	cp := *prev
	s.configs[ctx] = &cp
	delete(s.backup, ctx)
	s.mu.Unlock()
	_ = s.Save()
	return &cp, true
}

const bypassConfigTTL = 7 * 24 * time.Hour

// Active returns the currently active proven config for ctx, if any and not expired.
func (s *BypassConfigStore) Active(ctx string) (*SynthesizedClientConfig, bool) {
	s.mu.Lock()
	c, ok := s.configs[ctx]
	if !ok || c == nil {
		s.mu.Unlock()
		return nil, false
	}
	if c.Generated > 0 && time.Since(time.Unix(c.Generated, 0)) > bypassConfigTTL {
		delete(s.configs, ctx)
		s.mu.Unlock()
		_ = s.Save()
		return nil, false
	}
	cp := *c
	s.mu.Unlock()
	return &cp, true
}

// Evict removes the cached active config for ctx so the client can roll back
// to a clean standard profile before re-running evolution.
func (s *BypassConfigStore) Evict(ctx string) {
	s.mu.Lock()
	_, existed := s.configs[ctx]
	delete(s.configs, ctx)
	s.mu.Unlock()
	if existed {
		_ = s.Save()
	}
}

// ImportRecipe adds a custom/shared BypassRecipe into the thinker's candidate pool.
func (s *BypassConfigStore) ImportRecipe(r BypassRecipe) {
	r.EnsureID()
	if r.Origin == "" {
		r.Origin = "imported"
	}
	key := r.Key()
	s.mu.Lock()
	for i, existing := range s.custom {
		if existing.Key() == key {
			s.custom[i] = r
			s.mu.Unlock()
			_ = s.Save()
			return
		}
	}
	s.custom = append(s.custom, r)
	s.mu.Unlock()
	_ = s.Save()
}

// CustomRecipes returns a copy of imported/custom seed recipes.
func (s *BypassConfigStore) CustomRecipes() []BypassRecipe {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]BypassRecipe, len(s.custom))
	copy(out, s.custom)
	return out
}

// ExportAllJSON returns all synthesized configs serialized as pretty JSON.
func (s *BypassConfigStore) ExportAllJSON() ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return json.MarshalIndent(s.configs, "", "  ")
}

// ExplainDetailed produces a 100% factual, code-grounded breakdown of every
// real field of a BypassRecipe so neither VoiceLM nor an external LLM ever has
// to guess what short recipe codes mean.
func (r BypassRecipe) ExplainDetailed(lang VoiceLang) string {
	splitModeDesc := map[int]string{
		asn_bypass.SplitModeRecord:        "rec (0): TLS record split (ClientHello sliced into multiple TLS records)",
		asn_bypass.SplitModeTCP:           "tcp (1): TCP segment split (single TLS record sliced across TCP writes)",
		asn_bypass.SplitModeMixed:         "mix (2): Mixed TLS record + TCP segment split",
		asn_bypass.SplitModeTinyFirst:     "tiny (3): 1-2 byte first TLS record + mid-SNI cut",
		asn_bypass.SplitModeMultiCut:      "mcut (4): Multi-point symbolic cuts across ClientHello",
		asn_bypass.SplitModeRecordCascade: "casc (5): Alternating TLS record + mid-record TCP cascade",
	}
	splitPosDesc := map[int]string{
		asn_bypass.SplitPosAuto:     "auto (0)",
		asn_bypass.SplitPosMidSNI:   "mid_sni (1: middle of SNI hostname)",
		asn_bypass.SplitPosEarly:    "early (2: 2-8 bytes)",
		asn_bypass.SplitPosMSSCross: "mss_cross (3: across 1460B MSS)",
		asn_bypass.SplitPosLate:     "late (4: near end of ClientHello)",
	}
	scrambleDesc := map[int]string{
		0: "scr0 (off: original browser extension order)",
		1: "scr1 (move SNI extension to end of ClientHello, before Padding/PSK)",
		2: "scr2 (insert RFC-7685 padding BEFORE SNI to push SNI deeper)",
		3: "scr3 (Chrome-style randomized extension permutation, keeping PSK last)",
	}
	cutNames := map[int]string{
		asn_bypass.CutHeader:    "header",
		asn_bypass.CutBeforeSNI: "before_sni",
		asn_bypass.CutSNIFirst:  "sni_first_byte",
		asn_bypass.CutMidSNI:    "mid_sni",
		asn_bypass.CutAfterSNI:  "after_sni",
		asn_bypass.CutMSS:       "mss_1440",
		asn_bypass.CutTail:      "tail",
	}

	helloID := fingerprint.PresetAt(r.Hello.Ident)
	presetName := helloID.Str()
	sm := splitModeDesc[r.Hello.SplitMode]
	if sm == "" {
		sm = fmt.Sprintf("mode=%d", r.Hello.SplitMode)
	}
	sp := splitPosDesc[r.Hello.SplitPos]
	if sp == "" {
		sp = fmt.Sprintf("pos=%d", r.Hello.SplitPos)
	}
	sc := scrambleDesc[r.Hello.Scramble]
	if sc == "" {
		sc = fmt.Sprintf("scr%d", r.Hello.Scramble)
	}
	var cuts []string
	for _, c := range r.Hello.CutPoints {
		if n, ok := cutNames[c]; ok {
			cuts = append(cuts, n)
		}
	}
	grammar := r.Post.Grammar
	if grammar == "" {
		grammar = "tls_classic"
	}
	mimic := r.Post.Mimic
	if mimic == "" {
		mimic = "off"
	}
	mode := r.Post.Mode
	if mode == "" {
		mode = "reuse"
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Recipe code: %s (id=%s, origin=%s)\n", r.Summary(), r.ID, r.Origin)
	fmt.Fprintf(&b, "- i%d (Ident): TLS browser fingerprint preset #%d (%s)\n", r.Hello.Ident, r.Hello.Ident, presetName)
	fmt.Fprintf(&b, "- SplitMode & Records: %s, records=%d, split_pos=%s\n", sm, max(1, r.Hello.Records), sp)
	fmt.Fprintf(&b, "- p%dms (PauseMs): %d ms pause between ClientHello chunks\n", r.Hello.PauseMs, r.Hello.PauseMs)
	if len(cuts) > 0 {
		fmt.Fprintf(&b, "- CutPoints: [%s] (tcp_per_chunk=%v)\n", strings.Join(cuts, ", "), r.Hello.TCPPerChunk)
	}
	fmt.Fprintf(&b, "- Scramble: %s\n", sc)
	fmt.Fprintf(&b, "- PhantomTTL: %d (0 = disabled; >0 = low-TTL decoy packet)\n", r.Hello.PhantomTTL)
	fmt.Fprintf(&b, "- TLS flags: DropPQ=%v, DropECH=%v, PadToMSS=%v, PadTarget=%d\n", r.Hello.DropPQ, r.Hello.DropECH, r.Hello.PadToMSS, r.Hello.PadTarget)
	fmt.Fprintf(&b, "- g:%s (WireGrammar): post-handshake wire framing (allowed: tls_classic, http2_data, masked_tls, websocket)\n", grammar)
	mimicDetail := "off"
	if mimic != "off" {
		if mm, custom := ResolveMimic(mimic, r.Post.CustomMimic); custom != nil {
			mimicDetail = custom.Summary()
		} else if spec, ok := BuiltinMimicSpec(mm); ok {
			mimicDetail = spec.Summary()
		} else {
			mimicDetail = mimic
		}
	}
	fmt.Fprintf(&b, "- m:%s (MimicMode): %s\n", mimic, mimicDetail)
	fmt.Fprintf(&b, "- Mode=%s, DisableQUIC=%v (noQUIC enforced on QUIC lane), VolumeCapBytes=%d, PadRecords=%d (%d..%dB), Chunk=%d..%dB\n",
		mode, r.Post.DisableQUIC, r.Post.VolumeCapBytes, r.Post.PadRecords, r.Post.PadMin, r.Post.PadMax, r.Post.ChunkMin, r.Post.ChunkMax)
	if r.Reasoning != "" {
		fmt.Fprintf(&b, "- Origin reasoning: %s\n", r.Reasoning)
	}
	return b.String()
}

// LatestCustomRecipe returns the most recently imported/advisor-synthesized recipe, if any.
func (s *BypassConfigStore) LatestCustomRecipe() (BypassRecipe, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.custom) == 0 {
		return BypassRecipe{}, false
	}
	return s.custom[len(s.custom)-1], true
}
