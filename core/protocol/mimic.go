package protocol

import (
	"encoding/json"
	"fmt"
	"hash/fnv"
	mrand "math/rand"
	"strings"
	"sync"
	"time"
)

type MimicMode uint8

const (
	MimicOff MimicMode = iota
	MimicHLSStreaming
	MimicWebRTC
	MimicCloudSync
	MimicAIInteraction
	MimicCustom
	mimicModeCount
)

var mimicModeNames = [mimicModeCount]string{
	"off", "hls_video", "webrtc_call", "cloud_sync", "ai_interaction", "custom",
}

func (m MimicMode) String() string {
	if m >= mimicModeCount {
		return mimicModeNames[MimicOff]
	}
	return mimicModeNames[m]
}

func (m MimicMode) Valid() bool { return m < mimicModeCount }

func ParseMimicMode(s string) (MimicMode, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	for m := MimicMode(0); m < mimicModeCount; m++ {
		if mimicModeNames[m] == s {
			return m, true
		}
	}
	return MimicOff, false
}

// MimicProfileSpec defines real, wire-executable framing sizes and pacing for
// any custom or AI-invented behavioral mimicry profile (e.g. ai_interaction,
// social_feed, git_push, game_telemetry). Every field directly drives
// mimicState.plan() on outgoing FramedConn writes.
type MimicProfileSpec struct {
	Name            string `json:"name"`
	Description     string `json:"description,omitempty"`
	Phase0Min       int    `json:"phase0_min"`        // primary chunk size min (bytes)
	Phase0Max       int    `json:"phase0_max"`        // primary chunk size max (bytes)
	Phase0BurstMin  int    `json:"phase0_burst_min"`  // chunks per phase-0 burst
	Phase0BurstMax  int    `json:"phase0_burst_max"`
	Phase0PaceMinMs int    `json:"phase0_pace_min_ms"` // inter-chunk pace in phase 0 (ms)
	Phase0PaceMaxMs int    `json:"phase0_pace_max_ms"`
	Phase1Min       int    `json:"phase1_min"`        // secondary chunk size min (bytes)
	Phase1Max       int    `json:"phase1_max"`        // secondary chunk size max (bytes)
	Phase1BurstMin  int    `json:"phase1_burst_min"`  // chunks per phase-1 burst
	Phase1BurstMax  int    `json:"phase1_burst_max"`
	Phase1PaceMinMs int    `json:"phase1_pace_min_ms"` // inter-chunk pace in phase 1 (ms)
	Phase1PaceMaxMs int    `json:"phase1_pace_max_ms"`
	MaxPad          int    `json:"max_pad"` // max padding bytes per frame
}

// Sanitize clamps every field of a MimicProfileSpec into safe, valid wire bounds.
func (p *MimicProfileSpec) Sanitize() {
	p.Name = sanitizeMimicName(p.Name)
	p.Phase0Min = clampInt(p.Phase0Min, 64, framedMaxData)
	p.Phase0Max = clampInt(p.Phase0Max, p.Phase0Min, framedMaxData)
	p.Phase0BurstMin = clampInt(p.Phase0BurstMin, 1, 20)
	p.Phase0BurstMax = clampInt(p.Phase0BurstMax, p.Phase0BurstMin, 24)
	p.Phase0PaceMinMs = clampInt(p.Phase0PaceMinMs, 0, 25)
	p.Phase0PaceMaxMs = clampInt(p.Phase0PaceMaxMs, p.Phase0PaceMinMs, 35)

	p.Phase1Min = clampInt(p.Phase1Min, 64, framedMaxData)
	p.Phase1Max = clampInt(p.Phase1Max, p.Phase1Min, framedMaxData)
	p.Phase1BurstMin = clampInt(p.Phase1BurstMin, 1, 20)
	p.Phase1BurstMax = clampInt(p.Phase1BurstMax, p.Phase1BurstMin, 24)
	p.Phase1PaceMinMs = clampInt(p.Phase1PaceMinMs, 0, 25)
	p.Phase1PaceMaxMs = clampInt(p.Phase1PaceMaxMs, p.Phase1PaceMinMs, 35)

	p.MaxPad = clampInt(p.MaxPad, 64, 1024)
}

func (p MimicProfileSpec) Summary() string {
	return fmt.Sprintf("%s (phase0=%d..%dB x%d..%d pace=%d..%dms, phase1=%d..%dB x%d..%d pace=%d..%dms, maxPad=%dB)",
		p.Name, p.Phase0Min, p.Phase0Max, p.Phase0BurstMin, p.Phase0BurstMax, p.Phase0PaceMinMs, p.Phase0PaceMaxMs,
		p.Phase1Min, p.Phase1Max, p.Phase1BurstMin, p.Phase1BurstMax, p.Phase1PaceMinMs, p.Phase1PaceMaxMs, p.MaxPad)
}

func sanitizeMimicName(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	name = strings.TrimPrefix(name, "m:")
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	out := b.String()
	if out == "" {
		return "custom_stream"
	}
	if len(out) > 32 {
		out = out[:32]
	}
	return out
}

// BuiltinMimicSpec returns the concrete wire parameters of built-in mimic modes.
func BuiltinMimicSpec(m MimicMode) (MimicProfileSpec, bool) {
	switch m {
	case MimicHLSStreaming:
		return MimicProfileSpec{
			Name: "hls_video", Description: "HLS video segment download bursts + small playlist acks",
			Phase0Min: 4096, Phase0Max: 12288, Phase0BurstMin: 4, Phase0BurstMax: 10,
			Phase1Min: 96, Phase1Max: 320, Phase1BurstMin: 1, Phase1BurstMax: 1, Phase1PaceMinMs: 1, Phase1PaceMaxMs: 5,
			MaxPad: 512,
		}, true
	case MimicWebRTC:
		return MimicProfileSpec{
			Name: "webrtc_call", Description: "WebRTC RTP-like small paced media packets + periodic keyframes",
			Phase0Min: 140, Phase0Max: 420, Phase0BurstMin: 5, Phase0BurstMax: 12, Phase0PaceMinMs: 1, Phase0PaceMaxMs: 3,
			Phase1Min: 900, Phase1Max: 1360, Phase1BurstMin: 1, Phase1BurstMax: 2,
			MaxPad: 256,
		}, true
	case MimicCloudSync:
		return MimicProfileSpec{
			Name: "cloud_sync", Description: "Cloud object sync bursts + small metadata checkpoints",
			Phase0Min: 3500, Phase0Max: 11500, Phase0BurstMin: 2, Phase0BurstMax: 6,
			Phase1Min: 64, Phase1Max: 240, Phase1BurstMin: 1, Phase1BurstMax: 2,
			MaxPad: 512,
		}, true
	case MimicAIInteraction:
		return MimicProfileSpec{
			Name: "ai_interaction", Description: "LLM HTTPS/SSE token streaming: prompt/chunk burst + paced small SSE token deltas",
			Phase0Min: 96, Phase0Max: 280, Phase0BurstMin: 6, Phase0BurstMax: 14, Phase0PaceMinMs: 2, Phase0PaceMaxMs: 6,
			Phase1Min: 480, Phase1Max: 1420, Phase1BurstMin: 1, Phase1BurstMax: 2, Phase1PaceMinMs: 6, Phase1PaceMaxMs: 15,
			MaxPad: 256,
		}, true
	default:
		return MimicProfileSpec{}, false
	}
}

// MimicRegistry stores custom and AI-invented MimicProfileSpecs persisted in
// %APPDATA%\whispera\mimics.json so any newly invented mimic profile executes
// genuinely on the wire across restarts.
type MimicRegistry struct {
	mu       sync.RWMutex
	path     string
	profiles map[string]MimicProfileSpec
}

var (
	sharedMimicRegOnce sync.Once
	sharedMimicRegInst *MimicRegistry
)

func SharedMimicRegistry() *MimicRegistry {
	sharedMimicRegOnce.Do(func() {
		sharedMimicRegInst = NewMimicRegistry("")
	})
	return sharedMimicRegInst
}

func NewMimicRegistry(path string) *MimicRegistry {
	r := &MimicRegistry{
		path:     path,
		profiles: map[string]MimicProfileSpec{},
	}
	if path != "" {
		_ = r.Load(path)
	}
	return r
}

func (r *MimicRegistry) SetPath(path string) {
	r.mu.Lock()
	r.path = path
	r.mu.Unlock()
	if path != "" {
		_ = r.Load(path)
	}
}

func (r *MimicRegistry) Load(path string) error {
	var list []MimicProfileSpec
	if err := ReadJSONWithBackup(path, &list); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range list {
		p.Sanitize()
		r.profiles[p.Name] = p
	}
	return nil
}

func (r *MimicRegistry) Save() error {
	r.mu.RLock()
	path := r.path
	if path == "" {
		r.mu.RUnlock()
		return nil
	}
	list := make([]MimicProfileSpec, 0, len(r.profiles))
	for _, p := range r.profiles {
		list = append(list, p)
	}
	r.mu.RUnlock()
	data, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return AtomicWriteFile(path, data, 0o600)
}

func (r *MimicRegistry) Register(spec MimicProfileSpec) MimicProfileSpec {
	spec.Sanitize()
	r.mu.Lock()
	r.profiles[spec.Name] = spec
	r.mu.Unlock()
	_ = r.Save()
	return spec
}

func (r *MimicRegistry) Get(name string) (MimicProfileSpec, bool) {
	name = sanitizeMimicName(name)
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.profiles[name]
	return p, ok
}

func (r *MimicRegistry) All() []MimicProfileSpec {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]MimicProfileSpec, 0, len(r.profiles))
	for _, p := range r.profiles {
		out = append(out, p)
	}
	return out
}

// ResolveMimic resolves a mimic name into a concrete (MimicMode, *MimicProfileSpec).
// Built-in modes resolve directly; registered custom profiles return MimicCustom+spec;
// any novel non-empty name is deterministically synthesized into a real parametric
// wire profile and registered so there are never fake/no-op mimic names.
func ResolveMimic(name string, inline *MimicProfileSpec) (MimicMode, *MimicProfileSpec) {
	clean := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(name, "m:")))
	if clean == "" || clean == "off" {
		return MimicOff, nil
	}
	if m, ok := ParseMimicMode(clean); ok && m != MimicCustom {
		return m, nil
	}
	reg := SharedMimicRegistry()
	if inline != nil && (inline.Phase0Max > 0 || inline.Phase1Max > 0) {
		cp := *inline
		if cp.Name == "" {
			cp.Name = clean
		}
		saved := reg.Register(cp)
		return MimicCustom, &saved
	}
	if existing, ok := reg.Get(clean); ok {
		return MimicCustom, &existing
	}
	// Synthesize a deterministic, realistic parametric wire profile for the novel name.
	h := fnv.New32a()
	_, _ = h.Write([]byte(clean))
	seed := int64(h.Sum32())
	rng := mrand.New(mrand.NewSource(seed))
	p0Min := 160 + rng.Intn(480)
	p0Max := p0Min + 240 + rng.Intn(1800)
	p1Min := 1200 + rng.Intn(3000)
	p1Max := p1Min + 1200 + rng.Intn(5000)
	spec := MimicProfileSpec{
		Name:            clean,
		Description:     "Auto-synthesized wire mimicry profile for " + clean,
		Phase0Min:       p0Min,
		Phase0Max:       p0Max,
		Phase0BurstMin:  2 + rng.Intn(4),
		Phase0BurstMax:  6 + rng.Intn(6),
		Phase0PaceMinMs: 1,
		Phase0PaceMaxMs: 3 + rng.Intn(6),
		Phase1Min:       p1Min,
		Phase1Max:       p1Max,
		Phase1BurstMin:  1,
		Phase1BurstMax:  2 + rng.Intn(3),
		Phase1PaceMinMs: 0,
		Phase1PaceMaxMs: 2 + rng.Intn(4),
		MaxPad:          256 + rng.Intn(384),
	}
	saved := reg.Register(spec)
	return MimicCustom, &saved
}

func MimicForDiagnosis(c CensorClass, camo CamoProfile) MimicMode {
	if !camo.Active() && c == CensorNone {
		return MimicOff
	}
	switch c {
	case CensorVoiceTiming:
		return MimicWebRTC
	case CensorFingerprint:
		return MimicCloudSync
	case CensorVolumeCap, CensorBurstFreeze:
		return MimicHLSStreaming
	default:
		if camo.RecordCap > 0 || camo.PadRatio > 0 {
			return MimicCloudSync
		}
		return MimicOff
	}
}

type mimicState struct {
	mode      MimicMode
	custom    *MimicProfileSpec
	burstLeft int
	phase     uint8
	rng       *mrand.Rand
}

func (s *mimicState) setMode(m MimicMode) {
	s.setProfile(m, nil)
}

func (s *mimicState) setProfile(m MimicMode, custom *MimicProfileSpec) {
	s.mode = m
	if custom != nil {
		cp := *custom
		cp.Sanitize()
		s.custom = &cp
		if s.mode == MimicOff {
			s.mode = MimicCustom
		}
	} else {
		s.custom = nil
	}
	s.burstLeft = 0
	s.phase = 0
	if s.mode != MimicOff && s.rng == nil {
		s.rng = mrand.New(mrand.NewSource(time.Now().UnixNano()))
	}
}

func (s *mimicState) randRange(lo, hi int) int {
	if hi <= lo {
		return lo
	}
	return lo + s.rng.Intn(hi-lo+1)
}

func (s *mimicState) planSpec(spec MimicProfileSpec, left int) (dataLen, padLen int, pace time.Duration) {
	if s.burstLeft <= 0 {
		if s.phase == 0 {
			s.phase = 1
			s.burstLeft = s.randRange(spec.Phase1BurstMin, spec.Phase1BurstMax)
		} else {
			s.phase = 0
			s.burstLeft = s.randRange(spec.Phase0BurstMin, spec.Phase0BurstMax)
		}
	}
	s.burstLeft--
	var target int
	if s.phase == 0 {
		target = s.randRange(spec.Phase0Min, spec.Phase0Max)
		if spec.Phase0PaceMaxMs > 0 {
			pace = time.Duration(s.randRange(spec.Phase0PaceMinMs, spec.Phase0PaceMaxMs)) * time.Millisecond
		}
	} else {
		target = s.randRange(spec.Phase1Min, spec.Phase1Max)
		if spec.Phase1PaceMaxMs > 0 {
			pace = time.Duration(s.randRange(spec.Phase1PaceMinMs, spec.Phase1PaceMaxMs)) * time.Millisecond
		}
	}
	if target > framedMaxData {
		target = framedMaxData
	}
	if target >= left {
		pad := target - left
		maxPad := spec.MaxPad
		if maxPad <= 0 {
			maxPad = 512
		}
		if pad > maxPad {
			pad = s.randRange(24, max(32, maxPad/2))
		}
		if left+pad > framedMaxData {
			pad = framedMaxData - left
		}
		return left, pad, pace
	}
	return target, 0, pace
}

func (s *mimicState) plan(left int) (dataLen, padLen int, pace time.Duration) {
	if s.mode == MimicOff || left <= 0 {
		return 0, 0, 0
	}
	if s.rng == nil {
		s.rng = mrand.New(mrand.NewSource(time.Now().UnixNano()))
	}
	if s.mode == MimicCustom && s.custom != nil {
		return s.planSpec(*s.custom, left)
	}
	if s.mode == MimicAIInteraction {
		if spec, ok := BuiltinMimicSpec(MimicAIInteraction); ok {
			return s.planSpec(spec, left)
		}
	}
	var target int
	switch s.mode {
	case MimicHLSStreaming:
		if s.burstLeft <= 0 {
			if s.phase == 0 {
				s.phase = 1
				s.burstLeft = 1
			} else {
				s.phase = 0
				s.burstLeft = s.randRange(4, 10)
			}
		}
		s.burstLeft--
		if s.phase == 0 {
			if s.rng.Intn(3) == 0 {
				target = s.randRange(1320, 1460)
			} else {
				target = s.randRange(4096, 12288)
			}
		} else {
			target = s.randRange(96, 320)
			pace = time.Duration(s.randRange(1, 5)) * time.Millisecond
		}

	case MimicWebRTC:
		if s.burstLeft <= 0 {
			if s.phase == 0 {
				s.phase = 1
				s.burstLeft = s.randRange(1, 2)
			} else {
				s.phase = 0
				s.burstLeft = s.randRange(5, 12)
			}
		}
		s.burstLeft--
		if s.phase == 0 {
			target = s.randRange(140, 420)
			if left <= target {
				pace = time.Duration(s.randRange(1, 3)) * time.Millisecond
			}
		} else {
			target = s.randRange(900, 1360)
		}

	case MimicCloudSync:
		if s.burstLeft <= 0 {
			if s.rng.Intn(4) == 0 {
				s.phase = 1
				s.burstLeft = s.randRange(1, 2)
			} else {
				s.phase = 0
				s.burstLeft = s.randRange(2, 6)
			}
		}
		s.burstLeft--
		if s.phase == 1 {
			target = s.randRange(64, 240)
		} else {
			target = s.randRange(3500, 11500)
		}
	default:
		return 0, 0, 0
	}

	if target > framedMaxData {
		target = framedMaxData
	}
	if target >= left {
		pad := target - left
		if pad > 1024 {
			pad = s.randRange(32, 256)
		}
		if left+pad > framedMaxData {
			pad = framedMaxData - left
		}
		return left, pad, pace
	}
	return target, 0, pace
}
