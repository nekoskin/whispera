package protocol

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"sync"
	"time"
)

const (
	ProtoSwarmSync byte = 0xF1
	ProtoOTAFetch  byte = 0xF2

	swarmMaxFrameBytes = 64 << 10
	swarmMaxArmDeltas  = 16
	swarmClipVal       = 1.5
	swarmBlendAlpha    = 0.15
	swarmEntryTTL      = 6 * time.Hour
	swarmMaxBuckets    = 512
	swarmMaxContrib    = 32
	swarmClientMinGap  = 15 * time.Second
)

func PassportBucket(p NetPassport) string {
	if p.empty() {
		return ""
	}
	v := "v4"
	if p.IPv6 {
		v = "v6"
	}
	m := "fix"
	if p.Mobile {
		m = "mob"
	}
	ttlB := p.ServerTTL / 4
	mssB := p.MSS / 64
	rttB := 0
	ms := p.BaseRTT.Milliseconds()
	switch {
	case ms >= 150:
		rttB = 3
	case ms >= 60:
		rttB = 2
	case ms >= 20:
		rttB = 1
	}
	return fmt.Sprintf("%s/%s/t%d/m%d/r%d", v, m, ttlB, mssB, rttB)
}

type SwarmArmDelta struct {
	Arm  int     `json:"a"`
	Bias float64 `json:"b"`
}

type SwarmReport struct {
	FrozenHash string                        `json:"fh"`
	Bucket     string                        `json:"bk"`
	QBias      [polEmbd]float64              `json:"qb,omitempty"`
	GeneBias   [polEmbd]float64              `json:"gb,omitempty"`
	LoRAA      [polLoRARank][polEmbd]float64 `json:"la,omitempty"`
	LoRAB      [polEmbd][polLoRARank]float64 `json:"lb,omitempty"`
	HasLoRA    bool                          `json:"hl,omitempty"`
	ArmDeltas  []SwarmArmDelta               `json:"ad,omitempty"`
	BestGene   string                        `json:"bg,omitempty"`
	Diag       CensorClass                   `json:"dg,omitempty"`
	Steps      int                           `json:"st,omitempty"`
	OTAVersion uint32                        `json:"ov,omitempty"`
}

type SwarmAntibody struct {
	Bucket       string                        `json:"bk"`
	QBias        [polEmbd]float64              `json:"qb,omitempty"`
	GeneBias     [polEmbd]float64              `json:"gb,omitempty"`
	LoRAA        [polLoRARank][polEmbd]float64 `json:"la,omitempty"`
	LoRAB        [polEmbd][polLoRARank]float64 `json:"lb,omitempty"`
	HasLoRA      bool                          `json:"hl,omitempty"`
	ArmDeltas    []SwarmArmDelta               `json:"ad,omitempty"`
	BestGene     string                        `json:"bg,omitempty"`
	Diag         CensorClass                   `json:"dg,omitempty"`
	Contributors int                           `json:"cn"`
	UpdatedUnix  int64                         `json:"up"`
}

type SwarmReply struct {
	SupportsGrammar bool           `json:"sg"`
	OTAVersion      uint32         `json:"ov,omitempty"`
	Antibody        *SwarmAntibody `json:"ab,omitempty"`
}

type swarmContrib struct {
	qBias     [polEmbd]float64
	geneBias  [polEmbd]float64
	loraA     [polLoRARank][polEmbd]float64
	loraB     [polEmbd][polLoRARank]float64
	hasLoRA   bool
	armBias   map[int]float64
	updatedAt int64
}

type swarmBucketState struct {
	frozenHash string
	contribs   map[string]swarmContrib
	geneVotes  map[string]float64
	diagVotes  [polDiagClasses]float64
	clients    map[string]int64
	updatedAt  time.Time
}

type SwarmHub struct {
	mu      sync.Mutex
	buckets map[string]*swarmBucketState
	now     func() time.Time
}

func NewSwarmHub() *SwarmHub {
	return &SwarmHub{
		buckets: map[string]*swarmBucketState{},
		now:     time.Now,
	}
}

func clipSwarm(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) {
		return 0
	}
	if v > swarmClipVal {
		return swarmClipVal
	}
	if v < -swarmClipVal {
		return -swarmClipVal
	}
	return v
}

func (h *SwarmHub) Ingest(clientID string, r SwarmReport) *SwarmAntibody {
	if r.FrozenHash == "" || r.Bucket == "" {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	h.pruneLocked(now)

	key := r.FrozenHash + "|" + r.Bucket
	st := h.buckets[key]
	if st == nil {
		if len(h.buckets) >= swarmMaxBuckets {
			h.evictOldestLocked()
		}
		st = &swarmBucketState{
			frozenHash: r.FrozenHash,
			contribs:   map[string]swarmContrib{},
			geneVotes:  map[string]float64{},
			clients:    map[string]int64{},
			updatedAt:  now,
		}
		h.buckets[key] = st
	}

	if r.Steps >= 2 && clientID != "" {
		lastUnix := st.clients[clientID]
		if lastUnix == 0 || now.Unix()-lastUnix >= int64(swarmClientMinGap.Seconds()) {
			c := swarmContrib{
				hasLoRA:   r.HasLoRA,
				armBias:   map[int]float64{},
				updatedAt: now.Unix(),
			}
			for j := 0; j < polEmbd; j++ {
				c.qBias[j] = clipSwarm(r.QBias[j])
				c.geneBias[j] = clipSwarm(r.GeneBias[j])
				if r.HasLoRA {
					for rank := 0; rank < polLoRARank; rank++ {
						c.loraB[j][rank] = clipSwarm(r.LoRAB[j][rank])
					}
				}
			}
			if r.HasLoRA {
				for rank := 0; rank < polLoRARank; rank++ {
					for k := 0; k < polEmbd; k++ {
						c.loraA[rank][k] = clipSwarm(r.LoRAA[rank][k])
					}
				}
			}
			limit := len(r.ArmDeltas)
			if limit > swarmMaxArmDeltas {
				limit = swarmMaxArmDeltas
			}
			for i := 0; i < limit; i++ {
				d := r.ArmDeltas[i]
				if d.Arm < 0 || d.Arm >= polArms {
					continue
				}
				c.armBias[d.Arm] = clipSwarm(d.Bias)
			}
			if len(st.contribs) >= swarmMaxContrib {
				if _, exists := st.contribs[clientID]; !exists {
					st.evictOldestContrib()
				}
			}
			st.contribs[clientID] = c
			if r.BestGene != "" {
				if g, ok := ParseGene(r.BestGene); ok {
					st.geneVotes[g.String()] += 1.0
				}
			}
			if r.Diag > CensorNone && r.Diag < polDiagClasses {
				st.diagVotes[r.Diag] += 1.0
			}
			st.clients[clientID] = now.Unix()
			st.updatedAt = now
		}
	}

	if len(st.clients) == 0 {
		return nil
	}
	return st.antibody(r.Bucket)
}

func (st *swarmBucketState) evictOldestContrib() {
	oldestID := ""
	var oldest int64
	for id, c := range st.contribs {
		if oldestID == "" || c.updatedAt < oldest {
			oldestID = id
			oldest = c.updatedAt
		}
	}
	if oldestID != "" {
		delete(st.contribs, oldestID)
	}
}

// robustMean computes a Byzantine-resistant trimmed mean (dropping extremes when n >= 3).
func robustMean(vals []float64) float64 {
	n := len(vals)
	if n == 0 {
		return 0
	}
	if n == 1 {
		return vals[0]
	}
	sort.Float64s(vals)
	if n == 2 {
		return 0.5 * (vals[0] + vals[1])
	}
	trim := n / 4
	if trim < 1 {
		trim = 1
	}
	lo, hi := trim, n-trim
	if lo >= hi {
		return vals[n/2]
	}
	sum := 0.0
	for i := lo; i < hi; i++ {
		sum += vals[i]
	}
	return sum / float64(hi-lo)
}

func (st *swarmBucketState) antibody(bucket string) *SwarmAntibody {
	contribs := make([]swarmContrib, 0, len(st.contribs))
	loraContribs := make([]swarmContrib, 0, len(st.contribs))
	for _, c := range st.contribs {
		contribs = append(contribs, c)
		if c.hasLoRA {
			loraContribs = append(loraContribs, c)
		}
	}

	var qBias, geneBias [polEmbd]float64
	buf := make([]float64, 0, len(contribs))
	for j := 0; j < polEmbd; j++ {
		buf = buf[:0]
		for _, c := range contribs {
			buf = append(buf, c.qBias[j])
		}
		qBias[j] = robustMean(buf)

		buf = buf[:0]
		for _, c := range contribs {
			buf = append(buf, c.geneBias[j])
		}
		geneBias[j] = robustMean(buf)
	}

	var loraA [polLoRARank][polEmbd]float64
	var loraB [polEmbd][polLoRARank]float64
	hasLoRA := len(loraContribs) > 0
	if hasLoRA {
		lbuf := make([]float64, 0, len(loraContribs))
		for r := 0; r < polLoRARank; r++ {
			for k := 0; k < polEmbd; k++ {
				lbuf = lbuf[:0]
				for _, c := range loraContribs {
					lbuf = append(lbuf, c.loraA[r][k])
				}
				loraA[r][k] = robustMean(lbuf)
			}
		}
		for j := 0; j < polEmbd; j++ {
			for r := 0; r < polLoRARank; r++ {
				lbuf = lbuf[:0]
				for _, c := range loraContribs {
					lbuf = append(lbuf, c.loraB[j][r])
				}
				loraB[j][r] = robustMean(lbuf)
			}
		}
	}

	armVals := map[int][]float64{}
	for _, c := range contribs {
		for arm, b := range c.armBias {
			armVals[arm] = append(armVals[arm], b)
		}
	}
	deltas := make([]SwarmArmDelta, 0, len(armVals))
	for arm, vals := range armVals {
		b := robustMean(vals)
		if math.Abs(b) >= 0.02 {
			deltas = append(deltas, SwarmArmDelta{Arm: arm, Bias: b})
		}
	}
	sort.Slice(deltas, func(i, j int) bool {
		return math.Abs(deltas[i].Bias) > math.Abs(deltas[j].Bias)
	})
	if len(deltas) > swarmMaxArmDeltas {
		deltas = deltas[:swarmMaxArmDeltas]
	}
	bestGene := ""
	bestVotes := 0.0
	for g, v := range st.geneVotes {
		if v > bestVotes {
			bestVotes = v
			bestGene = g
		}
	}
	bestDiag := CensorNone
	bestDiagVotes := 0.0
	for c := CensorClass(1); c < polDiagClasses; c++ {
		if st.diagVotes[c] > bestDiagVotes {
			bestDiagVotes = st.diagVotes[c]
			bestDiag = c
		}
	}
	return &SwarmAntibody{
		Bucket:       bucket,
		QBias:        qBias,
		GeneBias:     geneBias,
		LoRAA:        loraA,
		LoRAB:        loraB,
		HasLoRA:      hasLoRA,
		ArmDeltas:    deltas,
		BestGene:     bestGene,
		Diag:         bestDiag,
		Contributors: len(st.clients),
		UpdatedUnix:  st.updatedAt.Unix(),
	}
}

func (h *SwarmHub) pruneLocked(now time.Time) {
	for k, st := range h.buckets {
		if now.Sub(st.updatedAt) > swarmEntryTTL {
			delete(h.buckets, k)
		}
	}
}

func (h *SwarmHub) evictOldestLocked() {
	oldestKey := ""
	var oldest time.Time
	for k, st := range h.buckets {
		if oldestKey == "" || st.updatedAt.Before(oldest) {
			oldestKey = k
			oldest = st.updatedAt
		}
	}
	if oldestKey != "" {
		delete(h.buckets, oldestKey)
	}
}

func WriteControlFrame(w io.Writer, payload []byte) error {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(payload)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	if len(payload) == 0 {
		return nil
	}
	_, err := w.Write(payload)
	return err
}

func ReadControlFrame(r io.Reader, maxBytes int) ([]byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint32(hdr[:]))
	if n < 0 || n > maxBytes {
		return nil, errors.New("whispera: control frame exceeds limit")
	}
	if n == 0 {
		return nil, nil
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

func WriteControlJSON(w io.Writer, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return WriteControlFrame(w, data)
}

func ReadControlJSON(r io.Reader, maxBytes int, dst any) error {
	data, err := ReadControlFrame(r, maxBytes)
	if err != nil {
		return err
	}
	if len(data) == 0 {
		return io.ErrUnexpectedEOF
	}
	return json.Unmarshal(data, dst)
}

func (o *onlinePolicy) buildSwarmReport(ctx string) (SwarmReport, bool) {
	o.mu.Lock()
	pass := o.passports[ctx]
	bucket := PassportBucket(pass)
	if bucket == "" {
		o.mu.Unlock()
		return SwarmReport{}, false
	}
	rep := SwarmReport{
		FrozenHash: o.frozenHashLocked(),
		Bucket:     bucket,
		OTAVersion: o.otaVersion,
	}
	if ad := o.adapters[ctx]; ad != nil && ad.Steps > 0 {
		rep.QBias = ad.QBias
		rep.GeneBias = ad.GeneBias
		if ad.hasLoRAWeight() {
			rep.LoRAA = ad.LoRAA
			rep.LoRAB = ad.LoRAB
			rep.HasLoRA = true
		}
		rep.Steps = ad.Steps
		deltas := make([]SwarmArmDelta, 0, swarmMaxArmDeltas)
		for a, b := range ad.ArmBias {
			if math.Abs(b) >= 0.05 {
				deltas = append(deltas, SwarmArmDelta{Arm: a, Bias: b})
			}
		}
		sort.Slice(deltas, func(i, j int) bool {
			return math.Abs(deltas[i].Bias) > math.Abs(deltas[j].Bias)
		})
		if len(deltas) > swarmMaxArmDeltas {
			deltas = deltas[:swarmMaxArmDeltas]
		}
		rep.ArmDeltas = deltas
	}
	if len(o.dials[ctx]) > 0 {
		v := o.verdictLocked(ctx, o.nowMs(), polArms)
		best := CensorNone
		bestP := v.diag[0]
		for c := CensorClass(1); c < polDiagClasses; c++ {
			if v.diag[c] > bestP {
				best = c
				bestP = v.diag[c]
			}
		}
		if bestP >= 0.55 {
			rep.Diag = best
		}
	}
	o.mu.Unlock()

	if win, ok := SharedGenePool(polPresets()).HasWinner(ctx); ok {
		rep.BestGene = win.String()
	}
	return rep, true
}

func (o *onlinePolicy) applySwarmAntibody(ctx string, ab *SwarmAntibody) bool {
	if ab == nil || ab.Contributors <= 0 {
		return false
	}
	o.mu.Lock()
	ad := o.adapterLocked(ctx)
	ad.ensureArms()
	blend := 0.25
	if ad.Steps < polAdapterMinCopy {
		blend = 0.65
		ad.Transferred = true
	}
	for j := 0; j < polEmbd; j++ {
		ad.QBias[j] = clampAdapterVal((1-blend)*ad.QBias[j] + blend*clipSwarm(ab.QBias[j]))
		ad.GeneBias[j] = clampAdapterVal((1-blend)*ad.GeneBias[j] + blend*clipSwarm(ab.GeneBias[j]))
	}
	if ab.HasLoRA {
		if !ad.LoRAInit {
			ad.LoRAA = ab.LoRAA
			ad.LoRAInit = true
			for j := 0; j < polEmbd; j++ {
				for r := 0; r < polLoRARank; r++ {
					ad.LoRAB[j][r] = clampAdapterVal(blend * clipSwarm(ab.LoRAB[j][r]))
				}
			}
		} else {
			for r := 0; r < polLoRARank; r++ {
				for k := 0; k < polEmbd; k++ {
					ad.LoRAA[r][k] = clampAdapterVal((1-blend)*ad.LoRAA[r][k] + blend*clipSwarm(ab.LoRAA[r][k]))
				}
			}
			for j := 0; j < polEmbd; j++ {
				for r := 0; r < polLoRARank; r++ {
					ad.LoRAB[j][r] = clampAdapterVal((1-blend)*ad.LoRAB[j][r] + blend*clipSwarm(ab.LoRAB[j][r]))
				}
			}
		}
	}
	for _, d := range ab.ArmDeltas {
		if d.Arm >= 0 && d.Arm < polArms {
			ad.ArmBias[d.Arm] = clampAdapterVal((1-blend)*ad.ArmBias[d.Arm] + blend*clipSwarm(d.Bias))
		}
	}
	o.swarmPeers[ctx] = ab.Contributors
	o.rev++
	o.mu.Unlock()

	if ab.BestGene != "" {
		if g, ok := ParseGene(ab.BestGene); ok {
			SharedGenePool(polPresets()).SeedPriority(ctx, g)
		}
	}
	return true
}

func (h *HandshakeStrategy) BuildSwarmReport(ctx string) (SwarmReport, bool) {
	return sharedOnlinePolicy().buildSwarmReport(ctx)
}

func (h *HandshakeStrategy) ApplySwarmAntibody(ctx string, ab *SwarmAntibody) bool {
	return sharedOnlinePolicy().applySwarmAntibody(ctx, ab)
}
