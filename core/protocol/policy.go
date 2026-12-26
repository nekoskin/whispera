package protocol

import (
	"math"
	"runtime"
	"strconv"
	"sync"
	"time"

	"github.com/nekoskin/whispera/core/asn_bypass"
)

type DialOutcome int

const (
	DialAlive DialOutcome = iota
	DialHandshakeDead
	DialLiveDead
	polOutcomes
)

type CensorClass int

const (
	CensorNone CensorClass = iota
	CensorStatelessSNI
	CensorBigHello
	CensorFingerprint
	CensorFragDetect
	CensorBurstFreeze
	CensorVolumeCap
	CensorVoiceTiming
	polDiagClasses
)

var censorClassNames = [polDiagClasses]string{
	"none", "stateless_sni", "big_hello", "fingerprint", "frag_detect", "burst_freeze", "volume_cap", "voice_timing",
}

func (c CensorClass) String() string {
	if c < 0 || c >= polDiagClasses {
		return censorClassNames[CensorNone]
	}
	return censorClassNames[c]
}

type DataplaneMode int

const (
	ModeReuse DataplaneMode = iota
	ModeCap
	ModePrewarm
	ModeMux
	polModeClasses
)

var dataplaneModeNames = [polModeClasses]string{"reuse", "cap", "prewarm", "mux"}

func (m DataplaneMode) String() string {
	if m < 0 || m >= polModeClasses {
		return dataplaneModeNames[ModeReuse]
	}
	return dataplaneModeNames[m]
}

type ModeAdvice struct {
	Mode         DataplaneMode
	Confidence   float64
	QUICOK       bool
	QUICProb     float64
	PrewarmCount int
}

type ShapingAdvice struct {
	UDPHold   bool
	Padding   bool
	PauseMs   int
	HoldProb  float64
	PadProb   float64
	PauseNorm float64
}

const (
	polGapClip     = 24 * time.Hour
	polSlowClip    = 6.0
	polRecentDims  = 5 + liveMemoryScales
	polNormEps     = 1e-8
	polHiddenScale = 4
	polClockDims   = 4
	polDay         = 24 * time.Hour
	polWeek        = 7 * polDay
	polHours       = 24
	polHourDims    = 3
	polHourDecay   = 0.95
	polNetDims     = 6
	polCapDims     = 2
	polShapeDims   = 3
	polThrDims     = 2
	polModeDims    = int(polModeClasses) + 1
	polShiftDims   = 1
	polCamoDims    = 3
	polCapMinBytes = 8 << 10
	polCapMaxBytes = 256 << 10

	polCamoCapMin   = 512
	polCamoCapMax   = 4096
	polCamoPadMax   = 0.35
	polCamoDecoyMin = 250
	polCamoDecoyMax = 2000

	polAdapterLR           = 0.04
	polAdapterAnchor       = 0.02
	polAdapterBeta1        = 0.85
	polAdapterBeta2        = 0.99
	polAdapterClip         = 2.5
	polAdapterDamp         = 0.5
	polAdapterMinCopy      = 3
	polLoRARank            = 4
	polLoRAScale           = 0.25
	polAdapterEvalWindow   = 16
	polAdapterEvalMin      = 8
	polAdapterRollbackDrop = 0.20

	polPacketLayers = 2
	polGRUGates     = 3
	polGRUCells     = 2 * polPacketLayers
	polPacketFeat   = polGRUCells * polPacketHidden
)

type hourStat struct {
	Alive float64 `json:"a,omitempty"`
	Dead  float64 `json:"d,omitempty"`
	Live  float64 `json:"l,omitempty"`
}

func utcHour(ms int64) int {
	return time.UnixMilli(ms).UTC().Hour()
}

func updateHourStat(buckets *[polHours]hourStat, ms int64, outcome DialOutcome) {
	if ms <= 0 {
		return
	}
	h := utcHour(ms)
	b := &buckets[h]
	b.Alive *= polHourDecay
	b.Dead *= polHourDecay
	b.Live *= polHourDecay
	switch outcome {
	case DialAlive:
		b.Alive++
	case DialHandshakeDead:
		b.Dead++
	case DialLiveDead:
		b.Live++
	}
}

func hourFeatures(buckets [polHours]hourStat, nowMs int64) [polHourDims]float64 {
	if nowMs <= 0 {
		return [polHourDims]float64{}
	}
	h := utcHour(nowMs)
	prev := (h + polHours - 1) % polHours
	next := (h + 1) % polHours
	a := 0.70*buckets[h].Alive + 0.15*buckets[prev].Alive + 0.15*buckets[next].Alive
	d := 0.70*buckets[h].Dead + 0.15*buckets[prev].Dead + 0.15*buckets[next].Dead
	l := 0.70*buckets[h].Live + 0.15*buckets[prev].Live + 0.15*buckets[next].Live
	total := a + d + l
	if total <= 0 {
		return [polHourDims]float64{}
	}
	aliveRate := (a+0.5)/(total+1) - 0.5
	liveRate := l / (total + 1)
	conf := math.Min(math.Log2(1+total)/math.Log2(1+32), 1)
	return [polHourDims]float64{aliveRate, liveRate, conf}
}

type NetPassport struct {
	IPv6      bool          `json:"v6,omitempty"`
	Mobile    bool          `json:"mob,omitempty"`
	ServerTTL int           `json:"ttl,omitempty"`
	MSS       int           `json:"mss,omitempty"`
	Window    int           `json:"win,omitempty"`
	BaseRTT   time.Duration `json:"rtt,omitempty"`
}

func (p NetPassport) empty() bool {
	return !p.IPv6 && !p.Mobile && p.ServerTTL == 0 && p.MSS == 0 && p.Window == 0 && p.BaseRTT == 0
}

func (p NetPassport) valid() bool {
	return p.ServerTTL >= 0 && p.ServerTTL <= 255 && p.MSS >= 0 && p.MSS <= packetMSSCap && p.Window >= 0 && p.BaseRTT >= 0
}

func netFeatures(p NetPassport) [polNetDims]float64 {
	if p.empty() {
		return [polNetDims]float64{}
	}
	ttl := math.Min(math.Max(float64(p.ServerTTL), 0)/128.0, 1)
	mss := math.Min(math.Max(float64(p.MSS), 0)/1500.0, 1)
	win := logScale(float64(p.Window), packetWindowCap)
	rtt := logScale(float64(p.BaseRTT.Milliseconds()), float64(measConnectCap.Milliseconds()))
	return [polNetDims]float64{indicator(p.IPv6), indicator(p.Mobile), ttl, mss, win, rtt}
}

func passportDistance(a, b NetPassport) float64 {
	if a.empty() || b.empty() || a.IPv6 != b.IPv6 {
		return math.Inf(1)
	}
	fa, fb := netFeatures(a), netFeatures(b)
	sum := 0.0
	for i := 1; i < polNetDims; i++ {
		d := fa[i] - fb[i]
		sum += d * d
	}
	return math.Sqrt(sum / float64(polNetDims-1))
}

func PassportFromMeasure(ipv6 bool, m DialMeasure) NetPassport {
	p := NetPassport{
		IPv6:      ipv6,
		ServerTTL: m.ServerTTL,
		BaseRTT:   m.Connect,
	}
	for _, pkt := range m.Packets {
		if !pkt.Inbound && pkt.MSS > 0 && p.MSS == 0 {
			p.MSS = pkt.MSS
		}
		if pkt.Inbound && pkt.Flags&WireRST == 0 {
			if pkt.TTL > 0 && p.ServerTTL == 0 {
				p.ServerTTL = pkt.TTL
			}
			if pkt.Window > 0 && p.Window == 0 {
				p.Window = pkt.Window
			}
		}
	}
	if (p.MSS > 0 && p.MSS <= 1400) || p.BaseRTT >= 60*time.Millisecond {
		p.Mobile = true
	}
	return p
}

func mergePassport(cur, next NetPassport) NetPassport {
	if cur.empty() {
		return next
	}
	out := cur
	out.IPv6 = next.IPv6
	if next.Mobile {
		out.Mobile = true
	}
	if next.ServerTTL > 0 {
		out.ServerTTL = next.ServerTTL
	}
	if next.MSS > 0 {
		out.MSS = next.MSS
	}
	if next.Window > 0 {
		out.Window = next.Window
	}
	if next.BaseRTT > 0 {
		if out.BaseRTT <= 0 {
			out.BaseRTT = next.BaseRTT
		} else {
			out.BaseRTT = time.Duration(0.7*float64(out.BaseRTT) + 0.3*float64(next.BaseRTT))
		}
	}
	return out
}

type adapterCheckpoint struct {
	QBias    [polEmbd]float64              `json:"qb,omitempty"`
	GeneBias [polEmbd]float64              `json:"gb,omitempty"`
	ArmBias  []float64                     `json:"ab,omitempty"`
	LoRAA    [polLoRARank][polEmbd]float64 `json:"la,omitempty"`
	LoRAB    [polEmbd][polLoRARank]float64 `json:"lb,omitempty"`
	LoRAInit bool                          `json:"li,omitempty"`
	Steps    int                           `json:"st,omitempty"`
	Rate     float64                       `json:"rt,omitempty"`
}

type netAdapter struct {
	QBias       [polEmbd]float64              `json:"qb,omitempty"`
	ArmBias     []float64                     `json:"ab,omitempty"`
	GeneBias    [polEmbd]float64              `json:"gb,omitempty"`
	LoRAA       [polLoRARank][polEmbd]float64 `json:"la,omitempty"`
	LoRAB       [polEmbd][polLoRARank]float64 `json:"lb,omitempty"`
	LoRAInit    bool                          `json:"li,omitempty"`
	Steps       int                           `json:"st,omitempty"`
	Transferred bool                          `json:"tr,omitempty"`

	Checkpoint *adapterCheckpoint `json:"cp,omitempty"`
	Window     []uint8            `json:"win,omitempty"`
	SinceCheck int                `json:"sc,omitempty"`
	Rollbacks  int                `json:"rb,omitempty"`

	mQ [polEmbd]float64
	vQ [polEmbd]float64
	mG [polEmbd]float64
	vG [polEmbd]float64
	mA [polLoRARank][polEmbd]float64
	vA [polLoRARank][polEmbd]float64
	mB [polEmbd][polLoRARank]float64
	vB [polEmbd][polLoRARank]float64
}

func newNetAdapter() *netAdapter {
	return &netAdapter{ArmBias: make([]float64, polArms)}
}

func (a *netAdapter) ensureArms() {
	if len(a.ArmBias) != polArms {
		buf := make([]float64, polArms)
		copy(buf, a.ArmBias)
		a.ArmBias = buf
	}
}

func (a *netAdapter) ensureLoRA() {
	if a.LoRAInit {
		return
	}
	// Deterministic small orthogonal-like seed for A while B starts at 0,
	// so initial LoRA delta is 0 and gradients flow cleanly from step 1.
	scale := 1.0 / math.Sqrt(float64(polEmbd))
	for r := 0; r < polLoRARank; r++ {
		for k := 0; k < polEmbd; k++ {
			a.LoRAA[r][k] = scale * math.Sin(float64((r+1)*(k+1))*1.31+float64(r)*0.7)
		}
	}
	a.LoRAInit = true
}

func (a *netAdapter) hasLoRAWeight() bool {
	if a == nil || !a.LoRAInit {
		return false
	}
	for j := 0; j < polEmbd; j++ {
		for r := 0; r < polLoRARank; r++ {
			if math.Abs(a.LoRAB[j][r]) > 1e-6 {
				return true
			}
		}
	}
	return false
}

func (a *netAdapter) transformQ(q []float64) (qEff []float64, h [polLoRARank]float64) {
	qEff = make([]float64, polEmbd)
	if a == nil {
		copy(qEff, q)
		return qEff, h
	}
	for r := 0; r < polLoRARank; r++ {
		sum := 0.0
		for k := 0; k < polEmbd; k++ {
			sum += a.LoRAA[r][k] * q[k]
		}
		h[r] = sum
	}
	for j := 0; j < polEmbd; j++ {
		lora := 0.0
		for r := 0; r < polLoRARank; r++ {
			lora += a.LoRAB[j][r] * h[r]
		}
		qEff[j] = q[j] + a.QBias[j] + polLoRAScale*lora
	}
	return qEff, h
}

func (a *netAdapter) saveCheckpoint(rate float64) {
	a.ensureArms()
	cp := &adapterCheckpoint{
		QBias:    a.QBias,
		GeneBias: a.GeneBias,
		ArmBias:  append([]float64(nil), a.ArmBias...),
		LoRAA:    a.LoRAA,
		LoRAB:    a.LoRAB,
		LoRAInit: a.LoRAInit,
		Steps:    a.Steps,
		Rate:     rate,
	}
	a.Checkpoint = cp
}

func (a *netAdapter) resetMoments() {
	a.mQ = [polEmbd]float64{}
	a.vQ = [polEmbd]float64{}
	a.mG = [polEmbd]float64{}
	a.vG = [polEmbd]float64{}
	a.mA = [polLoRARank][polEmbd]float64{}
	a.vA = [polLoRARank][polEmbd]float64{}
	a.mB = [polEmbd][polLoRARank]float64{}
	a.vB = [polEmbd][polLoRARank]float64{}
}

// RecordOutcome tracks rolling post-adaptation health and automatically rolls back
// poisoned or degraded adapter weights to the last verified healthy checkpoint.
func (a *netAdapter) RecordOutcome(ok bool) bool {
	if a == nil {
		return false
	}
	v := uint8(0)
	if ok {
		v = 1
	}
	a.Window = append(a.Window, v)
	if len(a.Window) > polAdapterEvalWindow {
		a.Window = a.Window[len(a.Window)-polAdapterEvalWindow:]
	}
	a.SinceCheck++
	if len(a.Window) < polAdapterEvalMin || a.SinceCheck < polAdapterEvalMin {
		return false
	}
	good := 0
	for _, x := range a.Window {
		good += int(x)
	}
	curRate := float64(good) / float64(len(a.Window))
	a.SinceCheck = 0

	if a.Checkpoint == nil {
		if curRate >= 0.50 {
			a.saveCheckpoint(curRate)
			return false
		}
		if a.Steps > 0 {
			// Adapter never reached healthy baseline: revert cleanly to frozen base weights.
			a.QBias = [polEmbd]float64{}
			a.GeneBias = [polEmbd]float64{}
			a.ArmBias = make([]float64, polArms)
			a.LoRAA = [polLoRARank][polEmbd]float64{}
			a.LoRAB = [polEmbd][polLoRARank]float64{}
			a.LoRAInit = false
			a.resetMoments()
			a.Window = nil
			a.Rollbacks++
			return true
		}
		return false
	}

	if curRate >= a.Checkpoint.Rate-0.05 {
		best := curRate
		if a.Checkpoint.Rate > best {
			best = a.Checkpoint.Rate
		}
		a.saveCheckpoint(best)
		return false
	}
	if curRate < a.Checkpoint.Rate-polAdapterRollbackDrop && a.Steps > a.Checkpoint.Steps {
		a.QBias = a.Checkpoint.QBias
		a.GeneBias = a.Checkpoint.GeneBias
		a.ArmBias = make([]float64, polArms)
		copy(a.ArmBias, a.Checkpoint.ArmBias)
		a.LoRAA = a.Checkpoint.LoRAA
		a.LoRAB = a.Checkpoint.LoRAB
		a.LoRAInit = a.Checkpoint.LoRAInit
		a.resetMoments()
		a.Window = nil
		a.Rollbacks++
		return true
	}
	return false
}

func (a *netAdapter) cloneDamped(scale float64) *netAdapter {
	if a == nil {
		return nil
	}
	c := newNetAdapter()
	for j := 0; j < polEmbd; j++ {
		c.QBias[j] = a.QBias[j] * scale
		c.GeneBias[j] = a.GeneBias[j] * scale
		for r := 0; r < polLoRARank; r++ {
			c.LoRAB[j][r] = a.LoRAB[j][r] * scale
		}
	}
	c.LoRAA = a.LoRAA
	c.LoRAInit = a.LoRAInit
	for i := 0; i < len(a.ArmBias) && i < polArms; i++ {
		c.ArmBias[i] = a.ArmBias[i] * scale
	}
	c.Transferred = scale < 1.0
	return c
}

func camoProfileFrom(raw [polCamoDims]float64) CamoProfile {
	var p CamoProfile
	if raw[0] >= 0.35 {
		t := (raw[0] - 0.35) / 0.65
		capBytes := float64(polCamoCapMax) - t*float64(polCamoCapMax-polCamoCapMin)
		p.RecordCap = int(math.Round(capBytes))
	}
	if raw[1] >= 0.25 {
		t := (raw[1] - 0.25) / 0.75
		p.PadRatio = math.Round(t*polCamoPadMax*1000) / 1000
	}
	if raw[2] >= 0.35 {
		t := (raw[2] - 0.35) / 0.65
		ms := float64(polCamoDecoyMax) - t*float64(polCamoDecoyMax-polCamoDecoyMin)
		p.DecoyMs = int(math.Round(ms))
	}
	return p
}

func clampAdapterVal(v float64) float64 {
	if v > polAdapterClip {
		return polAdapterClip
	}
	if v < -polAdapterClip {
		return -polAdapterClip
	}
	return v
}

func (a *netAdapter) stepDial(q, armVec []float64, arm int, target float64) {
	if a == nil || arm < 0 || arm >= polArms || len(q) != polEmbd || len(armVec) != polEmbd {
		return
	}
	a.ensureArms()
	a.ensureLoRA()
	qEff, h := a.transformQ(q)
	z := a.ArmBias[arm] + polDot(qEff, armVec)
	err := polSigmoid(z) - target
	a.Steps++
	b1Corr := 1 - math.Pow(polAdapterBeta1, float64(a.Steps))
	b2Corr := 1 - math.Pow(polAdapterBeta2, float64(a.Steps))

	var dH [polLoRARank]float64
	for j := 0; j < polEmbd; j++ {
		dq := err * armVec[j]
		g := dq + polAdapterAnchor*a.QBias[j]
		a.mQ[j] = polAdapterBeta1*a.mQ[j] + (1-polAdapterBeta1)*g
		a.vQ[j] = polAdapterBeta2*a.vQ[j] + (1-polAdapterBeta2)*g*g
		mh := a.mQ[j] / b1Corr
		vh := a.vQ[j] / b2Corr
		a.QBias[j] = clampAdapterVal(a.QBias[j] - polAdapterLR*mh/(math.Sqrt(vh)+polAdamEps))

		for r := 0; r < polLoRARank; r++ {
			dH[r] += dq * polLoRAScale * a.LoRAB[j][r]
			gB := dq*polLoRAScale*h[r] + polAdapterAnchor*a.LoRAB[j][r]
			a.mB[j][r] = polAdapterBeta1*a.mB[j][r] + (1-polAdapterBeta1)*gB
			a.vB[j][r] = polAdapterBeta2*a.vB[j][r] + (1-polAdapterBeta2)*gB*gB
			mBh := a.mB[j][r] / b1Corr
			vBh := a.vB[j][r] / b2Corr
			a.LoRAB[j][r] = clampAdapterVal(a.LoRAB[j][r] - polAdapterLR*mBh/(math.Sqrt(vBh)+polAdamEps))
		}
	}
	for r := 0; r < polLoRARank; r++ {
		for k := 0; k < polEmbd; k++ {
			gA := dH[r]*q[k] + polAdapterAnchor*a.LoRAA[r][k]
			a.mA[r][k] = polAdapterBeta1*a.mA[r][k] + (1-polAdapterBeta1)*gA
			a.vA[r][k] = polAdapterBeta2*a.vA[r][k] + (1-polAdapterBeta2)*gA*gA
			mAh := a.mA[r][k] / b1Corr
			vAh := a.vA[r][k] / b2Corr
			a.LoRAA[r][k] = clampAdapterVal(a.LoRAA[r][k] - polAdapterLR*mAh/(math.Sqrt(vAh)+polAdamEps))
		}
	}
	gArm := err + polAdapterAnchor*a.ArmBias[arm]
	a.ArmBias[arm] = clampAdapterVal(a.ArmBias[arm] - polAdapterLR*gArm)
}

func (a *netAdapter) stepGene(q, geneVec []float64, target float64) {
	if a == nil || len(q) != polEmbd || len(geneVec) != polEmbd {
		return
	}
	qEff, _ := a.transformQ(q)
	z := 0.0
	for j := 0; j < polEmbd; j++ {
		z += (qEff[j] + a.GeneBias[j]) * geneVec[j]
	}
	err := polSigmoid(z) - target
	a.Steps++
	b1Corr := 1 - math.Pow(polAdapterBeta1, float64(a.Steps))
	b2Corr := 1 - math.Pow(polAdapterBeta2, float64(a.Steps))
	for j := 0; j < polEmbd; j++ {
		g := err*geneVec[j] + polAdapterAnchor*a.GeneBias[j]
		a.mG[j] = polAdapterBeta1*a.mG[j] + (1-polAdapterBeta1)*g
		a.vG[j] = polAdapterBeta2*a.vG[j] + (1-polAdapterBeta2)*g*g
		mh := a.mG[j] / b1Corr
		vh := a.vG[j] / b2Corr
		a.GeneBias[j] = clampAdapterVal(a.GeneBias[j] - polAdapterLR*mh/(math.Sqrt(vh)+polAdamEps))
	}
}

func (a *netAdapter) valid() bool {
	if a == nil || a.Steps < 0 {
		return false
	}
	for _, v := range a.QBias {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return false
		}
	}
	for _, v := range a.GeneBias {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return false
		}
	}
	for _, v := range a.ArmBias {
		if math.IsNaN(v) || math.IsInf(v, 0) {
			return false
		}
	}
	for r := 0; r < polLoRARank; r++ {
		for k := 0; k < polEmbd; k++ {
			if math.IsNaN(a.LoRAA[r][k]) || math.IsInf(a.LoRAA[r][k], 0) {
				return false
			}
		}
	}
	for j := 0; j < polEmbd; j++ {
		for r := 0; r < polLoRARank; r++ {
			if math.IsNaN(a.LoRAB[j][r]) || math.IsInf(a.LoRAB[j][r], 0) {
				return false
			}
		}
	}
	return true
}

func CapToNorm(capBytes int64) float64 {
	if capBytes <= polCapMinBytes {
		return 0
	}
	if capBytes >= polCapMaxBytes {
		return 1
	}
	lo := math.Log2(float64(polCapMinBytes))
	hi := math.Log2(float64(polCapMaxBytes))
	return (math.Log2(float64(capBytes)) - lo) / (hi - lo)
}

func NormToCap(norm float64) int64 {
	if norm <= 0 {
		return polCapMinBytes
	}
	if norm >= 1 {
		return polCapMaxBytes
	}
	lo := math.Log2(float64(polCapMinBytes))
	hi := math.Log2(float64(polCapMaxBytes))
	return int64(math.Round(math.Exp2(lo + norm*(hi-lo))))
}

const polTimeAware = true

func polClock(ms int64) [polClockDims]float64 {
	if !polTimeAware {
		return [polClockDims]float64{}
	}
	at := time.UnixMilli(ms).UTC()
	sinceMidnight := at.Sub(at.Truncate(polDay))
	day := float64(sinceMidnight) / float64(polDay)
	week := (float64(at.Weekday())*float64(polDay) + float64(sinceMidnight)) / float64(polWeek)
	return [polClockDims]float64{
		math.Sin(2 * math.Pi * day), math.Cos(2 * math.Pi * day),
		math.Sin(2 * math.Pi * week), math.Cos(2 * math.Pi * week),
	}
}

type PolicyStep struct {
	Arm           int                   `json:"a"`
	Outcome       DialOutcome           `json:"o"`
	Wire          WireVerdict           `json:"w,omitempty"`
	AtMs          int64                 `json:"t"`
	Slow          float64               `json:"s,omitempty"`
	Measure       DialMeasure           `json:"m,omitzero"`
	Net           NetPassport           `json:"np,omitzero"`
	Diag          CensorClass           `json:"d,omitempty"`
	DiagSet       bool                  `json:"ds,omitempty"`
	CapBytes      int64                 `json:"cb,omitempty"`
	CapActive     int8                  `json:"ca,omitempty"`
	Shape         [polShapeDims]float64 `json:"sh,omitempty"`
	ShapeSet      bool                  `json:"ss,omitempty"`
	Throttle      int8                  `json:"th,omitempty"`
	GoodputTarget float64               `json:"gt,omitempty"`
	GoodputSet    bool                  `json:"gs,omitempty"`
	ModeTarget    DataplaneMode         `json:"mt,omitempty"`
	ModeSet       bool                  `json:"ms,omitempty"`
	QuicTarget    int8                  `json:"qt,omitempty"`
	ShiftTarget   int8                  `json:"st,omitempty"`
	CamoTarget    [polCamoDims]float64  `json:"ct,omitempty"`
	CamoSet       bool                  `json:"cs,omitempty"`
	id            uint64
}

func polGapFeature(ms int64) float64 {
	if ms <= 0 {
		return 0
	}
	d := min(time.Duration(ms)*time.Millisecond, polGapClip)
	return math.Log2(1+d.Seconds()) / math.Log2(1+polGapClip.Seconds())
}

func PolicySlowness(latency, connect time.Duration) float64 {
	if latency <= 0 || connect <= 0 {
		return 0
	}
	v := math.Log2(float64(latency) / float64(connect))
	return math.Min(math.Max(v, 0), polSlowClip) / polSlowClip
}

type polLayerParams struct {
	wq, wk, wv, wo, fc1, fc2 [][]float64
}

type polGRUParams struct {
	ih, hh, bih, bhh [][]float64
}

var polGRUMatNames = []string{"ih", "hh", "bih", "bhh"}

var polGRUDirections = []string{"f", "b"}

func polGRUMatName(cell int, name string) string {
	return "gru." + strconv.Itoa(cell/len(polGRUDirections)) + "." + polGRUDirections[cell%len(polGRUDirections)] + "." + name
}

func (g *polGRUParams) all() []*[][]float64 { return []*[][]float64{&g.ih, &g.hh, &g.bih, &g.bhh} }

type polParams struct {
	arm, win, outcome, wire, meas, pkt, pktTail [][]float64
	gapIn, slowIn, gapQuery, chainQuery         [][]float64
	bosIn, wpe, recent                          [][]float64
	clock, clockQuery, hourQuery, netQuery      [][]float64
	check, checkBias                            [][]float64
	geneIn                                      [][]float64
	convW, convB                                [][]float64
	diagHCtx, diagHPkt, diagHBias               [][]float64
	diagCtx, diagBias                           [][]float64
	modeH, modeHBias                            [][]float64
	capW, capBias                               [][]float64
	modeW, modeBias                             [][]float64
	shiftW, shiftBias                           [][]float64
	ctrlH, ctrlHBias                            [][]float64
	shapeW, shapeBias                           [][]float64
	thrW, thrBias                               [][]float64
	camoW, camoBias                             [][]float64
	genH, genHBias                              [][]float64
	genW, genBias                               [][]float64
	sigH, sigHBias                              [][]float64
	sigW, sigBias                               [][]float64
	layers                                      []polLayerParams
	gru                                         []polGRUParams
}

var polMatNames = []string{
	"arm", "win", "outcome", "wire", "meas", "pkt", "pkt_tail", "gap_in", "slow_in", "gap_query", "chain_query",
	"bos_in", "wpe", "recent", "clock", "clock_query", "hour_query", "net_query", "check", "check_bias",
	"gene_in",
	"conv_w", "conv_b",
	"diag_h_ctx", "diag_h_pkt", "diag_h_bias", "diag_ctx", "diag_bias",
	"mode_h", "mode_h_bias", "cap_w", "cap_bias", "mode_w", "mode_bias", "shift_w", "shift_bias",
	"ctrl_h", "ctrl_h_bias", "shape_w", "shape_bias", "thr_w", "thr_bias", "camo_w", "camo_bias",
	"gen_h", "gen_h_bias", "gen_w", "gen_bias",
	"sig_h", "sig_h_bias", "sig_w", "sig_bias",
}

var polLayerMatNames = []string{"wq", "wk", "wv", "wo", "fc1", "fc2"}

func polLayerMatName(layer int, name string) string { return strconv.Itoa(layer) + "." + name }

func (l *polLayerParams) all() []*[][]float64 {
	return []*[][]float64{&l.wq, &l.wk, &l.wv, &l.wo, &l.fc1, &l.fc2}
}

func (p *polParams) flat() []*[][]float64 {
	return []*[][]float64{
		&p.arm, &p.win, &p.outcome, &p.wire, &p.meas, &p.pkt, &p.pktTail, &p.gapIn, &p.slowIn, &p.gapQuery, &p.chainQuery,
		&p.bosIn, &p.wpe, &p.recent, &p.clock, &p.clockQuery, &p.hourQuery, &p.netQuery, &p.check, &p.checkBias,
		&p.geneIn,
		&p.convW, &p.convB,
		&p.diagHCtx, &p.diagHPkt, &p.diagHBias, &p.diagCtx, &p.diagBias,
		&p.modeH, &p.modeHBias, &p.capW, &p.capBias, &p.modeW, &p.modeBias, &p.shiftW, &p.shiftBias,
		&p.ctrlH, &p.ctrlHBias, &p.shapeW, &p.shapeBias, &p.thrW, &p.thrBias, &p.camoW, &p.camoBias,
		&p.genH, &p.genHBias, &p.genW, &p.genBias,
		&p.sigH, &p.sigHBias, &p.sigW, &p.sigBias,
	}
}

func (p *polParams) each(f func(name string, m [][]float64)) {
	for i, m := range p.flat() {
		f(polMatNames[i], *m)
	}
	for layer := range p.layers {
		for i, m := range p.layers[layer].all() {
			f(polLayerMatName(layer, polLayerMatNames[i]), *m)
		}
	}
	for cell := range p.gru {
		for i, m := range p.gru[cell].all() {
			f(polGRUMatName(cell, polGRUMatNames[i]), *m)
		}
	}
}

func polCloneMat(m [][]float64) [][]float64 {
	out := make([][]float64, len(m))
	for i, row := range m {
		out[i] = append([]float64(nil), row...)
	}
	return out
}

func newPolParams() *polParams {
	return shippedParams.clone()
}

func (p *polParams) clone() *polParams {
	c := &polParams{layers: make([]polLayerParams, len(p.layers)), gru: make([]polGRUParams, len(p.gru))}
	src, dst := p.flat(), c.flat()
	for i := range src {
		*dst[i] = polCloneMat(*src[i])
	}
	for l := range p.layers {
		from, to := p.layers[l].all(), c.layers[l].all()
		for i := range from {
			*to[i] = polCloneMat(*from[i])
		}
	}
	for cell := range p.gru {
		from, to := p.gru[cell].all(), c.gru[cell].all()
		for i := range from {
			*to[i] = polCloneMat(*from[i])
		}
	}
	return c
}

func polPresets() int { return polFeatDim - armDeliveryDims }

func polSoftmax(z []float64) []float64 {
	top := math.Inf(-1)
	for _, v := range z {
		if v > top {
			top = v
		}
	}
	out := make([]float64, len(z))
	sum := 0.0
	for i, v := range z {
		e := math.Exp(v - top)
		out[i] = e
		sum += e
	}
	for i := range out {
		out[i] /= sum
	}
	return out
}

func polSigmoid(z float64) float64 { return 1 / (1 + math.Exp(-z)) }

func polSoftplus(x float64) float64 { return math.Max(x, 0) + math.Log1p(math.Exp(-math.Abs(x))) }

func polApply(x []float64, w [][]float64) []float64 {
	out := make([]float64, len(w))
	for j, row := range w {
		out[j] = polDot(row, x)
	}
	return out
}

func polNorm(x []float64) []float64 {
	sum := 0.0
	for _, v := range x {
		sum += v * v
	}
	r := math.Sqrt(sum/float64(len(x)) + polNormEps)
	out := make([]float64, len(x))
	for i, v := range x {
		out[i] = v / r
	}
	return out
}

func armRecency(steps []PolicyStep, arm, presets int) []float64 {
	preset, budget := JointArmParts(arm, presets)
	var hard, weak, shared, sharedLive, streak float64
	streakOpen := true
	for d := 1; d <= len(steps); d++ {
		decay := 1 - float64(d-1)/float64(deadArmDecay)
		if decay <= 0 {
			break
		}
		s := steps[len(steps)-d]
		hardFail := s.Outcome == DialLiveDead || (s.Outcome == DialHandshakeDead && s.Wire.Blocked())
		weakFail := s.Outcome == DialHandshakeDead && !s.Wire.Blocked()
		sameArm := s.Arm == arm
		if s.Outcome != DialLiveDead {
			sameArm = JointArmHello(s.Arm, presets) == JointArmHello(arm, presets)
		}
		switch {
		case sameArm:
			if hardFail {
				hard += decay
			}
			if weakFail {
				weak += decay
			}
			if streakOpen && weakFail {
				streak++
			} else {
				streakOpen = false
			}
		case hardFail && sharesFailure(s, arm, preset, budget, presets):
			if s.Outcome == DialLiveDead {
				sharedLive += decay
			} else {
				shared += decay
			}
		}
	}
	return []float64{failIntensity(hard), failIntensity(weak), failIntensity(shared), failIntensity(streak), failIntensity(sharedLive)}
}

func failIntensity(sum float64) float64 { return math.Min(sum/deadArmWeakFails, 1) }

func sameLevers(a, b, presets int) bool {
	return JointArmMigrates(a, presets) == JointArmMigrates(b, presets) && JointArmShaped(a, presets) == JointArmShaped(b, presets) &&
		JointArmHolds(a, presets) == JointArmHolds(b, presets)
}

func sharesFailure(s PolicyStep, arm, preset, budget, presets int) bool {
	if s.Outcome == DialLiveDead {
		return sameLevers(s.Arm, arm, presets)
	}
	sp, sb := JointArmParts(s.Arm, presets)
	return sp == preset || sb == budget
}

const (
	liveMemoryShortest = time.Minute
	liveMemoryLongest  = 12 * time.Hour
	liveMemoryScales   = 3
	liveMemoryHorizon  = 5
)

func liveMemoryScale(u int) time.Duration {
	ratio := float64(liveMemoryLongest) / float64(liveMemoryShortest)
	return time.Duration(float64(liveMemoryShortest) * math.Pow(ratio, float64(u)/float64(liveMemoryScales-1)))
}

func liveMemory(deaths []PolicyStep, nowMs int64, arm, presets int) []float64 {
	out := make([]float64, liveMemoryScales)
	for _, d := range deaths {
		if d.Outcome != DialLiveDead || d.AtMs > nowMs || !sameLevers(d.Arm, arm, presets) {
			continue
		}
		age := time.Duration(nowMs-d.AtMs) * time.Millisecond
		for u := range out {
			out[u] += math.Exp(-age.Seconds() / liveMemoryScale(u).Seconds())
		}
	}
	for u := range out {
		out[u] = failIntensity(out[u])
	}
	return out
}

func rememberDeath(deaths []PolicyStep, s PolicyStep, nowMs int64) []PolicyStep {
	horizon := liveMemoryHorizon * liveMemoryScale(liveMemoryScales-1).Milliseconds()
	kept := deaths[:0:0]
	for _, d := range deaths {
		if nowMs-d.AtMs < horizon {
			kept = append(kept, d)
		}
	}
	if s.Outcome == DialLiveDead && nowMs-s.AtMs < horizon {
		kept = append(kept, s)
	}
	return polWindow(kept, polBlock)
}

func armHazardInputs(steps, deaths []PolicyStep, nowMs int64, arm int) []float64 {
	return append(armRecency(steps, arm, polPresets()), liveMemory(deaths, nowMs, arm, polPresets())...)
}

func (p *polParams) recentHazard(steps, deaths []PolicyStep, nowMs int64, arm int) float64 {
	sum := 0.0
	for k, v := range armHazardInputs(steps, deaths, nowMs, arm) {
		sum += v * polSoftplus(p.recent[0][k])
	}
	return sum
}

func (p *polParams) armVec(arm int) []float64 {
	feat := JointArmFeatures(arm, polPresets())
	out := append([]float64(nil), p.arm[arm]...)
	for j := range out {
		for f := 0; f < polFeatDim; f++ {
			out[j] += feat[f] * p.win[j][f]
		}
	}
	return out
}

type polInput struct {
	bos  bool
	step PolicyStep
	gap  float64
}

func polInputs(steps []PolicyStep) []polInput {
	in := make([]polInput, 0, len(steps)+1)
	in = append(in, polInput{bos: true})
	for i, s := range steps {
		gap := 0.0
		if i > 0 {
			gap = polGapFeature(s.AtMs - steps[i-1].AtMs)
		}
		in = append(in, polInput{step: s, gap: gap})
	}
	return in
}

func (g *polGRUParams) run(seq [][]float64, backward bool) [][]float64 {
	out := make([][]float64, len(seq))
	h := make([]float64, polPacketHidden)
	for i := range seq {
		t := i
		if backward {
			t = len(seq) - 1 - i
		}
		gi, gh := polApply(seq[t], g.ih), polApply(h, g.hh)
		next := make([]float64, polPacketHidden)
		for j := range next {
			r := polSigmoid(gi[j] + g.bih[0][j] + gh[j] + g.bhh[0][j])
			z := polSigmoid(gi[polPacketHidden+j] + g.bih[0][polPacketHidden+j] + gh[polPacketHidden+j] + g.bhh[0][polPacketHidden+j])
			n := math.Tanh(gi[2*polPacketHidden+j] + g.bih[0][2*polPacketHidden+j] + r*(gh[2*polPacketHidden+j]+g.bhh[0][2*polPacketHidden+j]))
			next[j] = (1-z)*n + z*h[j]
		}
		h, out[t] = next, next
	}
	return out
}

func (p *polParams) conv1dPackets(seq [][]float64) [][]float64 {
	T := len(seq)
	D := polPacketDims
	conv := make([][]float64, T)
	win := make([]float64, polConvKernel*D)
	for t := 0; t < T; t++ {
		clear(win)
		if t > 0 {
			copy(win[0:D], seq[t-1])
		}
		copy(win[D:2*D], seq[t])
		if t+1 < T {
			copy(win[2*D:3*D], seq[t+1])
		}
		h := make([]float64, polConvCh)
		for ch := 0; ch < polConvCh; ch++ {
			v := polDot(p.convW[ch], win) + p.convB[0][ch]
			if v > 0 {
				h[ch] = v
			}
		}
		conv[t] = h
	}
	return conv
}

func (p *polParams) encodePackets(pkts []WirePacket) []float64 {
	out := make([]float64, polPacketFeat)
	if len(pkts) == 0 {
		return out
	}
	seq := p.conv1dPackets(packetFeatures(pkts))
	for l := 0; l < polPacketLayers; l++ {
		fwd := p.gru[2*l].run(seq, false)
		bwd := p.gru[2*l+1].run(seq, true)
		copy(out[2*l*polPacketHidden:], fwd[len(seq)-1])
		copy(out[(2*l+1)*polPacketHidden:], bwd[0])
		next := make([][]float64, len(seq))
		for t := range seq {
			next[t] = append(append([]float64(nil), fwd[t]...), bwd[t]...)
		}
		seq = next
	}
	return out
}

type packetGaussians struct {
	Mean       [][]float64 `json:"mean"`
	Precision  [][]float64 `json:"precision"`
	Bar        []float64   `json:"bar"`
	Count      []float64   `json:"count"`
	Calibrated []float64   `json:"calibrated"`
}

type polNovelty struct {
	Opening packetGaussians `json:"opening"`
	Tail    packetGaussians `json:"tail"`
}

func shippedNovelty() polNovelty {
	return shippedNov
}

func polFirstRow(m [][]float64) []float64 {
	if len(m) == 0 {
		return nil
	}
	return m[0]
}

func (n polNovelty) of(outcome DialOutcome) (packetGaussians, int, bool) {
	g, class := n.Opening, int(outcome)
	if outcome == DialLiveDead {
		g, class = n.Tail, 0
	}
	return g, class, outcome != DialAlive && g.fits(class)
}

func (g packetGaussians) fits(class int) bool {
	return class < len(g.Bar) && g.Bar[class] > 0 && class < len(g.Mean) && len(g.Precision) == polPacketFeat
}

func (g packetGaussians) distance(enc, mean []float64) float64 {
	diff := make([]float64, len(enc))
	for i := range enc {
		diff[i] = enc[i] - mean[i]
	}
	sum := 0.0
	for i, row := range g.Precision {
		sum += diff[i] * polDot(row, diff)
	}
	return sum
}

func (p *polParams) tokenEmbedWithPackets(in polInput) (row, packets, tail []float64) {
	if in.bos {
		return append([]float64(nil), p.bosIn[0]...), make([]float64, polPacketFeat), make([]float64, polPacketFeat)
	}
	row = p.armVec(in.step.Arm)
	seen := in.step.Wire.feature()
	measured := in.step.Measure.features()
	packets = p.encodePackets(in.step.Measure.Packets)
	tail = p.encodePackets(in.step.Measure.Tail)
	clock := polClock(in.step.AtMs)
	for j := range row {
		row[j] += p.outcome[in.step.Outcome][j] + p.gapIn[j][0]*in.gap + p.slowIn[j][0]*in.step.Slow
		if seen >= 0 {
			row[j] += p.wire[j][seen]
		}
		for f, v := range measured {
			row[j] += p.meas[j][f] * v
		}
		for k, v := range packets {
			row[j] += p.pkt[j][k] * v
		}
		for k, v := range tail {
			row[j] += p.pktTail[j][k] * v
		}
		for k, v := range clock {
			row[j] += p.clock[j][k] * v
		}
	}
	return row, packets, tail
}

func (l *polLayerParams) apply(x [][]float64) [][]float64 {
	t := len(x)
	headDim := polEmbd / polHead
	q, k, v := make([][]float64, t), make([][]float64, t), make([][]float64, t)
	for i := range x {
		h := polNorm(x[i])
		q[i], k[i], v[i] = polApply(h, l.wq), polApply(h, l.wk), polApply(h, l.wv)
	}
	scale := math.Sqrt(float64(headDim))
	out := make([][]float64, t)
	for i := 0; i < t; i++ {
		o := make([]float64, polEmbd)
		for head := 0; head < polHead; head++ {
			base := head * headDim
			scores := make([]float64, i+1)
			for u := 0; u <= i; u++ {
				scores[u] = polDot(q[i][base:base+headDim], k[u][base:base+headDim]) / scale
			}
			for u, a := range polSoftmax(scores) {
				for d := 0; d < headDim; d++ {
					o[base+d] += a * v[u][base+d]
				}
			}
		}
		proj := polApply(o, l.wo)
		mid := make([]float64, polEmbd)
		for j := range mid {
			mid[j] = x[i][j] + proj[j]
		}
		hidden := polApply(polNorm(mid), l.fc1)
		for j, val := range hidden {
			hidden[j] = math.Max(val, 0)
		}
		back := polApply(hidden, l.fc2)
		for j := range mid {
			mid[j] += back[j]
		}
		out[i] = mid
	}
	return out
}

func (p *polParams) forwardWithPackets(inputs []polInput) (x [][]float64, lastPkt, lastTail []float64) {
	x = make([][]float64, len(inputs))
	for i, in := range inputs {
		row, pk, tl := p.tokenEmbedWithPackets(in)
		if i == len(inputs)-1 {
			lastPkt, lastTail = pk, tl
		}
		for j := range row {
			row[j] += p.wpe[i][j]
		}
		x[i] = polNorm(row)
	}
	for l := range p.layers {
		x = p.layers[l].apply(x)
	}
	for i := range x {
		x[i] = polNorm(x[i])
	}
	return x, lastPkt, lastTail
}

func (p *polParams) query(x []float64, gap float64, nowMs int64, chain [polChainDims]float64, hour [polHourDims]float64, netFeat [polNetDims]float64) []float64 {
	clock := polClock(nowMs)
	out := make([]float64, polEmbd)
	for j := range out {
		out[j] = x[j] + gap*p.gapQuery[j][0]
		for k, v := range chain {
			out[j] += p.chainQuery[j][k] * v
		}
		for k, v := range clock {
			out[j] += p.clockQuery[j][k] * v
		}
		for k, v := range hour {
			out[j] += p.hourQuery[j][k] * v
		}
		for k, v := range netFeat {
			out[j] += p.netQuery[j][k] * v
		}
	}
	return out
}

func polDot(a, b []float64) float64 {
	n := len(a)
	n4 := n &^ 3
	s0, s1, s2, s3 := 0.0, 0.0, 0.0, 0.0
	for i := 0; i < n4; i += 4 {
		s0 += a[i] * b[i]
		s1 += a[i+1] * b[i+1]
		s2 += a[i+2] * b[i+2]
		s3 += a[i+3] * b[i+3]
	}
	s := (s0 + s1) + (s2 + s3)
	for i := n4; i < n; i++ {
		s += a[i] * b[i]
	}
	return s
}

type polDecision struct {
	scores     []float64
	trust      float64
	q          []float64
	diag       [polDiagClasses]float64
	capAct     float64
	capNrm     float64
	shape      [polShapeDims]float64
	thrRisk    float64
	thrBpsNorm float64
	modeProbs  [polModeClasses]float64
	quicProb   float64
	shiftProb  float64
	camo       [polCamoDims]float64
	genAction  [polGenActionDim]float64
	sigAction  [polSigActionDim]float64
}

// SigActionAdvice translates the 7 continuous outputs of the neural network's
// 5th decoupled anti-signature head into concrete polymorphic wire parameters.
type SigActionAdvice struct {
	SplitJitterBytes int     // 0..24 bytes per-dial cut jitter
	PauseJitterMs    int     // 0..6 ms per-dial timing jitter
	PadJitterBytes   int     // 0..128 bytes per-dial ClientHello length jitter
	JA4RotateProb    float64 // 0..1 proactive rotation probability to a fresh collected JA4
	OpeningSplit     int     // 0..4 polymorphic splits on opening perflow flight (breaks TLS-in-TLS)
	OpeningJitter    int     // 0..80 bytes opening record length jitter
	SNIMimicBlend    float64 // 0..1 preference for locking onto cloned SNI mimic/grammar
	DecoyIdleMs      int     // 0 or 120..420 ms stochastic filler cadence
	Raw              [polSigActionDim]float64
}

func SigAdviceFrom(act [polSigActionDim]float64) SigActionAdvice {
	adv := SigActionAdvice{
		JA4RotateProb: act[3],
		SNIMimicBlend: act[5],
		Raw:           act,
	}
	if act[0] >= 0.30 {
		adv.SplitJitterBytes = clampInt(int(math.Round(act[0]*24.0)), 2, 24)
	}
	if act[1] >= 0.30 {
		adv.PauseJitterMs = clampInt(int(math.Round(act[1]*6.0)), 1, 6)
	}
	if act[2] >= 0.30 {
		adv.PadJitterBytes = clampInt(int(math.Round(act[2]*128.0)), 16, 128)
	}
	if act[4] >= 0.35 {
		adv.OpeningSplit = clampInt(int(math.Round(1.0+act[4]*3.0)), 2, 4)
		adv.OpeningJitter = clampInt(int(math.Round(act[4]*80.0)), 20, 80)
	}
	if act[6] >= 0.45 {
		adv.DecoyIdleMs = clampInt(int(math.Round(450.0-act[6]*300.0)), 120, 420)
	}
	return adv
}

// SynthesizeGeneFromAction decodes the generative Offline-RL policy head output
// into a concrete ClientHello bypass Gene and returns its predicted multi-objective return.
func SynthesizeGeneFromAction(act [polGenActionDim]float64, ident int) (Gene, float64) {
	argmax := func(s []float64) int {
		best := 0
		for i := 1; i < len(s); i++ {
			if s[i] > s[best] {
				best = i
			}
		}
		return best
	}
	splitModes := [3]int{asn_bypass.SplitModeRecord, asn_bypass.SplitModeTCP, asn_bypass.SplitModeMixed}
	splitPositions := [5]int{asn_bypass.SplitPosAuto, asn_bypass.SplitPosMidSNI, asn_bypass.SplitPosEarly, asn_bypass.SplitPosMSSCross, asn_bypass.SplitPosLate}
	recChoices := [4]int{1, 2, 3, 4}

	sm := splitModes[argmax(act[0:3])]
	sp := splitPositions[argmax(act[3:8])]
	recs := recChoices[argmax(act[8:12])]
	pauseMs := int(math.Round(act[12] * float64(geneMaxPause)))
	if pauseMs < 2 {
		pauseMs = 0
	}
	g := Gene{
		Ident:     ident,
		Records:   recs,
		PauseMs:   pauseMs,
		SplitMode: sm,
		SplitPos:  sp,
		DropPQ:    act[13] >= 0.5,
		DropECH:   act[14] >= 0.5,
		PadToMSS:  act[15] >= 0.5,
	}
	return g, act[16]
}

func (p *polParams) geneVec(g Gene, presets int) []float64 {
	return polApply(GeneFeatures(g, presets), p.geneIn)
}

func (p *polParams) scoreGene(q []float64, g Gene, presets int, hazard float64) float64 {
	return polSigmoid(polDot(q, p.geneVec(g, presets))) * math.Exp(-hazard)
}

func (p *polParams) scoreGeneAdapted(q []float64, ad *netAdapter, g Gene, presets int, hazard float64) float64 {
	if ad == nil {
		return p.scoreGene(q, g, presets, hazard)
	}
	gv := p.geneVec(g, presets)
	qEff, _ := ad.transformQ(q)
	z := 0.0
	for j := 0; j < polEmbd; j++ {
		z += (qEff[j] + ad.GeneBias[j]) * gv[j]
	}
	return polSigmoid(z) * math.Exp(-hazard)
}

func (p *polParams) armScores(steps []PolicyStep, nowMs int64, arms int) []float64 {
	scores, _ := p.decide(steps, steps, nowMs, chainFeatures(0, 0), [polHourDims]float64{}, [polNetDims]float64{}, arms)
	return scores
}

func (p *polParams) decide(steps, deaths []PolicyStep, nowMs int64, chain [polChainDims]float64, hour [polHourDims]float64, netFeat [polNetDims]float64, arms int) (scores []float64, trust float64) {
	d := p.decideAdapted(steps, deaths, nowMs, chain, hour, netFeat, nil, arms)
	return d.scores, d.trust
}

func (p *polParams) decideFull(steps, deaths []PolicyStep, nowMs int64, chain [polChainDims]float64, hour [polHourDims]float64, netFeat [polNetDims]float64, arms int) polDecision {
	return p.decideAdapted(steps, deaths, nowMs, chain, hour, netFeat, nil, arms)
}

func (p *polParams) decideAdapted(steps, deaths []PolicyStep, nowMs int64, chain [polChainDims]float64, hour [polHourDims]float64, netFeat [polNetDims]float64, ad *netAdapter, arms int) polDecision {
	steps = polWindow(steps, polBlock-1)
	x, lastPkt, lastTail := p.forwardWithPackets(polInputs(steps))
	gap := 0.0
	if len(steps) > 0 {
		gap = polGapFeature(nowMs - steps[len(steps)-1].AtMs)
	}
	q := p.query(x[len(x)-1], gap, nowMs, chain, hour, netFeat)
	qEff := q
	if ad != nil {
		qEff, _ = ad.transformQ(q)
	}
	scores := make([]float64, arms)
	for a := 0; a < arms; a++ {
		z := polDot(qEff, p.armVec(a))
		if ad != nil && a < len(ad.ArmBias) {
			z += ad.ArmBias[a]
		}
		scores[a] = polSigmoid(z) * math.Exp(-p.recentHazard(steps, deaths, nowMs, a))
	}
	trust := polSigmoid(polDot(q, p.check[0]) + p.checkBias[0][0])

	// Decoupled trunk 1: DPI diagnosis (private hidden MLP over context + packet sequences).
	hDiag := make([]float64, polHeadHidden)
	for h := 0; h < polHeadHidden; h++ {
		v := polDot(p.diagHCtx[h], q) + polDot(p.diagHPkt[h][:polPacketFeat], lastPkt) + polDot(p.diagHPkt[h][polPacketFeat:], lastTail) + p.diagHBias[0][h]
		if v > 0 {
			hDiag[h] = v
		}
	}
	diagLogits := make([]float64, polDiagClasses)
	for c := 0; c < int(polDiagClasses); c++ {
		diagLogits[c] = polDot(p.diagCtx[c], hDiag) + p.diagBias[0][c]
	}
	diagProbs := polSoftmax(diagLogits)
	var diag [polDiagClasses]float64
	copy(diag[:], diagProbs)

	// Decoupled trunk 2: dataplane / transport mode / freeze-cap / QUIC / shift.
	hMode := make([]float64, polHeadHidden)
	for h := 0; h < polHeadHidden; h++ {
		v := polDot(p.modeH[h], q) + p.modeHBias[0][h]
		if v > 0 {
			hMode[h] = v
		}
	}
	capAct := polSigmoid(polDot(p.capW[0], hMode) + p.capBias[0][0])
	capNrm := polSigmoid(polDot(p.capW[1], hMode) + p.capBias[0][1])

	modeLogits := make([]float64, polModeClasses)
	for m := 0; m < int(polModeClasses); m++ {
		modeLogits[m] = polDot(p.modeW[m], hMode) + p.modeBias[0][m]
	}
	var modeProbs [polModeClasses]float64
	copy(modeProbs[:], polSoftmax(modeLogits))
	quicProb := polSigmoid(polDot(p.modeW[polModeClasses], hMode) + p.modeBias[0][polModeClasses])
	shiftProb := polSigmoid(polDot(p.shiftW[0], hMode) + p.shiftBias[0][0])

	// Decoupled trunk 3: traffic control / throttling / shaping / camo.
	hCtrl := make([]float64, polHeadHidden)
	for h := 0; h < polHeadHidden; h++ {
		v := polDot(p.ctrlH[h], q) + p.ctrlHBias[0][h]
		if v > 0 {
			hCtrl[h] = v
		}
	}
	var shape [polShapeDims]float64
	for k := 0; k < polShapeDims; k++ {
		shape[k] = polSigmoid(polDot(p.shapeW[k], hCtrl) + p.shapeBias[0][k])
	}
	thrRisk := polSigmoid(polDot(p.thrW[0], hCtrl) + p.thrBias[0][0])
	thrBpsNorm := polSigmoid(polDot(p.thrW[1], hCtrl) + p.thrBias[0][1])
	var camo [polCamoDims]float64
	for k := 0; k < polCamoDims; k++ {
		camo[k] = polSigmoid(polDot(p.camoW[k], hCtrl) + p.camoBias[0][k])
	}

	// Decoupled trunk 4: Generative Bypass Policy (Offline-RL factorized action head).
	hGen := make([]float64, polHeadHidden)
	for h := 0; h < polHeadHidden; h++ {
		v := polDot(p.genH[h], qEff) + p.genHBias[0][h]
		if v > 0 {
			hGen[h] = v
		}
	}
	rawGen := make([]float64, polGenActionDim)
	for k := 0; k < polGenActionDim; k++ {
		rawGen[k] = polDot(p.genW[k], hGen) + p.genBias[0][k]
	}
	var genAction [polGenActionDim]float64
	copy(genAction[0:3], polSoftmax(rawGen[0:3]))
	copy(genAction[3:8], polSoftmax(rawGen[3:8]))
	copy(genAction[8:12], polSoftmax(rawGen[8:12]))
	for k := 12; k < polGenActionDim; k++ {
		genAction[k] = polSigmoid(rawGen[k])
	}

	// Decoupled trunk 5: Adversarial Anti-Signature Polymorphic Head.
	hSig := make([]float64, polHeadHidden)
	for h := 0; h < polHeadHidden; h++ {
		v := polDot(p.sigH[h], qEff) + p.sigHBias[0][h]
		if v > 0 {
			hSig[h] = v
		}
	}
	var sigAction [polSigActionDim]float64
	for k := 0; k < polSigActionDim; k++ {
		sigAction[k] = polSigmoid(polDot(p.sigW[k], hSig) + p.sigBias[0][k])
	}

	return polDecision{
		scores:     scores,
		trust:      trust,
		q:          q,
		diag:       diag,
		capAct:     capAct,
		capNrm:     capNrm,
		shape:      shape,
		thrRisk:    thrRisk,
		thrBpsNorm: thrBpsNorm,
		modeProbs:  modeProbs,
		quicProb:   quicProb,
		shiftProb:  shiftProb,
		camo:       camo,
		genAction:  genAction,
		sigAction:  sigAction,
	}
}

func polWindow(steps []PolicyStep, size int) []PolicyStep {
	if len(steps) > size {
		return steps[len(steps)-size:]
	}
	return steps
}

func outcomeLoss(pAlive float64, alive bool) float64 {
	q := math.Min(math.Max(pAlive, polLossFloor), 1-polLossFloor)
	if alive {
		return -math.Log(q)
	}
	return -math.Log(1 - q)
}

const polLossFloor = 1e-6

type polConditionalOut struct {
	probs []float64
	trust []float64
	diag  [][polDiagClasses]float64
	cap   [][polCapDims]float64
	shape [][polShapeDims]float64
	gene  []float64
	thr   [][polThrDims]float64
	mode  [][polModeDims]float64
	shift []float64
	camo  [][polCamoDims]float64
}

func (p *polParams) conditionalFull(doc []PolicyStep) polConditionalOut {
	n := len(doc)
	out := polConditionalOut{
		probs: make([]float64, n),
		trust: make([]float64, n),
		diag:  make([][polDiagClasses]float64, n),
		cap:   make([][polCapDims]float64, n),
		shape: make([][polShapeDims]float64, n),
		gene:  make([]float64, n),
		thr:   make([][polThrDims]float64, n),
		mode:  make([][polModeDims]float64, n),
		shift: make([]float64, n),
		camo:  make([][polCamoDims]float64, n),
	}
	if n == 0 {
		return out
	}
	// Pre-compute per-step death & hourly state sequentially (< 1 ms) so every
	// heavy Transformer/BiGRU forward pass runs lock-free in parallel across all cores.
	deathsSnap := make([][]PolicyStep, n)
	hourlySnap := make([][polHours]hourStat, n)
	var deaths []PolicyStep
	var hourly [polHours]hourStat
	for i, s := range doc {
		if i > 0 {
			deaths = rememberDeath(deaths, doc[i-1], s.AtMs)
			updateHourStat(&hourly, doc[i-1].AtMs, doc[i-1].Outcome)
		}
		if len(deaths) > 0 {
			cp := make([]PolicyStep, len(deaths))
			copy(cp, deaths)
			deathsSnap[i] = cp
		}
		hourlySnap[i] = hourly
	}
	presets := polPresets()
	runStep := func(i int) {
		s := doc[i]
		d := p.decideFull(doc[:i], deathsSnap[i], s.AtMs, s.Measure.chainFeatures(), hourFeatures(hourlySnap[i], s.AtMs), netFeatures(s.Net), polArms)
		out.probs[i] = d.scores[s.Arm]
		out.trust[i] = d.trust
		out.diag[i] = d.diag
		out.cap[i] = [polCapDims]float64{d.capAct, d.capNrm}
		out.shape[i] = d.shape
		out.gene[i] = p.scoreGene(d.q, ArmGene(s.Arm, presets), presets, 0)
		out.thr[i] = [polThrDims]float64{d.thrRisk, d.thrBpsNorm}
		for m := 0; m < int(polModeClasses); m++ {
			out.mode[i][m] = d.modeProbs[m]
		}
		out.mode[i][polModeClasses] = d.quicProb
		out.shift[i] = d.shiftProb
		out.camo[i] = d.camo
	}
	workers := runtime.GOMAXPROCS(0)
	if workers <= 1 || n < 16 {
		for i := 0; i < n; i++ {
			runStep(i)
		}
		return out
	}
	if workers > n {
		workers = n
	}
	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func(start int) {
			defer wg.Done()
			for i := start; i < n; i += workers {
				runStep(i)
			}
		}(w)
	}
	wg.Wait()
	return out
}

func (p *polParams) conditional(doc []PolicyStep) (probs, trust []float64) {
	out := p.conditionalFull(doc)
	return out.probs, out.trust
}

func bestFittingArm(scores []float64, fits func(int) bool) int {
	best := -1
	for a, s := range scores {
		if fits(a) && (best < 0 || s > scores[best]) {
			best = a
		}
	}
	return best
}

func policyJointUsable(presets int) bool { return JointArmCount(presets) == polArms }
