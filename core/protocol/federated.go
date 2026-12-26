package protocol

import (
	"crypto/ed25519"
	"errors"
	"math"
	"sort"
)

// SwarmDistillSnapshot captures the aggregated Byzantine-robust LoRA antibodies
// across all active network buckets of a SwarmHub for federated teacher-to-student
// distillation into signed OTA weights.
type SwarmDistillSnapshot struct {
	FrozenHash  string           `json:"fh"`
	CreatedUnix int64            `json:"created"`
	Antibodies  []*SwarmAntibody `json:"antibodies"`
}

type SwarmDistillReport struct {
	BucketsUsed   int
	Contributors  int
	ArmsUpdated   int
	LoRAsDistill  int
	DistilledHash string
}

// ExportSnapshot exports all active bucket antibodies from the SwarmHub.
func (h *SwarmHub) ExportSnapshot(frozenHash string) SwarmDistillSnapshot {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	h.pruneLocked(now)

	snap := SwarmDistillSnapshot{
		FrozenHash:  frozenHash,
		CreatedUnix: now.Unix(),
	}
	keys := make([]string, 0, len(h.buckets))
	for k := range h.buckets {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		st := h.buckets[k]
		if len(st.clients) == 0 {
			continue
		}
		if frozenHash != "" && st.frozenHash != frozenHash {
			continue
		}
		// Extract bucket suffix after "frozenHash|".
		bucket := k
		if len(st.frozenHash)+1 < len(k) {
			bucket = k[len(st.frozenHash)+1:]
		}
		if ab := st.antibody(bucket); ab != nil {
			snap.Antibodies = append(snap.Antibodies, ab)
		}
	}
	return snap
}

// DistillSwarmIntoPolicy folds aggregated Swarm LoRA antibodies and arm deltas
// from the fleet into a student FittedPolicy suitable for signed OTA rollout.
// Each bucket contributes weight log2(1 + Contributors) and is bounded to prevent
// runaway drift from the base weights.
func DistillSwarmIntoPolicy(base FittedPolicy, snap SwarmDistillSnapshot, alpha float64) (FittedPolicy, SwarmDistillReport, error) {
	if base.p == nil {
		return base, SwarmDistillReport{}, errors.New("whispera: nil base policy")
	}
	if alpha <= 0 || alpha > 1 {
		alpha = 0.25
	}
	student := FittedPolicy{
		p:       base.p.clone(),
		anchor:  base.anchor,
		novelty: base.novelty,
	}
	var rep SwarmDistillReport
	if len(snap.Antibodies) == 0 {
		rep.DistilledHash = hashParams(student.p)
		return student, rep, nil
	}

	var qShift [polEmbd]float64
	armShift := map[int]float64{}
	armW := map[int]float64{}
	totalW := 0.0

	// Reference BOS query vector for linearizing LoRA antibodies into base embedding space.
	refQ := make([]float64, polEmbd)
	if len(student.p.bosIn) > 0 && len(student.p.bosIn[0]) == polEmbd {
		copy(refQ, student.p.bosIn[0])
	}
	refNorm := 0.0
	for _, v := range refQ {
		refNorm += v * v
	}
	if refNorm < 1e-6 {
		for j := range refQ {
			refQ[j] = 1.0 / math.Sqrt(float64(polEmbd))
		}
	}

	for _, ab := range snap.Antibodies {
		if ab == nil || ab.Contributors <= 0 {
			continue
		}
		w := math.Log2(1.0 + float64(ab.Contributors))
		totalW += w
		rep.BucketsUsed++
		rep.Contributors += ab.Contributors

		var loraDelta [polEmbd]float64
		if ab.HasLoRA {
			rep.LoRAsDistill++
			var h [polLoRARank]float64
			for r := 0; r < polLoRARank; r++ {
				sum := 0.0
				for k := 0; k < polEmbd; k++ {
					sum += clipSwarm(ab.LoRAA[r][k]) * refQ[k]
				}
				h[r] = sum
			}
			for j := 0; j < polEmbd; j++ {
				sum := 0.0
				for r := 0; r < polLoRARank; r++ {
					sum += clipSwarm(ab.LoRAB[j][r]) * h[r]
				}
				loraDelta[j] = polLoRAScale * sum
			}
		}
		for j := 0; j < polEmbd; j++ {
			qShift[j] += w * (clipSwarm(ab.QBias[j]) + loraDelta[j])
		}
		for _, d := range ab.ArmDeltas {
			if d.Arm < 0 || d.Arm >= polArms {
				continue
			}
			armShift[d.Arm] += w * clipSwarm(d.Bias)
			armW[d.Arm] += w
		}
	}

	if totalW > 0 {
		for j := 0; j < polEmbd; j++ {
			delta := clampAdapterVal(alpha * (qShift[j] / totalW))
			student.p.bosIn[0][j] += delta
		}
		// Compute unit direction of normalized BOS query so arm embedding shift aligns
		// positively with the fleet-verified arm bias delta.
		dir := polNorm(student.p.bosIn[0])
		dirNormSq := polDot(dir, dir)
		if dirNormSq < 1e-6 {
			dirNormSq = 1.0
		}
		for arm, sumB := range armShift {
			avgB := sumB / armW[arm]
			step := clampAdapterVal(alpha * avgB)
			if math.Abs(step) < 1e-5 {
				continue
			}
			for j := 0; j < polEmbd; j++ {
				student.p.arm[arm][j] += step * dir[j] / dirNormSq
			}
			rep.ArmsUpdated++
		}
	}

	rep.DistilledHash = hashParams(student.p)
	return student, rep, nil
}

// SignDistilledOTABundle distills a SwarmHub snapshot into the base policy and
// emits a compact int8 Ed25519-signed OTA bundle ready for fleet rollout.
func SignDistilledOTABundle(base FittedPolicy, snap SwarmDistillSnapshot, alpha float64, version uint32, priv ed25519.PrivateKey) ([]byte, SwarmDistillReport, error) {
	student, rep, err := DistillSwarmIntoPolicy(base, snap, alpha)
	if err != nil {
		return nil, rep, err
	}
	bundle, err := SignOTABundle(student, version, priv)
	return bundle, rep, err
}
