package protocol

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"errors"
	"math"
	mrand "math/rand"
	"sync"

	"github.com/nekoskin/whispera/core/asn_bypass"
)

//go:embed vm_gen_weights.bin
var embeddedVMGenWeights []byte

const (
	VMFeatureDim   = 32
	VMHiddenDim    = 128
	VMOpEmbDim     = 32
	VMAnchorEmbDim = 16
	VMStepEmbDim   = 16
	VMCtxProjDim   = 64
	VMGRUInDim     = VMOpEmbDim + VMAnchorEmbDim + VMStepEmbDim + VMCtxProjDim // 128
	VMMaxGenSteps  = 9
	VMArg1Buckets  = 8
	VMArg2Buckets  = 5
	VMGenMagic     = "VMGN"
)

var (
	vmPauseBuckets     = [VMArg1Buckets]int{1, 2, 4, 6, 10, 15, 25, 35}
	vmCutOffsetBuckets = [VMArg1Buckets]int{-6, -3, -1, 0, 1, 2, 4, 8}
	vmOOBByteBuckets   = [VMArg1Buckets]int{'a', 0x20, 'x', '0', 0x01, 'z', 0x55, 0x7f}
	vmJitterBuckets    = [VMArg1Buckets]int{2, 4, 6, 8, 10, 12, 14, 16}
	vmBurstBuckets     = [VMArg1Buckets]int{2, 2, 3, 3, 4, 4, 5, 6}
	vmVerBuckets       = [VMArg1Buckets]int{1, 1, 2, 2, 3, 3, 4, 1}
	vmSndBufBuckets    = [VMArg1Buckets]int{1, 1, 2, 2, 3, 3, 4, 2}
	vmTinyHdrBuckets   = [VMArg1Buckets]int{1, 1, 2, 2, 3, 3, 4, 2}
	vmFlushBuckets     = [VMArg1Buckets]int{0, 0, 1, 1, 2, 2, 1, 0}
	vmArg2Values       = [VMArg2Buckets]int{0, 1, 2, 3, 5}
)

// DecodeVMArg1 maps a discrete neural arg1 bucket into the opcode's native range.
func DecodeVMArg1(op asn_bypass.VMOpcode, bucket int) int {
	if bucket < 0 || bucket >= VMArg1Buckets {
		bucket = 0
	}
	switch op {
	case asn_bypass.OpSetRecordVer:
		return vmVerBuckets[bucket]
	case asn_bypass.OpSetSndBuf:
		return vmSndBufBuckets[bucket]
	case asn_bypass.OpCutTLS, asn_bypass.OpCutTCP, asn_bypass.OpSplitRecordTCP:
		return vmCutOffsetBuckets[bucket]
	case asn_bypass.OpSendOOB:
		return vmOOBByteBuckets[bucket]
	case asn_bypass.OpPause:
		return vmPauseBuckets[bucket]
	case asn_bypass.OpJitter:
		return vmJitterBuckets[bucket]
	case asn_bypass.OpMicroBurst:
		return vmBurstBuckets[bucket]
	case asn_bypass.OpTCPTinyHeader:
		return vmTinyHdrBuckets[bucket]
	case asn_bypass.OpFlushRest:
		return vmFlushBuckets[bucket]
	default:
		return 0
	}
}

// DecodeVMArg2 maps a discrete neural arg2 bucket into the opcode's native range.
func DecodeVMArg2(op asn_bypass.VMOpcode, bucket int) int {
	if bucket < 0 || bucket >= VMArg2Buckets {
		bucket = 0
	}
	v := vmArg2Values[bucket]
	if op == asn_bypass.OpSplitRecordTCP {
		if v == 0 {
			return 3
		}
		return v + 1
	}
	return v
}

// VMGeneratorNet is an autoregressive GRU neural network trained via adversarial
// Self-Play to invent novel BypassVM bytecode programs conditioned on 32 network
// diagnostic & sensor features.
type VMGeneratorNet struct {
	Loaded     bool
	ParamCount int

	// Context encoder: Linear(32->128) + LN + GELU + Linear(128->128) + LN + GELU
	encW1 []float32 // [128 * 32]
	encB1 []float32 // [128]
	ln1G  []float32 // [128]
	ln1B  []float32 // [128]
	encW2 []float32 // [128 * 128]
	encB2 []float32 // [128]
	ln2G  []float32 // [128]
	ln2B  []float32 // [128]

	// Context projection for each decoder step: Linear(128->64)
	ctxProjW []float32 // [64 * 128]
	ctxProjB []float32 // [64]

	// Embeddings
	opEmb     []float32 // [14 * 32] (0..12 opcodes + 13 BOS)
	anchorEmb []float32 // [13 * 16] (0..11 anchors + 12 BOS)
	stepEmb   []float32 // [9 * 16]

	// Autoregressive GRUCell(128 -> 128): gates order r, z, n (PyTorch GRUCell convention)
	gruWih []float32 // [384 * 128]
	gruBih []float32 // [384]
	gruWhh []float32 // [384 * 128]
	gruBhh []float32 // [384]

	// Step output heads
	opHeadW     []float32 // [13 * 128]
	opHeadB     []float32 // [13]
	anchorHeadW []float32 // [12 * 128]
	anchorHeadB []float32 // [12]
	arg1HeadW   []float32 // [8 * 128]
	arg1HeadB   []float32 // [8]
	arg2HeadW   []float32 // [5 * 128]
	arg2HeadB   []float32 // [5]

	// Meta head from initial context embedding: 4(scramble)+1(dropPQ)+1(dropECH)+3(pad)+7(len) = 16
	metaHeadW []float32 // [16 * 128]
	metaHeadB []float32 // [16]

	// Value / Critic head: Linear(128->64) + GELU + Linear(64->1)
	valW1 []float32 // [64 * 128]
	valB1 []float32 // [64]
	valW2 []float32 // [1 * 64]
	valB2 []float32 // [1]
}

var (
	sharedVMGenOnce sync.Once
	sharedVMGenInst *VMGeneratorNet
)

// SharedVMGenerator returns the singleton embedded neural BypassVM program generator.
func SharedVMGenerator() *VMGeneratorNet {
	sharedVMGenOnce.Do(func() {
		g, err := LoadVMGeneratorWeights(embeddedVMGenWeights)
		if err != nil {
			sharedVMGenInst = &VMGeneratorNet{}
			return
		}
		sharedVMGenInst = g
	})
	return sharedVMGenInst
}

// LoadVMGeneratorWeights parses the compact int8-quantized VMGN binary format.
func LoadVMGeneratorWeights(raw []byte) (*VMGeneratorNet, error) {
	if len(raw) < 12 || string(raw[:4]) != VMGenMagic {
		return nil, errors.New("vm_generator: invalid weight magic")
	}
	ver := binary.LittleEndian.Uint32(raw[4:8])
	if ver != 1 {
		return nil, errors.New("vm_generator: unsupported weight version")
	}
	numTensors := int(binary.LittleEndian.Uint32(raw[8:12]))
	r := bytes.NewReader(raw[12:])

	tensors := make(map[string][]float32, numTensors)
	totalParams := 0
	for i := 0; i < numTensors; i++ {
		var nameLen uint16
		if err := binary.Read(r, binary.LittleEndian, &nameLen); err != nil {
			return nil, err
		}
		nameBuf := make([]byte, nameLen)
		if _, err := r.Read(nameBuf); err != nil {
			return nil, err
		}
		var dtype uint8
		var count uint32
		if err := binary.Read(r, binary.LittleEndian, &dtype); err != nil {
			return nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &count); err != nil {
			return nil, err
		}
		out := make([]float32, count)
		if dtype == 1 {
			// int8 symmetric quantization: float32 scale + count int8 bytes
			var scale float32
			if err := binary.Read(r, binary.LittleEndian, &scale); err != nil {
				return nil, err
			}
			qbuf := make([]byte, count)
			if _, err := r.Read(qbuf); err != nil {
				return nil, err
			}
			for j := uint32(0); j < count; j++ {
				out[j] = float32(int8(qbuf[j])) * scale
			}
		} else {
			// float32 raw
			if err := binary.Read(r, binary.LittleEndian, out); err != nil {
				return nil, err
			}
		}
		tensors[string(nameBuf)] = out
		totalParams += int(count)
	}

	req := func(name string, want int) ([]float32, error) {
		t, ok := tensors[name]
		if !ok || len(t) != want {
			return nil, errors.New("vm_generator: missing or mismatched tensor " + name)
		}
		return t, nil
	}

	net := &VMGeneratorNet{ParamCount: totalParams}
	var err error
	if net.encW1, err = req("enc.0.weight", VMHiddenDim*VMFeatureDim); err != nil {
		return nil, err
	}
	if net.encB1, err = req("enc.0.bias", VMHiddenDim); err != nil {
		return nil, err
	}
	if net.ln1G, err = req("enc.1.weight", VMHiddenDim); err != nil {
		return nil, err
	}
	if net.ln1B, err = req("enc.1.bias", VMHiddenDim); err != nil {
		return nil, err
	}
	if net.encW2, err = req("enc.3.weight", VMHiddenDim*VMHiddenDim); err != nil {
		return nil, err
	}
	if net.encB2, err = req("enc.3.bias", VMHiddenDim); err != nil {
		return nil, err
	}
	if net.ln2G, err = req("enc.4.weight", VMHiddenDim); err != nil {
		return nil, err
	}
	if net.ln2B, err = req("enc.4.bias", VMHiddenDim); err != nil {
		return nil, err
	}
	if net.ctxProjW, err = req("ctx_proj.weight", VMCtxProjDim*VMHiddenDim); err != nil {
		return nil, err
	}
	if net.ctxProjB, err = req("ctx_proj.bias", VMCtxProjDim); err != nil {
		return nil, err
	}
	if net.opEmb, err = req("op_emb.weight", (int(asn_bypass.VMOpcodeCount)+1)*VMOpEmbDim); err != nil {
		return nil, err
	}
	if net.anchorEmb, err = req("anchor_emb.weight", (int(asn_bypass.VMAnchorCount)+1)*VMAnchorEmbDim); err != nil {
		return nil, err
	}
	if net.stepEmb, err = req("step_emb.weight", VMMaxGenSteps*VMStepEmbDim); err != nil {
		return nil, err
	}
	if net.gruWih, err = req("gru.weight_ih", 3*VMHiddenDim*VMGRUInDim); err != nil {
		return nil, err
	}
	if net.gruBih, err = req("gru.bias_ih", 3*VMHiddenDim); err != nil {
		return nil, err
	}
	if net.gruWhh, err = req("gru.weight_hh", 3*VMHiddenDim*VMHiddenDim); err != nil {
		return nil, err
	}
	if net.gruBhh, err = req("gru.bias_hh", 3*VMHiddenDim); err != nil {
		return nil, err
	}
	if net.opHeadW, err = req("op_head.weight", int(asn_bypass.VMOpcodeCount)*VMHiddenDim); err != nil {
		return nil, err
	}
	if net.opHeadB, err = req("op_head.bias", int(asn_bypass.VMOpcodeCount)); err != nil {
		return nil, err
	}
	if net.anchorHeadW, err = req("anchor_head.weight", int(asn_bypass.VMAnchorCount)*VMHiddenDim); err != nil {
		return nil, err
	}
	if net.anchorHeadB, err = req("anchor_head.bias", int(asn_bypass.VMAnchorCount)); err != nil {
		return nil, err
	}
	if net.arg1HeadW, err = req("arg1_head.weight", VMArg1Buckets*VMHiddenDim); err != nil {
		return nil, err
	}
	if net.arg1HeadB, err = req("arg1_head.bias", VMArg1Buckets); err != nil {
		return nil, err
	}
	if net.arg2HeadW, err = req("arg2_head.weight", VMArg2Buckets*VMHiddenDim); err != nil {
		return nil, err
	}
	if net.arg2HeadB, err = req("arg2_head.bias", VMArg2Buckets); err != nil {
		return nil, err
	}
	if net.metaHeadW, err = req("meta_head.weight", 16*VMHiddenDim); err != nil {
		return nil, err
	}
	if net.metaHeadB, err = req("meta_head.bias", 16); err != nil {
		return nil, err
	}
	if net.valW1, err = req("val_head.0.weight", 64*VMHiddenDim); err != nil {
		return nil, err
	}
	if net.valB1, err = req("val_head.0.bias", 64); err != nil {
		return nil, err
	}
	if net.valW2, err = req("val_head.2.weight", 64); err != nil {
		return nil, err
	}
	if net.valB2, err = req("val_head.2.bias", 1); err != nil {
		return nil, err
	}
	net.Loaded = true
	return net, nil
}

func vmLinear(out, x, w, b []float32, outDim, inDim int) {
	for i := 0; i < outDim; i++ {
		sum := b[i]
		row := w[i*inDim : (i+1)*inDim]
		for j := 0; j < inDim; j++ {
			sum += row[j] * x[j]
		}
		out[i] = sum
	}
}

func vmLayerNorm(x, g, b []float32) {
	n := float64(len(x))
	mean := 0.0
	for _, v := range x {
		mean += float64(v)
	}
	mean /= n
	varSum := 0.0
	for _, v := range x {
		d := float64(v) - mean
		varSum += d * d
	}
	invStd := 1.0 / math.Sqrt(varSum/n+1e-5)
	for i := range x {
		norm := (float64(x[i]) - mean) * invStd
		x[i] = float32(norm)*g[i] + b[i]
	}
}

func vmGELU(x []float32) {
	for i, v := range x {
		vf := float64(v)
		x[i] = float32(0.5 * vf * (1.0 + math.Erf(vf/math.Sqrt2)))
	}
}

func vmSigmoid(x float32) float32 {
	if x >= 0 {
		z := math.Exp(-float64(x))
		return float32(1.0 / (1.0 + z))
	}
	z := math.Exp(float64(x))
	return float32(z / (1.0 + z))
}

func (g *VMGeneratorNet) encodeContext(feat [VMFeatureDim]float32) ([]float32, []float32) {
	h1 := make([]float32, VMHiddenDim)
	vmLinear(h1, feat[:], g.encW1, g.encB1, VMHiddenDim, VMFeatureDim)
	vmLayerNorm(h1, g.ln1G, g.ln1B)
	vmGELU(h1)

	h2 := make([]float32, VMHiddenDim)
	vmLinear(h2, h1, g.encW2, g.encB2, VMHiddenDim, VMHiddenDim)
	vmLayerNorm(h2, g.ln2G, g.ln2B)
	vmGELU(h2)

	ctxProj := make([]float32, VMCtxProjDim)
	vmLinear(ctxProj, h2, g.ctxProjW, g.ctxProjB, VMCtxProjDim, VMHiddenDim)
	return h2, ctxProj
}

func (g *VMGeneratorNet) gruStep(x, h []float32) []float32 {
	gi := make([]float32, 3*VMHiddenDim)
	gh := make([]float32, 3*VMHiddenDim)
	vmLinear(gi, x, g.gruWih, g.gruBih, 3*VMHiddenDim, VMGRUInDim)
	vmLinear(gh, h, g.gruWhh, g.gruBhh, 3*VMHiddenDim, VMHiddenDim)

	next := make([]float32, VMHiddenDim)
	for i := 0; i < VMHiddenDim; i++ {
		r := vmSigmoid(gi[i] + gh[i])
		z := vmSigmoid(gi[VMHiddenDim+i] + gh[VMHiddenDim+i])
		n := float32(math.Tanh(float64(gi[2*VMHiddenDim+i] + r*gh[2*VMHiddenDim+i])))
		next[i] = (1.0-z)*n + z*h[i]
	}
	return next
}

func (g *VMGeneratorNet) evalValue(h []float32) float64 {
	mid := make([]float32, 64)
	vmLinear(mid, h, g.valW1, g.valB1, 64, VMHiddenDim)
	vmGELU(mid)
	out := make([]float32, 1)
	vmLinear(out, mid, g.valW2, g.valB2, 1, 64)
	return float64(vmSigmoid(out[0]))
}

func sampleLogits(logits []float32, temp float64, rng *mrand.Rand) int {
	if len(logits) == 0 {
		return 0
	}
	if temp <= 0.05 || rng == nil {
		best := 0
		for i := 1; i < len(logits); i++ {
			if logits[i] > logits[best] {
				best = i
			}
		}
		return best
	}
	maxL := float64(logits[0])
	for _, v := range logits[1:] {
		if float64(v) > maxL {
			maxL = float64(v)
		}
	}
	probs := make([]float64, len(logits))
	sum := 0.0
	for i, v := range logits {
		if float64(v) < -1e8 {
			continue
		}
		p := math.Exp((float64(v) - maxL) / temp)
		probs[i] = p
		sum += p
	}
	if sum <= 0 {
		return 0
	}
	r := rng.Float64() * sum
	acc := 0.0
	for i, p := range probs {
		acc += p
		if r <= acc {
			return i
		}
	}
	return len(logits) - 1
}

// Generate synthesizes a fresh, capability-compliant BypassVM program using the
// autoregressive GRU neural generator along with the critic's predicted survival.
func (g *VMGeneratorNet) Generate(feat [VMFeatureDim]float32, caps asn_bypass.VMCaps, temp float64, rng *mrand.Rand) (*asn_bypass.VMProgram, float64) {
	if g == nil || !g.Loaded {
		return nil, 0.5
	}
	h, ctxProj := g.encodeContext(feat)

	// Predict program-level TLS metadata.
	meta := make([]float32, 16)
	vmLinear(meta, h, g.metaHeadW, g.metaHeadB, 16, VMHiddenDim)
	scramble := sampleLogits(meta[0:4], temp, rng)
	pDropPQ := float64(vmSigmoid(meta[4]))
	pDropECH := float64(vmSigmoid(meta[5]))
	padIdx := sampleLogits(meta[6:9], temp, rng)
	lenIdx := sampleLogits(meta[9:16], temp, rng) // 0..6 -> 3..9 ops
	nSteps := 3 + lenIdx
	if nSteps > VMMaxGenSteps {
		nSteps = VMMaxGenSteps
	}

	dropPQ := pDropPQ > 0.5
	dropECH := pDropECH > 0.5
	if rng != nil && temp > 0.2 {
		dropPQ = rng.Float64() < pDropPQ
		dropECH = rng.Float64() < pDropECH
	}
	padTarget := 0
	if padIdx == 1 {
		padTarget = 1520
	} else if padIdx == 2 {
		padTarget = 1620
	}

	prevOp := int(asn_bypass.VMOpcodeCount) // BOS
	prevAnchor := int(asn_bypass.VMAnchorCount) // BOS
	ops := make([]asn_bypass.VMInst, 0, nSteps)

	seenVer := false
	seenBuf := false
	seenJitter := false
	seenCut := false
	oobCount := 0

	inBuf := make([]float32, VMGRUInDim)
	opLogits := make([]float32, asn_bypass.VMOpcodeCount)
	ancLogits := make([]float32, asn_bypass.VMAnchorCount)
	a1Logits := make([]float32, VMArg1Buckets)
	a2Logits := make([]float32, VMArg2Buckets)

	for step := 0; step < nSteps; step++ {
		copy(inBuf[0:VMOpEmbDim], g.opEmb[prevOp*VMOpEmbDim:(prevOp+1)*VMOpEmbDim])
		copy(inBuf[VMOpEmbDim:VMOpEmbDim+VMAnchorEmbDim], g.anchorEmb[prevAnchor*VMAnchorEmbDim:(prevAnchor+1)*VMAnchorEmbDim])
		copy(inBuf[VMOpEmbDim+VMAnchorEmbDim:VMOpEmbDim+VMAnchorEmbDim+VMStepEmbDim], g.stepEmb[step*VMStepEmbDim:(step+1)*VMStepEmbDim])
		copy(inBuf[VMOpEmbDim+VMAnchorEmbDim+VMStepEmbDim:], ctxProj)

		h = g.gruStep(inBuf, h)

		vmLinear(opLogits, h, g.opHeadW, g.opHeadB, int(asn_bypass.VMOpcodeCount), VMHiddenDim)
		// Mask out forbidden / capability-unsupported / semantically redundant opcodes.
		opLogits[asn_bypass.OpNop] = -1e9
		for op := asn_bypass.VMOpcode(1); op < asn_bypass.VMOpcodeCount; op++ {
			if caps&op.RequiresCap() == 0 {
				opLogits[op] = -1e9
			}
		}
		if seenVer {
			opLogits[asn_bypass.OpSetRecordVer] = -1e9
		}
		if seenBuf {
			opLogits[asn_bypass.OpSetSndBuf] = -1e9
		}
		if seenJitter {
			opLogits[asn_bypass.OpJitter] = -1e9
		}
		if !seenCut || oobCount >= 2 {
			// OOB requires prior bytes on wire and max 2 per program.
			opLogits[asn_bypass.OpSendOOB] = -1e9
		}
		if step < nSteps-1 {
			// Discourage premature flush on step 0.
			if step == 0 {
				opLogits[asn_bypass.OpFlushRest] = -1e9
			}
		} else {
			// Last step strongly prefers FlushRest if nothing flushed yet.
			opLogits[asn_bypass.OpFlushRest] += 2.0
		}

		chosenOp := asn_bypass.VMOpcode(sampleLogits(opLogits, temp, rng))
		vmLinear(ancLogits, h, g.anchorHeadW, g.anchorHeadB, int(asn_bypass.VMAnchorCount), VMHiddenDim)
		chosenAnchor := asn_bypass.VMAnchor(sampleLogits(ancLogits, temp, rng))
		vmLinear(a1Logits, h, g.arg1HeadW, g.arg1HeadB, VMArg1Buckets, VMHiddenDim)
		chosenA1 := sampleLogits(a1Logits, temp, rng)
		vmLinear(a2Logits, h, g.arg2HeadW, g.arg2HeadB, VMArg2Buckets, VMHiddenDim)
		chosenA2 := sampleLogits(a2Logits, temp, rng)

		inst := asn_bypass.VMInst{
			Op:     chosenOp,
			Anchor: chosenAnchor,
			Arg1:   DecodeVMArg1(chosenOp, chosenA1),
			Arg2:   DecodeVMArg2(chosenOp, chosenA2),
		}
		ops = append(ops, inst)

		switch chosenOp {
		case asn_bypass.OpSetRecordVer:
			seenVer = true
		case asn_bypass.OpSetSndBuf:
			seenBuf = true
		case asn_bypass.OpJitter:
			seenJitter = true
		case asn_bypass.OpSendOOB:
			oobCount++
		case asn_bypass.OpCutTLS, asn_bypass.OpCutTCP, asn_bypass.OpSplitRecordTCP, asn_bypass.OpMicroBurst:
			seenCut = true
		case asn_bypass.OpFlushRest:
			prevOp = int(chosenOp)
			prevAnchor = int(chosenAnchor)
			goto doneGen
		}
		prevOp = int(chosenOp)
		prevAnchor = int(chosenAnchor)
	}

doneGen:
	predSurv := g.evalValue(h)
	prog := (&asn_bypass.VMProgram{
		Version:   1,
		Origin:    "vm-gen",
		Ops:       ops,
		Scramble:  scramble,
		DropPQ:    dropPQ,
		DropECH:   dropECH,
		PadTarget: padTarget,
	}).Sanitize(caps)
	return prog, predSurv
}
