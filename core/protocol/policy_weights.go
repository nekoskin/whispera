package protocol

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"os"
	"strings"
)

const (
	polEmbd         = 96
	polHead         = 6
	polBlock        = 32
	polLayer        = 4
	polArms         = 320
	polFeatDim      = 10
	polConvCh       = 48
	polConvKernel   = 3
	polPacketHidden = 48
	polHeadHidden   = 64
	polGeneFeatDim  = 18
	polGenActionDim = 17 // 3 splitMode + 5 splitPos + 4 records + 1 pause + 3 flags + 1 value
	polSigActionDim = 7  // polymorphic anti-signature controls: splitJit, pauseJit, padJit, ja4Rot, openMask, sniBlend, decoy
)

const (
	polBinMagic     = "WPWB"
	polBinVersionV1 = uint32(1)
	polBinVersion   = uint32(2)

	matEncodingF32  = uint8(0)
	matEncodingInt8 = uint8(1)
)

//go:embed policy_weights.bin
var shippedWeightsBin []byte

var (
	polAnchor     = 0.01
	shippedParams *polParams
	shippedNov    polNovelty
)

func init() {
	if len(shippedWeightsBin) == 0 {
		shippedParams = zeroPolParams()
		return
	}
	p, nov, anchor, err := decodeBinaryWeights(shippedWeightsBin)
	if err != nil {
		if os.Getenv("WHISPERA_ALLOW_BOOTSTRAP_WEIGHTS") == "1" {
			shippedParams = zeroPolParams()
			return
		}
		panic("whispera: invalid embedded policy_weights.bin: " + err.Error())
	}
	shippedParams = p
	shippedNov = nov
	polAnchor = anchor
}

func makeMat(rows, cols int) [][]float64 {
	m := make([][]float64, rows)
	for i := range m {
		m[i] = make([]float64, cols)
	}
	return m
}

func zeroPolParams() *polParams {
	h := polHiddenScale * polEmbd
	p := &polParams{
		arm:        makeMat(polArms, polEmbd),
		win:        makeMat(polEmbd, polFeatDim),
		outcome:    makeMat(int(polOutcomes), polEmbd),
		wire:       makeMat(polEmbd, polWireDims),
		meas:       makeMat(polEmbd, polMeasDims),
		pkt:        makeMat(polEmbd, polPacketFeat),
		pktTail:    makeMat(polEmbd, polPacketFeat),
		gapIn:      makeMat(polEmbd, 1),
		slowIn:     makeMat(polEmbd, 1),
		gapQuery:   makeMat(polEmbd, 1),
		chainQuery: makeMat(polEmbd, polChainDims),
		bosIn:      makeMat(1, polEmbd),
		wpe:        makeMat(polBlock, polEmbd),
		recent:     makeMat(1, polRecentDims),
		clock:      makeMat(polEmbd, polClockDims),
		clockQuery: makeMat(polEmbd, polClockDims),
		hourQuery:  makeMat(polEmbd, polHourDims),
		netQuery:   makeMat(polEmbd, polNetDims),
		check:      makeMat(1, polEmbd),
		checkBias:  makeMat(1, 1),
		geneIn:     makeMat(polEmbd, polGeneFeatDim),
		convW:      makeMat(polConvCh, polConvKernel*polPacketDims),
		convB:      makeMat(1, polConvCh),
		diagHCtx:   makeMat(polHeadHidden, polEmbd),
		diagHPkt:   makeMat(polHeadHidden, 2*polPacketFeat),
		diagHBias:  makeMat(1, polHeadHidden),
		diagCtx:    makeMat(int(polDiagClasses), polHeadHidden),
		diagBias:   makeMat(1, int(polDiagClasses)),
		modeH:      makeMat(polHeadHidden, polEmbd),
		modeHBias:  makeMat(1, polHeadHidden),
		capW:       makeMat(polCapDims, polHeadHidden),
		capBias:    makeMat(1, polCapDims),
		modeW:      makeMat(polModeDims, polHeadHidden),
		modeBias:   makeMat(1, polModeDims),
		shiftW:     makeMat(polShiftDims, polHeadHidden),
		shiftBias:  makeMat(1, polShiftDims),
		ctrlH:      makeMat(polHeadHidden, polEmbd),
		ctrlHBias:  makeMat(1, polHeadHidden),
		shapeW:     makeMat(polShapeDims, polHeadHidden),
		shapeBias:  makeMat(1, polShapeDims),
		thrW:       makeMat(polThrDims, polHeadHidden),
		thrBias:    makeMat(1, polThrDims),
		camoW:      makeMat(polCamoDims, polHeadHidden),
		camoBias:   makeMat(1, polCamoDims),
		genH:       makeMat(polHeadHidden, polEmbd),
		genHBias:   makeMat(1, polHeadHidden),
		genW:       makeMat(polGenActionDim, polHeadHidden),
		genBias:    makeMat(1, polGenActionDim),
		sigH:       makeMat(polHeadHidden, polEmbd),
		sigHBias:   makeMat(1, polHeadHidden),
		sigW:       makeMat(polSigActionDim, polHeadHidden),
		sigBias:    makeMat(1, polSigActionDim),
		layers:     make([]polLayerParams, polLayer),
		gru:        make([]polGRUParams, polGRUCells),
	}
	for l := range p.layers {
		p.layers[l] = polLayerParams{
			wq: makeMat(polEmbd, polEmbd), wk: makeMat(polEmbd, polEmbd),
			wv: makeMat(polEmbd, polEmbd), wo: makeMat(polEmbd, polEmbd),
			fc1: makeMat(h, polEmbd), fc2: makeMat(polEmbd, h),
		}
	}
	for cell := range p.gru {
		layer := cell / len(polGRUDirections)
		width := polConvCh
		if layer > 0 {
			width = 2 * polPacketHidden
		}
		p.gru[cell] = polGRUParams{
			ih:  makeMat(polGRUGates*polPacketHidden, width),
			hh:  makeMat(polGRUGates*polPacketHidden, polPacketHidden),
			bih: makeMat(1, polGRUGates*polPacketHidden),
			bhh: makeMat(1, polGRUGates*polPacketHidden),
		}
	}
	return p
}

func shouldQuantizeMat(name string, rows, cols int) bool {
	if strings.HasPrefix(name, "novelty.") {
		return false
	}
	return rows*cols >= 256
}

func encodeBinaryWeights(f FittedPolicy) ([]byte, error) {
	if f.p == nil {
		return nil, errors.New("whispera: nil policy params")
	}
	type namedMat struct {
		name string
		m    [][]float64
	}
	var all []namedMat
	f.p.each(func(name string, m [][]float64) {
		all = append(all, namedMat{name: name, m: m})
	})
	novMats := []namedMat{
		{"novelty.opening.mean", f.novelty.Opening.Mean},
		{"novelty.opening.precision", f.novelty.Opening.Precision},
		{"novelty.opening.bar", polRowOf(f.novelty.Opening.Bar)},
		{"novelty.tail.mean", f.novelty.Tail.Mean},
		{"novelty.tail.precision", f.novelty.Tail.Precision},
		{"novelty.tail.bar", polRowOf(f.novelty.Tail.Bar)},
	}
	for _, nm := range novMats {
		if len(nm.m) > 0 {
			all = append(all, nm)
		}
	}

	var buf bytes.Buffer
	buf.WriteString(polBinMagic)
	_ = binary.Write(&buf, binary.LittleEndian, polBinVersion)
	_ = binary.Write(&buf, binary.LittleEndian, f.anchor)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(all)))

	for _, nm := range all {
		rows := len(nm.m)
		cols := 0
		if rows > 0 {
			cols = len(nm.m[0])
		}
		for i := 0; i < rows; i++ {
			if len(nm.m[i]) != cols {
				return nil, fmt.Errorf("whispera: ragged matrix %s", nm.name)
			}
		}
		_ = binary.Write(&buf, binary.LittleEndian, uint16(len(nm.name)))
		buf.WriteString(nm.name)
		_ = binary.Write(&buf, binary.LittleEndian, uint32(rows))
		_ = binary.Write(&buf, binary.LittleEndian, uint32(cols))

		if shouldQuantizeMat(nm.name, rows, cols) {
			buf.WriteByte(matEncodingInt8)
			qm := quantizeMat(nm.m)
			for i := 0; i < rows; i++ {
				_ = binary.Write(&buf, binary.LittleEndian, math.Float32bits(qm.scale[i]))
			}
			raw := make([]byte, len(qm.data))
			for idx, v := range qm.data {
				raw[idx] = byte(v)
			}
			buf.Write(raw)
		} else {
			buf.WriteByte(matEncodingF32)
			for i := 0; i < rows; i++ {
				for j := 0; j < cols; j++ {
					_ = binary.Write(&buf, binary.LittleEndian, math.Float32bits(float32(nm.m[i][j])))
				}
			}
		}
	}
	return buf.Bytes(), nil
}

func decodeBinaryWeights(data []byte) (*polParams, polNovelty, float64, error) {
	if len(data) < 4+4+8+4 || string(data[:4]) != polBinMagic {
		return nil, polNovelty{}, 0, errors.New("bad magic")
	}
	r := bytes.NewReader(data[4:])
	var ver uint32
	var anchor float64
	var count uint32
	if err := binary.Read(r, binary.LittleEndian, &ver); err != nil {
		return nil, polNovelty{}, 0, err
	}
	if ver != polBinVersionV1 && ver != polBinVersion {
		return nil, polNovelty{}, 0, fmt.Errorf("unsupported weights version %d", ver)
	}
	if err := binary.Read(r, binary.LittleEndian, &anchor); err != nil {
		return nil, polNovelty{}, 0, err
	}
	if err := binary.Read(r, binary.LittleEndian, &count); err != nil {
		return nil, polNovelty{}, 0, err
	}
	if count > 512 {
		return nil, polNovelty{}, 0, errors.New("too many matrices")
	}

	mats := make(map[string][][]float64, count)
	for i := uint32(0); i < count; i++ {
		var nameLen uint16
		if err := binary.Read(r, binary.LittleEndian, &nameLen); err != nil {
			return nil, polNovelty{}, 0, err
		}
		nameBytes := make([]byte, nameLen)
		if _, err := r.Read(nameBytes); err != nil {
			return nil, polNovelty{}, 0, err
		}
		var rows, cols uint32
		if err := binary.Read(r, binary.LittleEndian, &rows); err != nil {
			return nil, polNovelty{}, 0, err
		}
		if err := binary.Read(r, binary.LittleEndian, &cols); err != nil {
			return nil, polNovelty{}, 0, err
		}
		if rows > 4096 || cols > 4096 {
			return nil, polNovelty{}, 0, fmt.Errorf("matrix %s dimensions out of range", string(nameBytes))
		}
		enc := matEncodingF32
		if ver >= polBinVersion {
			b, err := r.ReadByte()
			if err != nil {
				return nil, polNovelty{}, 0, err
			}
			enc = b
		}
		var m [][]float64
		switch enc {
		case matEncodingInt8:
			qm := qMat{
				rows:  int(rows),
				cols:  int(cols),
				data:  make([]int8, int(rows)*int(cols)),
				scale: make([]float32, int(rows)),
			}
			for row := 0; row < int(rows); row++ {
				var bits uint32
				if err := binary.Read(r, binary.LittleEndian, &bits); err != nil {
					return nil, polNovelty{}, 0, err
				}
				sc := math.Float32frombits(bits)
				if math.IsNaN(float64(sc)) || math.IsInf(float64(sc), 0) {
					return nil, polNovelty{}, 0, fmt.Errorf("non-finite scale in %s", string(nameBytes))
				}
				qm.scale[row] = sc
			}
			raw := make([]byte, len(qm.data))
			if _, err := r.Read(raw); err != nil {
				return nil, polNovelty{}, 0, err
			}
			for idx, b := range raw {
				qm.data[idx] = int8(b)
			}
			m = qm.dequantize()
		case matEncodingF32:
			m = make([][]float64, rows)
			for row := uint32(0); row < rows; row++ {
				m[row] = make([]float64, cols)
				for col := uint32(0); col < cols; col++ {
					var bits uint32
					if err := binary.Read(r, binary.LittleEndian, &bits); err != nil {
						return nil, polNovelty{}, 0, err
					}
					v := float64(math.Float32frombits(bits))
					if math.IsNaN(v) || math.IsInf(v, 0) {
						return nil, polNovelty{}, 0, fmt.Errorf("non-finite weight in %s", string(nameBytes))
					}
					m[row][col] = v
				}
			}
		default:
			return nil, polNovelty{}, 0, fmt.Errorf("unknown encoding %d in %s", enc, string(nameBytes))
		}
		mats[string(nameBytes)] = m
	}

	p := zeroPolParams()
	ok := true
	p.each(func(name string, dst [][]float64) {
		src, found := mats[name]
		if !found || len(src) != len(dst) {
			ok = false
			return
		}
		for row := range dst {
			if len(src[row]) != len(dst[row]) {
				ok = false
				return
			}
			copy(dst[row], src[row])
		}
	})
	if !ok {
		return nil, polNovelty{}, 0, errors.New("matrix shape mismatch")
	}

	nov := polNovelty{
		Opening: packetGaussians{
			Mean:      mats["novelty.opening.mean"],
			Precision: mats["novelty.opening.precision"],
			Bar:       polFirstRow(mats["novelty.opening.bar"]),
		},
		Tail: packetGaussians{
			Mean:      mats["novelty.tail.mean"],
			Precision: mats["novelty.tail.precision"],
			Bar:       polFirstRow(mats["novelty.tail.bar"]),
		},
	}
	return p, nov, anchor, nil
}
