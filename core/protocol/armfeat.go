package protocol

import (
	"math"

	"github.com/nekoskin/whispera/core/asn_bypass"
)

const armDeliveryDims = 5

const armGeneDeliveryDims = 13

const armBudgetNorm = 8

func ArmFeatureLen(presets int) int { return presets + armDeliveryDims }

func GeneFeatureLen(presets int) int { return presets + armGeneDeliveryDims }

func fragBudgetFeature(budget int) float64 {
	if budget < 1 {
		budget = 1
	}
	return math.Log2(float64(budget)) / math.Log2(armBudgetNorm)
}

func ArmFeatures(preset, budget int, dropPQ, migrate, shaped, hold bool, presets int) []float64 {
	f := make([]float64, ArmFeatureLen(presets))
	if preset >= 0 && preset < presets {
		f[preset] = 1
	}
	f[presets] = fragBudgetFeature(budget)
	f[presets+1] = indicator(dropPQ)
	f[presets+2] = indicator(migrate)
	f[presets+3] = indicator(shaped)
	f[presets+4] = indicator(hold)
	return f
}

func JointArmFeatures(arm, presets int) []float64 {
	preset, budget := JointArmParts(arm, presets)
	return ArmFeatures(preset, budget, JointArmDropPQ(arm, presets), JointArmMigrates(arm, presets), JointArmShaped(arm, presets),
		JointArmHolds(arm, presets), presets)
}

func ArmGene(arm, presets int) Gene {
	preset, budget := JointArmParts(arm, presets)
	return Gene{
		Ident:     preset,
		Records:   budget,
		SplitMode: asn_bypass.SplitModeRecord,
		SplitPos:  asn_bypass.SplitPosAuto,
		DropPQ:    JointArmDropPQ(arm, presets),
		PadToMSS:  JointArmShaped(arm, presets),
	}
}

func GeneFeatures(g Gene, presets int) []float64 {
	f := make([]float64, GeneFeatureLen(presets))
	if presets > 0 {
		ident := g.Ident % presets
		if ident < 0 {
			ident += presets
		}
		f[ident] = 1
	}
	rec := g.Records
	if rec < 1 {
		rec = 1
	}
	if rec > geneMaxRecords {
		rec = geneMaxRecords
	}
	f[presets] = math.Log2(float64(rec)) / math.Log2(geneMaxRecords)
	f[presets+1] = indicator(g.DropPQ)
	mode := g.SplitMode
	if mode < 0 || mode >= geneSplitModes {
		mode = asn_bypass.SplitModeRecord
	}
	f[presets+2+mode] = 1
	pos := g.SplitPos
	if pos < 0 || pos >= geneSplitPositions {
		pos = asn_bypass.SplitPosAuto
	}
	f[presets+5+pos] = 1
	pause := math.Min(math.Max(float64(g.PauseMs), 0), float64(geneMaxPause))
	f[presets+10] = pause / float64(geneMaxPause)
	f[presets+11] = indicator(g.DropECH)
	f[presets+12] = indicator(g.PadToMSS)
	return f
}

func geneArchetypes() []Gene {
	return []Gene{
		{Ident: 0, Records: 1, PauseMs: 0, SplitMode: asn_bypass.SplitModeRecord, SplitPos: asn_bypass.SplitPosAuto},
		{Ident: 0, Records: 2, PauseMs: 0, SplitMode: asn_bypass.SplitModeRecord, SplitPos: asn_bypass.SplitPosAuto},
		{Ident: 0, Records: 4, PauseMs: 0, SplitMode: asn_bypass.SplitModeRecord, SplitPos: asn_bypass.SplitPosAuto},
		{Ident: 0, Records: 8, PauseMs: 0, SplitMode: asn_bypass.SplitModeRecord, SplitPos: asn_bypass.SplitPosAuto},
		{Ident: 0, Records: 1, PauseMs: 0, SplitMode: asn_bypass.SplitModeRecord, SplitPos: asn_bypass.SplitPosAuto, DropPQ: true},
		{Ident: 0, Records: 2, PauseMs: 0, SplitMode: asn_bypass.SplitModeRecord, SplitPos: asn_bypass.SplitPosMSSCross, DropPQ: true, PadToMSS: true},
		{Ident: 0, Records: 2, PauseMs: 5, SplitMode: asn_bypass.SplitModeRecord, SplitPos: asn_bypass.SplitPosEarly, DropECH: true},
		{Ident: 0, Records: 2, PauseMs: 0, SplitMode: asn_bypass.SplitModeRecord, SplitPos: asn_bypass.SplitPosLate},
		{Ident: 0, Records: 2, PauseMs: 0, SplitMode: asn_bypass.SplitModeTCP, SplitPos: asn_bypass.SplitPosAuto},
		{Ident: 0, Records: 2, PauseMs: 0, SplitMode: asn_bypass.SplitModeTCP, SplitPos: asn_bypass.SplitPosMidSNI},
		{Ident: 0, Records: 2, PauseMs: 5, SplitMode: asn_bypass.SplitModeTCP, SplitPos: asn_bypass.SplitPosMidSNI},
		{Ident: 0, Records: 2, PauseMs: 0, SplitMode: asn_bypass.SplitModeTCP, SplitPos: asn_bypass.SplitPosEarly},
		{Ident: 0, Records: 2, PauseMs: 0, SplitMode: asn_bypass.SplitModeTCP, SplitPos: asn_bypass.SplitPosMSSCross},
		{Ident: 0, Records: 2, PauseMs: 10, SplitMode: asn_bypass.SplitModeTCP, SplitPos: asn_bypass.SplitPosMSSCross, DropECH: true},
		{Ident: 0, Records: 2, PauseMs: 0, SplitMode: asn_bypass.SplitModeTCP, SplitPos: asn_bypass.SplitPosMidSNI, DropPQ: true},
		{Ident: 0, Records: 4, PauseMs: 5, SplitMode: asn_bypass.SplitModeTCP, SplitPos: asn_bypass.SplitPosLate, PadToMSS: true},
		{Ident: 0, Records: 2, PauseMs: 0, SplitMode: asn_bypass.SplitModeMixed, SplitPos: asn_bypass.SplitPosMidSNI},
		{Ident: 0, Records: 2, PauseMs: 5, SplitMode: asn_bypass.SplitModeMixed, SplitPos: asn_bypass.SplitPosMSSCross},
		{Ident: 0, Records: 2, PauseMs: 10, SplitMode: asn_bypass.SplitModeMixed, SplitPos: asn_bypass.SplitPosEarly, DropECH: true},
		{Ident: 0, Records: 2, PauseMs: 5, SplitMode: asn_bypass.SplitModeMixed, SplitPos: asn_bypass.SplitPosMSSCross, DropPQ: true, PadToMSS: true},
		{Ident: 0, Records: 3, PauseMs: 10, SplitMode: asn_bypass.SplitModeMixed, SplitPos: asn_bypass.SplitPosMidSNI, DropECH: true, PadToMSS: true},
		{Ident: 0, Records: 1, PauseMs: 10, SplitMode: asn_bypass.SplitModeRecord, SplitPos: asn_bypass.SplitPosAuto, PadToMSS: true},
		{Ident: 0, Records: 2, PauseMs: 15, SplitMode: asn_bypass.SplitModeTCP, SplitPos: asn_bypass.SplitPosMidSNI, PadToMSS: true},
		{Ident: 0, Records: 2, PauseMs: 5, SplitMode: asn_bypass.SplitModeRecord, SplitPos: asn_bypass.SplitPosMSSCross, DropPQ: true, DropECH: true},
	}
}

func geneClassAffinity(c CensorClass, g Gene) float64 {
	switch c {
	case CensorNone:
		s := 0.94
		if g.PauseMs > 0 {
			s -= 0.06
		}
		if g.PadToMSS {
			s -= 0.04
		}
		if g.Records > 2 {
			s -= 0.04
		}
		return s
	case CensorStatelessSNI:
		if g.SplitMode == asn_bypass.SplitModeTCP || g.SplitMode == asn_bypass.SplitModeMixed {
			if g.SplitPos == asn_bypass.SplitPosMidSNI || g.SplitPos == asn_bypass.SplitPosMSSCross || g.SplitPos == asn_bypass.SplitPosEarly {
				return 0.95
			}
			return 0.85
		}
		if g.Records >= 2 {
			return 0.65
		}
		return 0.05
	case CensorBigHello:
		if g.DropPQ {
			return 0.95
		}
		if g.SplitMode == asn_bypass.SplitModeTCP || g.SplitMode == asn_bypass.SplitModeMixed {
			return 0.40
		}
		return 0.05
	case CensorFingerprint:
		s := 0.30
		if g.DropECH {
			s += 0.25
		}
		if g.PadToMSS {
			s += 0.15
		}
		if g.SplitMode == asn_bypass.SplitModeMixed || g.SplitMode == asn_bypass.SplitModeTCP {
			s += 0.20
		}
		return math.Min(s, 0.92)
	case CensorFragDetect:
		if g.SplitMode == asn_bypass.SplitModeTCP {
			return 0.92
		}
		if g.Records <= 1 {
			return 0.90
		}
		if g.Records <= 2 && g.SplitMode == asn_bypass.SplitModeMixed {
			return 0.55
		}
		return 0.08
	case CensorBurstFreeze:
		s := 0.15
		if g.PauseMs >= 5 {
			s += 0.45
		}
		if g.PauseMs >= 10 {
			s += 0.15
		}
		if g.SplitMode == asn_bypass.SplitModeTCP || g.SplitMode == asn_bypass.SplitModeMixed {
			s += 0.15
		}
		return math.Min(s, 0.92)
	case CensorVolumeCap:
		s := 0.78
		if g.Records <= 2 && g.PauseMs == 0 {
			s = 0.85
		}
		return s
	case CensorVoiceTiming:
		s := 0.25
		if g.PadToMSS {
			s += 0.35
		}
		if g.PauseMs > 0 {
			s += 0.25
		}
		return math.Min(s, 0.90)
	default:
		return 0.5
	}
}

func geneBankSpec(presets int) (feats [][]float64, affinity [][]float64) {
	bank := geneArchetypes()
	feats = make([][]float64, len(bank))
	for i, g := range bank {
		feats[i] = GeneFeatures(g, presets)
	}
	affinity = make([][]float64, polDiagClasses)
	for c := CensorClass(0); c < polDiagClasses; c++ {
		row := make([]float64, len(bank))
		for i, g := range bank {
			row[i] = geneClassAffinity(c, g)
		}
		affinity[c] = row
	}
	return feats, affinity
}
