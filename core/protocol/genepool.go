package protocol

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

func GenePoolEnabled() bool { return os.Getenv("WHISPERA_GENEPOOL") == "1" }

type Gene struct {
	Ident      int  `json:"i"`
	Records    int  `json:"r"`
	PauseMs    int  `json:"p"`
	Scramble   int  `json:"s,omitempty"`
	PhantomTTL int  `json:"t,omitempty"`
	SplitMode  int  `json:"m,omitempty"`
	SplitPos   int  `json:"x,omitempty"`
	DropPQ     bool `json:"q,omitempty"`
	DropECH    bool `json:"e,omitempty"`
	PadToMSS   bool `json:"d,omitempty"`
}

func (g Gene) String() string {
	base := fmt.Sprintf("i%d/r%d/p%dms/s%d/t%d", g.Ident, g.Records, g.PauseMs, g.Scramble, g.PhantomTTL)
	if g.SplitMode == 0 && g.SplitPos == 0 && !g.DropPQ && !g.DropECH && !g.PadToMSS {
		return base
	}
	return fmt.Sprintf("%s/m%d/x%d/q%d/e%d/d%d",
		base, g.SplitMode, g.SplitPos, boolInt(g.DropPQ), boolInt(g.DropECH), boolInt(g.PadToMSS))
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

func ParseGene(spec string) (Gene, bool) {
	g, any := Gene{}, false
	for _, part := range strings.Split(spec, "/") {
		if len(part) < 2 {
			continue
		}
		digits := part[1:]
		for len(digits) > 0 && (digits[len(digits)-1] < '0' || digits[len(digits)-1] > '9') {
			digits = digits[:len(digits)-1]
		}
		n, err := strconv.Atoi(digits)
		if err != nil {
			continue
		}
		switch part[0] {
		case 'i':
			g.Ident = n
		case 'r':
			g.Records = n
		case 'p':
			g.PauseMs = n
		case 's':
			g.Scramble = n
		case 't':
			g.PhantomTTL = n
		case 'm':
			g.SplitMode = n
		case 'x':
			g.SplitPos = n
		case 'q':
			g.DropPQ = n != 0
		case 'e':
			g.DropECH = n != 0
		case 'd':
			g.PadToMSS = n != 0
		default:
			continue
		}
		any = true
	}
	return g, any
}

func GeneArm(g Gene, presets int) int {
	if presets < 1 {
		return 0
	}
	ident := g.Ident % presets
	if ident < 0 {
		ident += presets
	}
	budget := 8
	switch {
	case g.Records <= 1:
		budget = 1
	case g.Records <= 3:
		budget = 2
	case g.Records <= 6:
		budget = 4
	}
	if arm, ok := JointArmFor(ident, budget, g.DropPQ, presets); ok {
		return arm
	}
	return 0
}
