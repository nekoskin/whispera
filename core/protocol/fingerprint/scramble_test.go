package fingerprint

import (
	"net"
	"testing"

	utls "github.com/refraction-networking/utls"
)

func TestScrambleAndSetALPNKeepPSKLastAcrossAllPresets(t *testing.T) {
	n := PresetCount()
	for idx := 0; idx < n; idx++ {
		id := PresetAt(idx)
		for _, mode := range []int{1, 2, 3} {
			for _, padTarget := range []int{0, 1560} {
				spec, err := SpecFor(id)
				if err != nil {
					t.Fatalf("SpecFor(%s): %v", id.Str(), err)
				}
				ScrambleClientHello(spec, mode, padTarget)
				SetALPN(spec, []string{"h2", "http/1.1"})
				EnsurePSKLast(spec)

				a, b := net.Pipe()
				uConn := utls.UClient(a, &utls.Config{ServerName: "medicine.yale.edu"}, utls.HelloCustom)
				if err := uConn.ApplyPreset(spec); err != nil {
					a.Close()
					b.Close()
					t.Fatalf("ApplyPreset(%s mode=%d pad=%d): %v", id.Str(), mode, padTarget, err)
				}
				if err := uConn.BuildHandshakeState(); err != nil {
					a.Close()
					b.Close()
					t.Fatalf("BuildHandshakeState(%s mode=%d pad=%d): %v", id.Str(), mode, padTarget, err)
				}
				a.Close()
				b.Close()
			}
		}
	}
}

func TestScrambleAndSetALPNWithFakePreSharedKeyNeverPanics(t *testing.T) {
	for iter := 0; iter < 30; iter++ {
		spec, err := SpecFor(PresetAt(0))
		if err != nil {
			t.Fatal(err)
		}
		// Strip existing ALPN + PSK, then append a FakePreSharedKeyExtension
		// (the exact type that triggered utls checkSessionExts panic under mode 3).
		exts := make([]utls.TLSExtension, 0, len(spec.Extensions)+1)
		for _, e := range spec.Extensions {
			if _, ok := e.(*utls.ALPNExtension); ok {
				continue
			}
			if isPSKExt(e) {
				continue
			}
			exts = append(exts, e)
		}
		exts = append(exts, &utls.FakePreSharedKeyExtension{
			Identities: []utls.PskIdentity{{Label: []byte("session-ticket"), ObfuscatedTicketAge: 42}},
			Binders:    [][]byte{make([]byte, 32)},
		})
		spec.Extensions = exts

		ScrambleClientHello(spec, 3, 1560)
		SetALPN(spec, []string{"h2", "http/1.1"})
		EnsurePSKLast(spec)

		if len(spec.Extensions) == 0 || !isPSKExt(spec.Extensions[len(spec.Extensions)-1]) {
			t.Fatalf("iter %d: PreSharedKeyExtension is not last after scramble+SetALPN", iter)
		}

		a, b := net.Pipe()
		uConn := utls.UClient(a, &utls.Config{ServerName: "medicine.yale.edu"}, utls.HelloCustom)
		if err := uConn.ApplyPreset(spec); err != nil {
			a.Close()
			b.Close()
			t.Fatalf("iter %d ApplyPreset: %v", iter, err)
		}
		a.Close()
		b.Close()
	}
}
