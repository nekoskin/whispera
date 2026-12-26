package fingerprint

import (
	utls "github.com/refraction-networking/utls"
)

// ScrambleClientHello transforms the ClientHello extension layout to evade
// DPI engines with fixed inspection windows or static JA3/JA4 fingerprints.
// RFC 8446 requires pre_shared_key (41) to remain the very last extension.
//
// Modes:
//   0: unchanged
//   1: move SNI extension toward the end (right before padding/PSK)
//   2: push SNI past early DPI inspection windows via a pre-SNI padding block
//   3: Chrome-style extension permutation (keeping PSK last) + optional padTarget
func isPSKExt(e utls.TLSExtension) bool {
	if _, ok := e.(utls.PreSharedKeyExtension); ok {
		return true
	}
	if t, ok := extType(e); ok && t == extPreSharedKey {
		return true
	}
	return false
}

// EnsurePSKLast enforces RFC 8446 §4.2.11: if a PreSharedKeyExtension is
// present in spec.Extensions, it must be the very last extension, otherwise
// utls.UConn.ApplyPreset panics inside checkSessionExts.
func EnsurePSKLast(spec *utls.ClientHelloSpec) {
	if spec == nil || len(spec.Extensions) < 2 {
		return
	}
	var psk utls.TLSExtension
	exts := make([]utls.TLSExtension, 0, len(spec.Extensions))
	for _, e := range spec.Extensions {
		if isPSKExt(e) {
			psk = e
			continue
		}
		exts = append(exts, e)
	}
	if psk != nil {
		exts = append(exts, psk)
		spec.Extensions = exts
	}
}

func ScrambleClientHello(spec *utls.ClientHelloSpec, mode int, padTarget int) {
	if spec == nil {
		return
	}
	if mode <= 0 && padTarget <= 0 {
		return
	}

	// Detach trailing PreSharedKey if present so we never violate RFC 8446.
	var psk utls.TLSExtension
	exts := make([]utls.TLSExtension, 0, len(spec.Extensions)+1)
	for _, e := range spec.Extensions {
		if isPSKExt(e) {
			psk = e
			continue
		}
		exts = append(exts, e)
	}

	switch mode {
	case 1:
		// Move SNI extension right before trailing padding/PSK so shallow
		// parsers looking only at the opening bytes miss it.
		var sniExt utls.TLSExtension
		var padExt utls.TLSExtension
		rest := make([]utls.TLSExtension, 0, len(exts))
		for _, e := range exts {
			if _, ok := e.(*utls.SNIExtension); ok && sniExt == nil {
				sniExt = e
				continue
			}
			if _, ok := e.(*utls.UtlsPaddingExtension); ok && padExt == nil {
				padExt = e
				continue
			}
			rest = append(rest, e)
		}
		if sniExt != nil {
			rest = append(rest, sniExt)
		}
		if padExt != nil {
			rest = append(rest, padExt)
		}
		exts = rest

	case 2:
		// Insert a real RFC 7685 padding extension BEFORE SNI so SNI is pushed
		// deeper into the ClientHello (optionally crossing the first segment).
		padLen := 224
		if padTarget >= 512 && padTarget <= 1800 {
			padLen = padTarget / 3
		}
		if padLen > 600 {
			padLen = 600
		}
		prePad := &utls.UtlsPaddingExtension{PaddingLen: padLen, WillPad: true}
		out := make([]utls.TLSExtension, 0, len(exts)+1)
		inserted := false
		for _, e := range exts {
			if _, ok := e.(*utls.UtlsPaddingExtension); ok {
				// Avoid duplicate TLS extension type 21 (padding).
				continue
			}
			if _, ok := e.(*utls.SNIExtension); ok && !inserted {
				out = append(out, prePad)
				inserted = true
			}
			out = append(out, e)
		}
		if !inserted {
			out = append(out, prePad)
		}
		exts = out

	case 3:
		// Chrome-style randomized permutation while keeping GREASE/PSK safe.
		exts = utls.ShuffleChromeTLSExtensions(exts)
	}

	if psk != nil {
		exts = append(exts, psk)
	}
	spec.Extensions = exts

	if padTarget > 0 && mode != 2 {
		PadClientHelloTo(spec, padTarget)
	}
	EnsurePSKLast(spec)
}
