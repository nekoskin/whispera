package protocol

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

var (
	stateFileLocksMu sync.Mutex
	stateFileLocks   = map[string]*sync.Mutex{}
)

func lockForStatePath(path string) *sync.Mutex {
	clean := filepath.Clean(path)
	stateFileLocksMu.Lock()
	m, ok := stateFileLocks[clean]
	if !ok {
		m = &sync.Mutex{}
		stateFileLocks[clean] = m
	}
	stateFileLocksMu.Unlock()
	return m
}

// AtomicWriteFile writes data atomically to path using a unique temp file,
// fsync, per-path serialization, Windows rename retries, and a .bak copy of
// the previous valid file so crashes or concurrent saves never corrupt state.
func AtomicWriteFile(path string, data []byte, perm os.FileMode) error {
	if path == "" {
		return nil
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}

	mu := lockForStatePath(path)
	mu.Lock()
	defer mu.Unlock()

	base := filepath.Base(path)
	tmpFile, err := os.CreateTemp(dir, "."+base+".*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmpPath, perm)

	// Keep a backup of the last known good file before replacing it.
	if prev, rerr := os.ReadFile(path); rerr == nil && len(prev) > 0 {
		bakPath := path + ".bak"
		if bf, berr := os.CreateTemp(dir, "."+base+".*.bak"); berr == nil {
			bTmp := bf.Name()
			if _, werr := bf.Write(prev); werr == nil {
				_ = bf.Sync()
				_ = bf.Close()
				_ = os.Rename(bTmp, bakPath)
			} else {
				_ = bf.Close()
				_ = os.Remove(bTmp)
			}
		}
	}

	var lastErr error
	for attempt := 0; attempt < 6; attempt++ {
		if err := os.Rename(tmpPath, path); err == nil {
			cleanupTmp = false
			return nil
		} else {
			lastErr = err
			time.Sleep(time.Duration(10*(attempt+1)) * time.Millisecond)
		}
	}
	return lastErr
}

// ReadJSONWithBackup reads and unmarshals JSON from path, automatically
// falling back to path+".bak" if the primary file is missing, empty, or corrupt.
func ReadJSONWithBackup(path string, dst any) error {
	primaryErr := readJSONFile(path, dst)
	if primaryErr == nil {
		return nil
	}
	bakErr := readJSONFile(path+".bak", dst)
	if bakErr == nil {
		return nil
	}
	return primaryErr
}

func readJSONFile(path string, dst any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return os.ErrNotExist
	}
	return json.Unmarshal(data, dst)
}

const (
	tunedBinMagic   = "WPTW"
	tunedBinVersion = uint32(1)
)

// encodeBinaryTunedParams serializes online-tuned polParams in exact float64
// binary form (~2 MB instead of 5.5 MB text JSON, 50x faster to encode/decode,
// bit-exact round-trip) bound to the shipped frozen hash.
func encodeBinaryTunedParams(p *polParams, frozenHash string) []byte {
	if p == nil {
		return nil
	}
	type namedMat struct {
		name string
		m    [][]float64
	}
	var mats []namedMat
	p.each(func(name string, m [][]float64) {
		mats = append(mats, namedMat{name: name, m: m})
	})
	sort.Slice(mats, func(i, j int) bool { return mats[i].name < mats[j].name })

	var buf bytes.Buffer
	buf.Grow(2 << 20)
	buf.WriteString(tunedBinMagic)
	_ = binary.Write(&buf, binary.LittleEndian, tunedBinVersion)
	_ = binary.Write(&buf, binary.LittleEndian, uint16(len(frozenHash)))
	buf.WriteString(frozenHash)
	_ = binary.Write(&buf, binary.LittleEndian, uint32(len(mats)))
	for _, nm := range mats {
		rows := uint32(len(nm.m))
		cols := uint32(0)
		if rows > 0 {
			cols = uint32(len(nm.m[0]))
		}
		_ = binary.Write(&buf, binary.LittleEndian, uint16(len(nm.name)))
		buf.WriteString(nm.name)
		_ = binary.Write(&buf, binary.LittleEndian, rows)
		_ = binary.Write(&buf, binary.LittleEndian, cols)
		for _, row := range nm.m {
			for _, v := range row {
				_ = binary.Write(&buf, binary.LittleEndian, math.Float64bits(v))
			}
		}
	}
	return buf.Bytes()
}

func decodeBinaryTunedParams(data []byte, expectedFrozen string) (*polParams, error) {
	if len(data) < 12 || string(data[:4]) != tunedBinMagic {
		return nil, errors.New("invalid tuned weights magic")
	}
	r := bytes.NewReader(data[4:])
	var ver uint32
	if err := binary.Read(r, binary.LittleEndian, &ver); err != nil || ver != tunedBinVersion {
		return nil, fmt.Errorf("unsupported tuned weights version %d", ver)
	}
	var hashLen uint16
	if err := binary.Read(r, binary.LittleEndian, &hashLen); err != nil || hashLen > 256 {
		return nil, errors.New("bad frozen hash header")
	}
	hashBytes := make([]byte, hashLen)
	if _, err := r.Read(hashBytes); err != nil {
		return nil, err
	}
	if expectedFrozen != "" && string(hashBytes) != expectedFrozen {
		return nil, errors.New("frozen hash mismatch")
	}
	var nMats uint32
	if err := binary.Read(r, binary.LittleEndian, &nMats); err != nil || nMats == 0 || nMats > 512 {
		return nil, errors.New("invalid matrix count")
	}
	mats := make(map[string][][]float64, nMats)
	for i := uint32(0); i < nMats; i++ {
		var nameLen uint16
		if err := binary.Read(r, binary.LittleEndian, &nameLen); err != nil || nameLen == 0 || nameLen > 256 {
			return nil, errors.New("bad matrix name")
		}
		nb := make([]byte, nameLen)
		if _, err := r.Read(nb); err != nil {
			return nil, err
		}
		var rows, cols uint32
		if err := binary.Read(r, binary.LittleEndian, &rows); err != nil {
			return nil, err
		}
		if err := binary.Read(r, binary.LittleEndian, &cols); err != nil {
			return nil, err
		}
		if rows > 4096 || cols > 4096 {
			return nil, errors.New("matrix shape out of range")
		}
		m := make([][]float64, rows)
		for rr := uint32(0); rr < rows; rr++ {
			m[rr] = make([]float64, cols)
			for cc := uint32(0); cc < cols; cc++ {
				var bits uint64
				if err := binary.Read(r, binary.LittleEndian, &bits); err != nil {
					return nil, err
				}
				v := math.Float64frombits(bits)
				if math.IsNaN(v) || math.IsInf(v, 0) {
					return nil, errors.New("non-finite weight")
				}
				m[rr][cc] = v
			}
		}
		mats[string(nb)] = m
	}
	live, ok := polParamsFrom(mats)
	if !ok {
		return nil, errors.New("tuned matrix shapes do not match current policy")
	}
	return live, nil
}
