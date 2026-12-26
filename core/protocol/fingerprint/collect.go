package fingerprint

import (
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	utls "github.com/refraction-networking/utls"
)

var collectOnce sync.Once

var (
	collectDirMu       sync.RWMutex
	collectDirOverride string
)

func SetCollectDir(dir string) {
	collectDirMu.Lock()
	collectDirOverride = dir
	collectDirMu.Unlock()
}

func collectDirPath() string {
	collectDirMu.RLock()
	d := collectDirOverride
	collectDirMu.RUnlock()
	if d != "" {
		return d
	}
	return os.Getenv("WHISPERA_FP_DIR")
}

func CollectRawClientHello(record []byte) error {
	fp := &utls.Fingerprinter{AllowBluntMimicry: true}
	spec, err := fp.FingerprintClientHello(record)
	if err != nil {
		return err
	}
	AddCollected(spec, record)
	return nil
}

func persistFingerprint(key string, raw []byte) {
	dir := collectDirPath()
	if dir == "" || len(raw) == 0 {
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	path := filepath.Join(dir, key+".bin")
	if _, err := os.Stat(path); err == nil {
		return
	}
	f, err := os.CreateTemp(dir, "."+key+".*.tmp")
	if err != nil {
		return
	}
	tmp := f.Name()
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return
	}
	_ = f.Sync()
	_ = f.Close()
	_ = os.Chmod(tmp, 0o600)
	for attempt := 0; attempt < 5; attempt++ {
		if err := os.Rename(tmp, path); err == nil {
			return
		}
		time.Sleep(time.Duration(10*(attempt+1)) * time.Millisecond)
	}
	_ = os.Remove(tmp)
}

func LoadCollectDir(dir string) (int, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return 0, err
	}
	type binEntry struct {
		path    string
		modTime int64
	}
	var bins []binEntry
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".bin" {
			continue
		}
		var modTime int64
		if info, ierr := e.Info(); ierr == nil {
			modTime = info.ModTime().UnixNano()
		}
		bins = append(bins, binEntry{path: filepath.Join(dir, e.Name()), modTime: modTime})
	}
	// Load up to maxCollect NEWEST fingerprints (sorted oldest-to-newest within
	// the newest slice so the freshest browser ClientHello wins liveByFamily
	// and sits at the tail of the LRU ring).
	sort.Slice(bins, func(i, j int) bool {
		if bins[i].modTime != bins[j].modTime {
			return bins[i].modTime > bins[j].modTime
		}
		return bins[i].path > bins[j].path
	})
	if len(bins) > maxCollect {
		bins = bins[:maxCollect]
	}
	for i, j := 0, len(bins)-1; i < j; i, j = i+1, j-1 {
		bins[i], bins[j] = bins[j], bins[i]
	}
	n := 0
	for _, b := range bins {
		data, rerr := os.ReadFile(b.path)
		if rerr != nil {
			continue
		}
		if CollectRawClientHello(data) == nil {
			n++
		}
	}
	return n, nil
}

func initCollect() {
	loadSeedFingerprints()
	dir := collectDirPath()
	if dir == "" {
		return
	}
	_, _ = LoadCollectDir(dir)
}
