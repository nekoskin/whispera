package split_tunnel

import (
	"bufio"
	"context"
	"fmt"
	"io"
	stdlog "log"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	GeoSiteSourceURL  = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/category-ru.list"
	GeoSiteMirrorURL  = "https://cdn.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/geosite/category-ru.list"
	geoSiteMinEntries = 50
)

type geoSiteData struct {
	exact map[string]struct{}
	suffix map[string]struct{}
}

type GeoSiteSet struct {
	mu sync.RWMutex
	data atomic.Pointer[geoSiteData]
	etag string
}

func NewGeoSiteSet() *GeoSiteSet { return &GeoSiteSet{} }

func (g *GeoSiteSet) Len() int {
	d := g.data.Load()
	if d == nil {
		return 0
	}
	return len(d.exact) + len(d.suffix)
}

func (g *GeoSiteSet) Contains(host string) bool {
	d := g.data.Load()
	if d == nil {
		return false
	}
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if _, ok := d.exact[host]; ok {
		return true
	}
	for h := host; ; {
		if _, ok := d.suffix[h]; ok {
			return true
		}
		dot := strings.IndexByte(h, '.')
		if dot < 0 {
			return false
		}
		h = h[dot+1:]
	}
}

func parseGeoSite(r io.Reader) (*geoSiteData, error) {
	d := &geoSiteData{
		exact:  make(map[string]struct{}),
		suffix: make(map[string]struct{}),
	}
	sc := bufio.NewScanner(io.LimitReader(r, geoIPMaxBytes))
	for sc.Scan() {
		line := strings.ToLower(strings.TrimSpace(sc.Text()))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "+.") {
			d.suffix[strings.TrimPrefix(line, "+.")] = struct{}{}
		} else {
			d.exact[line] = struct{}{}
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return d, nil
}

func (g *GeoSiteSet) load(r io.Reader) (int, error) {
	d, err := parseGeoSite(r)
	if err != nil {
		return 0, err
	}
	n := len(d.exact) + len(d.suffix)
	if n < geoSiteMinEntries {
		return 0, fmt.Errorf("geosite: got %d entries, refusing to replace", n)
	}
	g.data.Store(d)
	return n, nil
}

func (g *GeoSiteSet) LoadFile(path string) (int, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return g.load(f)
}

func (g *GeoSiteSet) Refresh(ctx context.Context, client *http.Client, url, cachePath string) (int, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return 0, false, err
	}
	g.mu.RLock()
	etag := g.etag
	g.mu.RUnlock()
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, false, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified {
		return g.Len(), false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return 0, false, fmt.Errorf("geosite: HTTP %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, geoIPMaxBytes))
	if err != nil {
		return 0, false, err
	}
	n, err := g.load(strings.NewReader(string(body)))
	if err != nil {
		return 0, false, err
	}

	g.mu.Lock()
	g.etag = resp.Header.Get("ETag")
	g.mu.Unlock()

	if cachePath != "" {
		if err := writeCache(cachePath, body); err != nil {
			stdlog.Printf("[geosite] cache write failed: %v", err)
		}
	}
	return n, true, nil
}

func (g *GeoSiteSet) KeepFresh(ctx context.Context, client *http.Client, cachePath string) {
	if n, err := g.LoadFile(cachePath); err == nil {
		_ = n
	}

	refresh := func() bool {
		for _, url := range []string{GeoSiteSourceURL, GeoSiteMirrorURL} {
			reqCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
			n, changed, err := g.Refresh(reqCtx, client, url, cachePath)
			cancel()
			if err != nil {
				continue
			}
			if changed {
				_ = n
			}
			return true
		}
		return false
	}

	retry := geoIPRetryMin
	for {
		var wait time.Duration
		if refresh() {
			wait, retry = geoIPRefresh, geoIPRetryMin
		} else {
			ceiling := geoIPRetryMax
			if g.Len() == 0 {
				ceiling = geoIPRetryEmpty
			}
			if retry > ceiling {
				retry = ceiling
			}
			stdlog.Printf("[geosite] refresh failed, keeping %d domains, retry in %s", g.Len(), retry)
			wait = retry
			if retry < ceiling {
				retry *= 2
			}
		}

		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}