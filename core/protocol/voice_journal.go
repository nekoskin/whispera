package protocol

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// AIJournal writes grounded, human-readable neural thought and status entries
// to %APPDATA%\whispera\ai-journal.log with deduplication and rate limiting.
type AIJournal struct {
	mu          sync.Mutex
	path        string
	lastMsg     map[string]string
	lastAt      map[string]time.Time
	minInterval time.Duration
	maxBytes    int64
}

var (
	sharedJournalOnce sync.Once
	sharedJournalInst *AIJournal
)

func SharedAIJournal() *AIJournal {
	sharedJournalOnce.Do(func() {
		sharedJournalInst = NewAIJournal("")
	})
	return sharedJournalInst
}

func NewAIJournal(path string) *AIJournal {
	return &AIJournal{
		path:        path,
		lastMsg:     map[string]string{},
		lastAt:      map[string]time.Time{},
		minInterval: 20 * time.Second,
		maxBytes:    512 << 10, // 512 KB rolling cap
	}
}

func (j *AIJournal) SetPath(path string) {
	j.mu.Lock()
	j.path = path
	j.mu.Unlock()
}

func (j *AIJournal) Path() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.path
}

// Write appends one timestamped entry for ctx if it differs from the previous
// entry or enough time has elapsed.
func (j *AIJournal) Write(ctx, text string) error {
	text = strings.TrimSpace(text)
	if text == "" {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.path == "" {
		return nil
	}
	now := time.Now()
	if prev, ok := j.lastMsg[ctx]; ok && prev == text {
		return nil
	}
	if prevAt, ok := j.lastAt[ctx]; ok && now.Sub(prevAt) < j.minInterval {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(j.path), 0o755); err != nil {
		return err
	}
	// Trim file if it exceeds maxBytes (keep tail half).
	if fi, err := os.Stat(j.path); err == nil && fi.Size() > j.maxBytes {
		if raw, rerr := os.ReadFile(j.path); rerr == nil && len(raw) > int(j.maxBytes/2) {
			tail := raw[len(raw)-int(j.maxBytes/2):]
			if nl := strings.IndexByte(string(tail), '\n'); nl >= 0 && nl+1 < len(tail) {
				tail = tail[nl+1:]
			}
			_ = os.WriteFile(j.path, tail, 0o600)
		}
	}
	line := fmt.Sprintf("[%s] %s\n", now.Format("2006-01-02 15:04:05"), text)
	f, err := os.OpenFile(j.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	_, werr := f.WriteString(line)
	_ = f.Close()
	if werr == nil {
		j.lastMsg[ctx] = text
		j.lastAt[ctx] = now
	}
	return werr
}

// Tail returns the last n non-empty lines from ai-journal.log.
func (j *AIJournal) Tail(n int) []string {
	if n <= 0 {
		n = 20
	}
	j.mu.Lock()
	path := j.path
	j.mu.Unlock()
	if path == "" {
		return nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	rawLines := strings.Split(strings.TrimSpace(string(data)), "\n")
	var out []string
	for _, ln := range rawLines {
		if t := strings.TrimSpace(ln); t != "" {
			out = append(out, t)
		}
	}
	if len(out) > n {
		out = out[len(out)-n:]
	}
	return out
}
