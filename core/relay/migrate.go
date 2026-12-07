package relay

import (
	"errors"
	"net"
	"os"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/nekoskin/whispera/common/buf"
	logger "github.com/nekoskin/whispera/common/log"
	"github.com/nekoskin/whispera/core/protocol"
)

const (
	migrateParkTTL    = 10 * time.Second
	migrateCapMin     = 8 << 10
	migrateCapDefault = 11 << 10
	migrateCapMax     = 56 << 10
	migrateCapStep    = 2 << 10
	migrateGrowEvery  = 8
	migrateCeilTTL    = 10 * time.Minute
)

var (
	migrateCap, migrateCapFixed = migrateCapConfig()
)

func migrateCapConfig() (int, bool) {
	if v := os.Getenv("WHISPERA_MIGRATE_CAP"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n, true
		}
	}
	return migrateCapDefault, false
}

type userCapState struct {
	cap     int
	ceiling int
	ceilAt  time.Time
	clean   int
}

type capTable struct {
	mu    sync.Mutex
	users map[string]*userCapState
	now   func() time.Time
}

func newCapTable() *capTable {
	return &capTable{users: map[string]*userCapState{}, now: time.Now}
}

func (c *capTable) current(user string) int {
	if migrateCapFixed || migrateCap != migrateCapDefault {
		return migrateCap
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.users[user]
	if st == nil {
		return migrateCapDefault
	}
	return st.cap
}

func (c *capTable) noteOK(user string, used int) {
	if migrateCapFixed || migrateCap != migrateCapDefault {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.users[user]
	if st == nil {
		st = &userCapState{cap: migrateCapDefault}
		c.users[user] = st
	}
	if used < st.cap {
		return
	}
	st.clean++
	if st.clean < migrateGrowEvery {
		return
	}
	st.clean = 0
	top := migrateCapMax
	if st.ceiling > 0 && c.now().Sub(st.ceilAt) < migrateCeilTTL {
		top = st.ceiling
	} else {
		st.ceiling = 0
	}
	if next := st.cap + migrateCapStep; next <= top {
		st.cap = next
	}
}

func (c *capTable) noteFail(user string, failedAt int) {
	if migrateCapFixed || migrateCap != migrateCapDefault {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	st := c.users[user]
	if st == nil {
		st = &userCapState{cap: migrateCapDefault}
		c.users[user] = st
	}
	st.clean = 0
	if failedAt <= 0 {
		failedAt = st.cap
	}
	st.cap = max(migrateCapMin, failedAt/2)
	st.ceiling = max(migrateCapMin, failedAt-migrateCapStep)
	st.ceilAt = c.now()
}

type segment struct {
	stream  *protocol.FramedConn
	release chan struct{}
	refs    atomic.Int32
}

func newSegment(stream *protocol.FramedConn, release chan struct{}) *segment {
	s := &segment{stream: stream, release: release}
	s.refs.Store(1)
	return s
}

func (s *segment) retain() { s.refs.Add(1) }

func (s *segment) done() {
	if s.refs.Add(-1) == 0 {
		close(s.release)
	}
}

type upstreamQueue struct {
	mu     sync.Mutex
	cond   *sync.Cond
	items  []*segment
	closed bool
	gone   bool
}

func newUpstreamQueue() *upstreamQueue {
	q := &upstreamQueue{}
	q.cond = sync.NewCond(&q.mu)
	return q
}

func (q *upstreamQueue) push(seg *segment) {
	q.mu.Lock()
	if !q.gone && !q.closed {
		seg.retain()
		q.items = append(q.items, seg)
		q.cond.Signal()
	}
	q.mu.Unlock()
}

func (q *upstreamQueue) pop() (*segment, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for len(q.items) == 0 && !q.closed {
		q.cond.Wait()
	}
	if len(q.items) == 0 {
		return nil, false
	}
	seg := q.items[0]
	q.items = q.items[1:]
	return seg, true
}

func (q *upstreamQueue) close() {
	q.mu.Lock()
	q.closed = true
	q.cond.Broadcast()
	q.mu.Unlock()
}

func (q *upstreamQueue) leave() {
	q.mu.Lock()
	q.gone = true
	rest := q.items
	q.items = nil
	q.mu.Unlock()
	for _, seg := range rest {
		seg.done()
	}
}

type migFlow struct {
	resume chan *segment
	done   chan struct{}
}

type flowTable struct {
	mu   sync.Mutex
	m    map[string]*migFlow
	caps *capTable
}

func newFlowTable() *flowTable { return &flowTable{m: map[string]*migFlow{}, caps: newCapTable()} }

func flowKey(user string, token []byte) string { return user + "\x00" + string(token) }

func (t *flowTable) open(user string, token []byte) *migFlow {
	f := &migFlow{resume: make(chan *segment), done: make(chan struct{})}
	t.mu.Lock()
	t.m[flowKey(user, token)] = f
	t.mu.Unlock()
	return f
}

func (t *flowTable) drop(user string, token []byte) {
	t.mu.Lock()
	delete(t.m, flowKey(user, token))
	t.mu.Unlock()
}

func (t *flowTable) get(user string, token []byte) *migFlow {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.m[flowKey(user, token)]
}

func (f *migFlow) handResume(stream *protocol.FramedConn) bool {
	seg := newSegment(stream, make(chan struct{}))
	timer := time.NewTimer(migrateParkTTL)
	defer timer.Stop()
	select {
	case f.resume <- seg:
		<-seg.release
		return true
	case <-f.done:
		return false
	case <-timer.C:
		return false
	}
}

type migratingWriter struct {
	flow     *migFlow
	caps     *capTable
	user     string
	up       *upstreamQueue
	cur      *segment
	released bool
	sent     int
	cap      int
}

func (w *migratingWriter) releaseCur() {
	if !w.released {
		w.cur.done()
		w.released = true
	}
}

func (w *migratingWriter) Write(b []byte) (int, error) {
	total := 0
	for len(b) > 0 {
		if w.sent >= w.cap {
			if err := w.rotate(); err != nil {
				return total, err
			}
		}
		n := len(b)
		if room := w.cap - w.sent; n > room {
			n = room
		}
		m, err := w.cur.stream.Write(b[:n])
		total += m
		w.sent += m
		if err != nil {
			if w.caps != nil {
				w.caps.noteFail(w.user, w.cap)
			}
			w.releaseCur()
			return total, err
		}
		b = b[n:]
	}
	return total, nil
}

func (w *migratingWriter) rotate() error {
	err := w.cur.stream.Migrate()
	w.releaseCur()
	if err != nil {
		if w.caps != nil {
			w.caps.noteFail(w.user, w.cap)
		}
		return err
	}
	timer := time.NewTimer(migrateParkTTL)
	defer timer.Stop()
	select {
	case seg := <-w.flow.resume:
		if w.caps != nil {
			w.caps.noteOK(w.user, w.sent)
			w.cap = w.caps.current(w.user)
		}
		w.up.push(seg)
		w.cur = seg
		w.released = false
		w.sent = 0
		return nil
	case <-timer.C:
		if w.caps != nil {
			w.caps.noteFail(w.user, w.cap)
		}
		logger.Trace().Infow("flow expired waiting for resume")
		return errFlowExpired
	}
}

func (w *migratingWriter) done() {
	_ = w.cur.stream.EndStream()
	w.releaseCur()
}

var errFlowExpired = &flowError{"migrating flow expired before the client resumed"}

type flowError struct{ msg string }

func (e *flowError) Error() string { return e.msg }

func (s *Server) serveMigratable(first *protocol.FramedConn, target net.Conn, user string, token []byte, firstRelease chan struct{}) {
	flow := s.flows.open(user, token)
	firstSeg := newSegment(first, firstRelease)
	firstSeg.retain()
	up := newUpstreamQueue()

	go func() {
		defer close(flow.done)
		defer s.flows.drop(user, token)
		defer target.Close()

		caps := s.flows.caps
		if caps == nil {
			caps = newCapTable()
		}
		w := &migratingWriter{flow: flow, caps: caps, user: user, up: up, cur: firstSeg, cap: caps.current(user)}

		done := make(chan struct{})
		go func() {
			defer close(done)
			defer up.leave()
			cur := firstSeg
			for {
				_, err := buf.Copy(buf.NewReader(cur.stream), buf.NewWriter(target))
				cur.done()
				if errors.Is(err, protocol.ErrMigrate) {
					next, ok := up.pop()
					if !ok {
						break
					}
					cur = next
					continue
				}
				break
			}
			if tc, ok := target.(*net.TCPConn); ok {
				tc.CloseWrite()
			}
		}()

		if _, err := buf.Copy(buf.NewReader(target), buf.NewWriter(w)); err != nil {
			w.releaseCur()
		} else {
			w.done()
		}
		up.close()
		<-done
	}()
}

func (s *Server) resume(user string, token []byte, stream *protocol.FramedConn) bool {
	flow := s.flows.get(user, token)
	if flow == nil {
		return false
	}
	return flow.handResume(stream)
}
