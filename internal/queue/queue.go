package queue

import (
	"log"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// dropLogInterval bounds how often an exhausted-retry discard is logged.
// One minute keeps a control-plane outage visible without a line per event.
const dropLogInterval = time.Minute

// Event is one captured attempt waiting to be sent to JARNIS.
type Event struct {
	Service    string
	Username   string
	Password   string
	SourceIP   string
	SourcePort int
	UserAgent  string
	SessionID  string
	EventType  string
	Summary    string
	Raw        map[string]any
	Tries      int
	NextTry    time.Time
}

// Clip trims s and limits it to at most n bytes without splitting a UTF-8
// character. It backs up at most one character, so input that is not UTF-8 is
// cut at n instead of shrinking to nothing.
func Clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	for i := n; i > 0 && i > n-utf8.UTFMax; i-- {
		if utf8.RuneStart(s[i]) {
			return s[:i]
		}
	}
	return s[:n]
}

// Queue keeps a bounded in-memory backlog if the control plane is down.
type Queue struct {
	mu          sync.Mutex
	items       []Event
	max         int
	dropped     int
	lastDropLog time.Time
}

func New(max int) *Queue {
	if max < 16 {
		max = 16
	}
	return &Queue{max: max}
}

func (q *Queue) Push(ev Event) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.items) >= q.max {
		q.items = q.items[1:]
		q.dropped++
	}
	q.items = append(q.items, ev)
}

func (q *Queue) PopReady(now time.Time) (Event, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for i := range q.items {
		if q.items[i].NextTry.After(now) {
			continue
		}
		ev := q.items[i]
		q.items = append(q.items[:i], q.items[i+1:]...)
		return ev, true
	}
	return Event{}, false
}

func (q *Queue) Retry(ev Event, backoff time.Duration) {
	ev.Tries++
	if ev.Tries > 12 {
		q.dropExhausted()
		return
	}
	if backoff < time.Second {
		backoff = time.Second
	}
	ev.NextTry = time.Now().Add(backoff)
	q.Push(ev)
}

// dropExhausted counts a discard after the retry cap and logs it at most
// once per dropLogInterval. The event is not requeued.
func (q *Queue) dropExhausted() {
	q.mu.Lock()
	q.dropped++
	n, dropped := len(q.items), q.dropped
	logIt := q.lastDropLog.IsZero() || time.Since(q.lastDropLog) >= dropLogInterval
	if logIt {
		q.lastDropLog = time.Now()
	}
	q.mu.Unlock()
	if logIt {
		log.Printf("queue: dropped event after retries queued=%d dropped=%d", n, dropped)
	}
}

func (q *Queue) Stats() (n, dropped int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.items), q.dropped
}
