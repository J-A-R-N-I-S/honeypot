package queue

import (
	"bytes"
	"log"
	"strings"
	"testing"
	"time"
)

// Discarding an event after the retry cap must count in dropped and must log,
// but a burst of discards must not produce one line per event.
func TestRetryExhaustionCountsDroppedAndRateLimitsLog(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })

	q := New(32)
	dropExhausted := func() {
		t.Helper()
		q.Push(Event{Service: "ssh", Username: "u"})
		ev, ok := q.PopReady(time.Now())
		if !ok {
			t.Fatal("missing event")
		}
		ev.Tries = 12 // Retry increments first; Tries > 12 discards
		q.Retry(ev, time.Second)
	}
	dropExhausted()
	dropExhausted()

	n, dropped := q.Stats()
	if n != 0 || dropped != 2 {
		t.Errorf("after two exhausted retries: queued=%d dropped=%d, want queued=0 dropped=2", n, dropped)
	}
	logs := 0
	for _, line := range strings.Split(buf.String(), "\n") {
		if strings.Contains(line, "queue: dropped") {
			logs++
		}
	}
	if logs != 1 {
		t.Errorf("rate-limited drop logs=%d, want 1\n%s", logs, buf.String())
	}

	// A retry that is still inside the cap must not count as a drop.
	q.Push(Event{Service: "telnet"})
	ev, ok := q.PopReady(time.Now())
	if !ok {
		t.Fatal("missing event")
	}
	ev.Tries = 11
	q.Retry(ev, time.Second)
	n, dropped = q.Stats()
	if n != 1 || dropped != 2 {
		t.Errorf("after in-cap retry: queued=%d dropped=%d, want queued=1 dropped=2", n, dropped)
	}
}

func TestClipKeepsUTF8Whole(t *testing.T) {
	for _, tc := range []struct {
		name, in string
		n        int
		want     string
	}{
		{"short", "canary", 64, "canary"},
		{"exact", "abcd", 4, "abcd"},
		{"ascii", "abcdef", 4, "abcd"},
		{"2-byte split", "abc\u00e4", 4, "abc"},
		{"3-byte split", "ab\u20ac", 4, "ab"},
		{"4-byte split", "a\U0001F600", 4, "a"},
		{"boundary after character", "ab\u00e4cd", 4, "ab\u00e4"},
		{"trimmed", "  abcd  ", 4, "abcd"},
		{"not UTF-8 is cut, not emptied", "\x80\x80\x80\x80\x80\x80\x80\x80", 6, "\x80\x80\x80\x80\x80\x80"},
	} {
		if got := Clip(tc.in, tc.n); got != tc.want {
			t.Errorf("%s: Clip(%q, %d) = %q, want %q", tc.name, tc.in, tc.n, got, tc.want)
		}
	}
}
