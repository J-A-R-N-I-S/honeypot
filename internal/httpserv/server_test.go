package httpserv

import (
	"bytes"
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/j-a-r-n-i-s/honeypot/internal/health"
	"github.com/j-a-r-n-i-s/honeypot/internal/jarnis"
	"github.com/j-a-r-n-i-s/honeypot/internal/queue"
)

func TestLoginNeverGrantsSession(t *testing.T) {
	var got queue.Event
	s := &Server{
		Designs: func() []jarnis.Design { return nil },
		Mode:    func() string { return "sticky-per-ip" },
		Report:  func(ev queue.Event) { got = ev },
	}
	form := url.Values{"username": {"admin"}, "password": {"hunter2"}}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "203.0.113.9:5555"
	rr := httptest.NewRecorder()
	s.handle(rr, req)
	res := rr.Result()
	if res.Header.Get("Set-Cookie") != "" {
		t.Fatalf("must not set session cookie")
	}
	body := rr.Body.String()
	if !strings.Contains(body, "Sign-in failed") {
		t.Fatalf("expected failure message, got %q", body[:min(200, len(body))])
	}
	if got.Username != "admin" || got.Password != "hunter2" || got.Service != "http" {
		t.Fatalf("capture mismatch: %+v", got)
	}
	if got.EventType != "login_attempt" {
		t.Fatalf("POST creds must stay login_attempt, got %q", got.EventType)
	}
	if got.SourceIP != "203.0.113.9" {
		t.Fatalf("source ip %q", got.SourceIP)
	}
	if got.SourcePort != 5555 {
		t.Fatalf("source port %d", got.SourcePort)
	}
}

func TestIgnoresForwardedFor(t *testing.T) {
	var got queue.Event
	s := &Server{Report: func(ev queue.Event) { got = ev }}
	form := url.Values{"username": {"x"}, "password": {"y"}}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Forwarded-For", "1.2.3.4")
	req.RemoteAddr = "203.0.113.9:5555"
	s.handle(httptest.NewRecorder(), req)
	if got.SourceIP != "203.0.113.9" {
		t.Fatalf("xff must be ignored, got %q", got.SourceIP)
	}
	if got.SourcePort != 5555 {
		t.Fatalf("source port %d", got.SourcePort)
	}
}

func TestHealthzSilent(t *testing.T) {
	var got queue.Event
	s := &Server{Report: func(ev queue.Event) { got = ev }}
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.RemoteAddr = "203.0.113.9:1"
	rr := httptest.NewRecorder()
	s.handle(rr, req)
	if got.EventType == "login_attempt" {
		t.Fatal("GET /healthz must not report a login")
	}
	if got.EventType != "connection" || got.Service != "http" {
		t.Fatalf("GET /healthz should report connection, got %+v", got)
	}
	if got.Username != "" || got.Password != "" {
		t.Fatalf("connection must have empty creds: %+v", got)
	}
	if got.Raw["method"] != "GET" || got.Raw["path"] != "/healthz" {
		t.Fatalf("raw %+v", got.Raw)
	}
}

func TestHTTPHeadConnection(t *testing.T) {
	var got queue.Event
	s := &Server{Report: func(ev queue.Event) { got = ev }}
	req := httptest.NewRequest(http.MethodHead, "/", nil)
	req.RemoteAddr = "203.0.113.9:9"
	s.handle(httptest.NewRecorder(), req)
	if got.EventType != "connection" || got.SourcePort != 9 {
		t.Fatalf("%+v", got)
	}
}

func TestHTTPPostWithoutCredsIsConnection(t *testing.T) {
	var got queue.Event
	s := &Server{Report: func(ev queue.Event) { got = ev }}
	req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader("foo=bar"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "203.0.113.9:8"
	s.handle(httptest.NewRecorder(), req)
	if got.EventType != "connection" || got.Username != "" {
		t.Fatalf("POST without creds should be connection, got %+v", got)
	}
}

func TestStickyDesign(t *testing.T) {
	s := &Server{
		Designs: func() []jarnis.Design {
			return []jarnis.Design{
				{ID: "a", HTMLContent: "PAGE-A"},
				{ID: "b", HTMLContent: "PAGE-B"},
			}
		},
		Mode: func() string { return "sticky-per-ip" },
	}
	p1 := s.pageFor("1.1.1.1")
	p2 := s.pageFor("1.1.1.1")
	if p1 != p2 {
		t.Fatal("sticky-per-ip must be stable")
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestHTTPPanicIsRecovered(t *testing.T) {
	s := &Server{Designs: func() []jarnis.Design { panic("boom") }}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "203.0.113.9:7"
	w := httptest.NewRecorder()
	s.handle(w, req)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("code %d", w.Code)
	}
}

// A panic value with a newline and a control character must stay on one log
// line. %v would split the container log and let the rest look like a new record.
func TestHTTPRecoveredPanicLogIsOneLine(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })

	const panicVal = "boom\nforged\x1b[31m"
	s := &Server{Designs: func() []jarnis.Design { panic(panicVal) }}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "203.0.113.9:7"
	s.handle(httptest.NewRecorder(), req)

	line := recoveredPanicLine(t, buf.String())
	if !strings.Contains(line, `\n`) || !strings.Contains(line, `\x1b`) {
		t.Fatalf("panic value not quoted on one line: %q", line)
	}
}

// Nothing has been written yet: the client gets a single 500 and Connection: close.
func TestHTTPPanicBeforeWriteReturns500Close(t *testing.T) {
	s := &Server{Designs: func() []jarnis.Design { panic("boom") }}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "203.0.113.9:7"
	w := httptest.NewRecorder()
	s.handle(w, req)
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("code %d", w.Code)
	}
	if got := w.Header().Get("Connection"); got != "close" {
		t.Fatalf("Connection %q", got)
	}
}

// The handler already sent a status, then panics. A second WriteHeader is
// logged by net/http as "superfluous response.WriteHeader".
func TestHTTPPanicAfterWriteNoSuperfluousWriteHeader(t *testing.T) {
	var errLog bytes.Buffer
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := &Server{Designs: func() []jarnis.Design { return nil }}
		s.handle(&headerThenPanic{ResponseWriter: w}, r)
	}))
	srv.Config.ErrorLog = log.New(&errLog, "", 0)
	srv.Start()
	t.Cleanup(srv.Close)

	resp, err := http.Get(srv.URL + "/")
	if err == nil {
		resp.Body.Close()
	}
	if strings.Contains(errLog.String(), "superfluous response.WriteHeader") {
		t.Fatalf("double WriteHeader:\n%s", errLog.String())
	}
}

// headerThenPanic forwards the first WriteHeader to the real writer (so the
// status is committed) and then panics. A later WriteHeader is forwarded too,
// which is what produces the superfluous-WriteHeader log on the bug.
type headerThenPanic struct {
	http.ResponseWriter
	n int
}

func (h *headerThenPanic) WriteHeader(code int) {
	h.n++
	h.ResponseWriter.WriteHeader(code)
	if h.n == 1 {
		panic("after-header\n\x1b[31mforged")
	}
}

func recoveredPanicLine(t *testing.T, out string) string {
	t.Helper()
	var hit string
	for _, line := range strings.Split(out, "\n") {
		if !strings.Contains(line, "recovered panic") {
			continue
		}
		if hit != "" {
			t.Fatalf("recover log split across lines: %q", out)
		}
		hit = line
	}
	if hit == "" {
		t.Fatalf("missing recovered panic log: %q", out)
	}
	if strings.Contains(hit, "\x1b") {
		t.Fatalf("raw control character in recover log: %q", hit)
	}
	return hit
}

func TestHTTPCaptureLogIsEscaped(t *testing.T) {
	var buf bytes.Buffer
	prev := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(prev) })
	s := &Server{
		Designs: func() []jarnis.Design { return nil },
		Mode:    func() string { return "sticky-per-ip" },
		Report:  func(queue.Event) {},
	}
	form := url.Values{"username": {"admin\n2026/01/01 00:00:00 FORGED"}, "password": {"x"}}
	req := httptest.NewRequest(http.MethodPost, "/login%0aFORGED2", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.RemoteAddr = "203.0.113.9:5555"
	s.handle(httptest.NewRecorder(), req)
	out := strings.TrimRight(buf.String(), "\n")
	if !strings.Contains(out, "http capture") || strings.Contains(out, "\n") {
		t.Fatalf("log injection / missing log: %q", out)
	}
}

// M12a: connections above the cap are closed at once, the accept loop keeps
// running (health tracker stays healthy), and a closed connection frees its slot.
func TestHTTPConnectionLimitRejectsExcess(t *testing.T) {
	const limit = 64
	for _, tc := range []struct {
		name string
		tls  *tls.Config
	}{{"http", nil}, {"https", &tls.Config{}}} {
		t.Run(tc.name, func(t *testing.T) {
			tracker := health.NewTracker(tc.name)
			s := &Server{Addr: "127.0.0.1:0", TLS: tc.tls, WrapListener: tracker.Wrap(tc.name)}
			if err := s.Listen(); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			go func() { _ = s.Serve() }()

			dial := func() net.Conn {
				t.Helper()
				c, err := net.DialTimeout("tcp", s.ListenAddr().String(), 2*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = c.Close() })
				return c
			}
			// The server sends nothing first, so a read times out while the
			// connection is open and fails otherwise once it was closed.
			open := func(c net.Conn) bool {
				_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
				_, err := c.Read(make([]byte, 1))
				var ne net.Error
				return errors.As(err, &ne) && ne.Timeout()
			}

			held := make([]net.Conn, limit)
			for i := range held {
				held[i] = dial()
			}
			// Several in a row: a blocked accept loop would leave them open.
			for i := 0; i < 3; i++ {
				if open(dial()) {
					t.Fatalf("M12a: connection %d stayed open, want it closed (limit %d)", limit+1+i, limit)
				}
			}
			if !open(held[0]) || !open(held[limit-1]) {
				t.Fatal("connections within the limit must stay open")
			}
			if err := tracker.Healthy(time.Now(), 100*time.Millisecond); err != nil {
				t.Fatalf("accept loop blocked at the limit: %v", err)
			}

			_ = held[0].Close()
			deadline := time.Now().Add(3 * time.Second)
			for !open(dial()) {
				if time.Now().After(deadline) {
					t.Fatal("slot not released after a connection closed")
				}
			}
		})
	}
}
