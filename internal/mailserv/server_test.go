package mailserv

import (
	"bufio"
	"encoding/base64"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/j-a-r-n-i-s/honeypot/internal/queue"
)

type sink struct {
	mu  sync.Mutex
	evs []queue.Event
}

func (s *sink) add(ev queue.Event) {
	s.mu.Lock()
	s.evs = append(s.evs, ev)
	s.mu.Unlock()
}

func (s *sink) wait(t *testing.T, n int) []queue.Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s.mu.Lock()
		if len(s.evs) >= n {
			out := append([]queue.Event(nil), s.evs...)
			s.mu.Unlock()
			return out
		}
		s.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("want %d events", n)
	return nil
}

func start(t *testing.T, proto string) (*bufio.ReadWriter, *sink) {
	t.Helper()
	got := &sink{}
	s := &Server{Addr: "127.0.0.1:0", Proto: proto, Hostname: "mx.example.test", Report: got.add}
	if err := s.Listen(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	go func() { _ = s.Serve() }()
	c, err := net.Dial("tcp", s.ListenAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	return bufio.NewReadWriter(bufio.NewReader(c), bufio.NewWriter(c)), got
}

func send(t *testing.T, rw *bufio.ReadWriter, line string) {
	t.Helper()
	if _, err := rw.WriteString(line + "\r\n"); err != nil {
		t.Fatal(err)
	}
	if err := rw.Flush(); err != nil {
		t.Fatal(err)
	}
}

// expect reads lines until one starts with prefix.
func expect(t *testing.T, rw *bufio.ReadWriter, prefix string) string {
	t.Helper()
	for i := 0; i < 20; i++ {
		line, err := rw.ReadString('\n')
		if err != nil {
			t.Fatalf("waiting for %q: %v", prefix, err)
		}
		if strings.HasPrefix(line, prefix) {
			return line
		}
	}
	t.Fatalf("no line starting with %q", prefix)
	return ""
}

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestSMTPAuthLoginCaptured(t *testing.T) {
	rw, got := start(t, "smtp")
	expect(t, rw, "220 ")
	send(t, rw, "EHLO bot")
	expect(t, rw, "250 ")
	send(t, rw, "AUTH LOGIN")
	expect(t, rw, "334 VXNlcm5hbWU6")
	send(t, rw, b64("anna@example.com"))
	expect(t, rw, "334 UGFzc3dvcmQ6")
	send(t, rw, b64("Sommer2026"))
	expect(t, rw, "535 ")
	ev := got.wait(t, 1)[0]
	if ev.Service != "smtp" || ev.EventType != "login_attempt" || ev.Username != "anna@example.com" || ev.Password != "Sommer2026" {
		t.Fatalf("event %+v", ev)
	}
	if ev.Raw["authMech"] != "LOGIN" {
		t.Fatalf("raw %+v", ev.Raw)
	}
}

func TestSMTPAuthPlainInitialResponse(t *testing.T) {
	rw, got := start(t, "smtp")
	expect(t, rw, "220 ")
	send(t, rw, "AUTH PLAIN "+b64("\x00bob@example.org\x00pw1"))
	expect(t, rw, "535 ")
	ev := got.wait(t, 1)[0]
	if ev.Username != "bob@example.org" || ev.Password != "pw1" || ev.Raw["authMech"] != "PLAIN" {
		t.Fatalf("event %+v", ev)
	}
}

func TestSMTPRelayAttemptRecorded(t *testing.T) {
	rw, got := start(t, "smtp")
	expect(t, rw, "220 ")
	send(t, rw, "HELO x")
	expect(t, rw, "250 ")
	send(t, rw, "MAIL FROM:<spam@example.net> SIZE=100")
	expect(t, rw, "250 ")
	send(t, rw, "RCPT TO:<victim@example.com>")
	expect(t, rw, "554 ")
	send(t, rw, "QUIT")
	expect(t, rw, "221 ")
	ev := got.wait(t, 1)[0]
	if ev.EventType != "connection" || ev.Summary != "SMTP relay attempt" {
		t.Fatalf("event %+v", ev)
	}
	if ev.Raw["mailFrom"] != "spam@example.net" || ev.Raw["rcptTo"] != "victim@example.com" {
		t.Fatalf("raw %+v", ev.Raw)
	}
}

func TestIMAPLoginQuotedAndLiteral(t *testing.T) {
	rw, got := start(t, "imap")
	expect(t, rw, "* OK")
	send(t, rw, `a1 LOGIN "carl@example.com" "pa\"ss"`)
	expect(t, rw, "a1 NO")
	send(t, rw, "a2 LOGIN {16}")
	expect(t, rw, "+ ")
	if _, err := rw.WriteString("dora@example.com {3+}\r\nxyz\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = rw.Flush()
	expect(t, rw, "a2 NO")
	evs := got.wait(t, 2)
	if evs[0].Service != "imap" || evs[0].Username != "carl@example.com" || evs[0].Password != `pa"ss` {
		t.Fatalf("quoted %+v", evs[0])
	}
	if evs[1].Username != "dora@example.com" || evs[1].Password != "xyz" {
		t.Fatalf("literal %+v", evs[1])
	}
}

func TestIMAPAuthenticatePlainSASLIR(t *testing.T) {
	rw, got := start(t, "imap")
	expect(t, rw, "* OK")
	send(t, rw, "x AUTHENTICATE PLAIN "+b64("\x00eve@example.com\x00secret"))
	expect(t, rw, "x NO")
	ev := got.wait(t, 1)[0]
	if ev.Username != "eve@example.com" || ev.Password != "secret" {
		t.Fatalf("event %+v", ev)
	}
}

func TestPOP3UserPass(t *testing.T) {
	rw, got := start(t, "pop3")
	expect(t, rw, "+OK")
	send(t, rw, "USER fred@example.com")
	expect(t, rw, "+OK")
	send(t, rw, "PASS hunter2")
	expect(t, rw, "-ERR")
	ev := got.wait(t, 1)[0]
	if ev.Service != "pop3" || ev.Username != "fred@example.com" || ev.Password != "hunter2" {
		t.Fatalf("event %+v", ev)
	}
}

func TestCleanDropsControlBytes(t *testing.T) {
	if got := clean("a\x00b\x1bc\n"); got != "abc" {
		t.Fatalf("clean %q", got)
	}
}

func TestUnknownProtocolRejected(t *testing.T) {
	s := &Server{Addr: "127.0.0.1:0", Proto: "ftp"}
	if err := s.Listen(); err == nil {
		t.Fatal("unknown protocol must not listen")
	}
}
