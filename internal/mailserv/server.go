// Package mailserv is the capture-only mail decoy: SMTP (25, 587, 465),
// IMAP (143, 993) and POP3 (110, 995). Logins are recorded and always
// rejected; nothing is relayed, stored or delivered. Mail logins use e-mail
// addresses, which is what JARNIS domain alerts match on.
package mailserv

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/j-a-r-n-i-s/honeypot/internal/jarnis"
	"github.com/j-a-r-n-i-s/honeypot/internal/netaddr"
	"github.com/j-a-r-n-i-s/honeypot/internal/queue"
)

const (
	maxLine     = 2048
	maxCommands = 40
	maxAuth     = 8
	sessionTime = 90 * time.Second
	denyDelay   = 400 * time.Millisecond
)

// Server is one mail listener. Proto is "smtp", "imap" or "pop3". TLS makes
// it implicit TLS (465, 993, 995); StartTLS offers STARTTLS / STLS on a plain
// port. Both use the self-signed decoy certificate.
type Server struct {
	Addr         string
	Proto        string
	Hostname     string
	TLS          *tls.Config
	StartTLS     *tls.Config
	WrapListener func(net.Listener) net.Listener
	Report       func(queue.Event)
	mu           sync.Mutex
	listener     net.Listener
}

// Listen opens the TCP listener without accepting yet (see Serve).
func (s *Server) Listen() error {
	switch s.Proto {
	case "smtp", "imap", "pop3":
	default:
		return errors.New("mailserv: unknown protocol " + s.Proto)
	}
	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return err
	}
	if s.WrapListener != nil {
		ln = s.WrapListener(ln)
	}
	s.mu.Lock()
	s.listener = ln
	s.mu.Unlock()
	mode := "plain"
	if s.TLS != nil {
		mode = "tls"
	}
	log.Printf("%s listen %s (%s, auth always denied)", s.Proto, ln.Addr(), mode)
	return nil
}

// Serve accepts connections on the listener opened by Listen.
func (s *Server) Serve() error {
	s.mu.Lock()
	ln := s.listener
	s.mu.Unlock()
	if ln == nil {
		return errors.New("mailserv: Serve called before Listen")
	}
	sem := make(chan struct{}, 64)
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		select {
		case sem <- struct{}{}:
			go func(c net.Conn) {
				defer func() { <-sem }()
				s.handle(c)
			}(c)
		default:
			_ = c.Close()
		}
	}
}

// ListenAddr is the bound address after Listen.
func (s *Server) ListenAddr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener == nil {
		return nil
	}
	return s.listener.Addr()
}

// Close stops the listener.
func (s *Server) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listener != nil {
		return s.listener.Close()
	}
	return nil
}

// session is one client connection.
type session struct {
	s        *Server
	conn     net.Conn
	r        *bufio.Reader
	src      string
	sport    int
	tls      bool
	captured bool
	auths    int
	mailFrom string
	rcptTo   []string
}

func (s *Server) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(sessionTime))
	src, sport := netaddr.Split(c.RemoteAddr().String())
	defer func() {
		if r := recover(); r != nil {
			log.Printf("%s: recovered panic in connection from %s: %q", s.Proto, src, r)
		}
	}()
	ss := &session{s: s, conn: c, src: src, sport: sport}
	if s.TLS != nil {
		if !ss.upgrade(s.TLS) {
			return
		}
	} else {
		ss.r = bufio.NewReader(c)
	}
	defer ss.reportConnection()
	switch s.Proto {
	case "smtp":
		ss.smtp()
	case "imap":
		ss.imap()
	case "pop3":
		ss.pop3()
	}
}

func (ss *session) hostname() string {
	h := strings.TrimSpace(ss.s.Hostname)
	if h == "" {
		return "mail"
	}
	return h
}

// upgrade switches the connection to TLS (implicit TLS or STARTTLS).
func (ss *session) upgrade(cfg *tls.Config) bool {
	tc := tls.Server(ss.conn, cfg)
	_ = tc.SetDeadline(time.Now().Add(sessionTime))
	if err := tc.Handshake(); err != nil {
		return false
	}
	ss.conn = tc
	ss.r = bufio.NewReader(tc)
	ss.tls = true
	return true
}

func (ss *session) write(s string) bool {
	_, err := io.WriteString(ss.conn, s)
	return err == nil
}

// readLine reads one line without its CR LF; longer lines end the session.
func (ss *session) readLine() (string, error) {
	var b []byte
	for {
		c, err := ss.r.ReadByte()
		if err != nil {
			return "", err
		}
		if c == '\n' {
			return strings.TrimRight(string(b), "\r"), nil
		}
		if len(b) >= maxLine {
			return "", errors.New("line too long")
		}
		b = append(b, c)
	}
}

// readN reads an IMAP literal of n bytes.
func (ss *session) readN(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := io.ReadFull(ss.r, buf); err != nil {
		return "", err
	}
	return string(buf), nil
}

func (ss *session) report(user, pass, mech string) {
	ss.captured = true
	ss.auths++
	user = clean(user)
	pass = clean(pass)
	if ss.s.Report != nil {
		ss.s.Report(queue.Event{
			Service:    ss.s.Proto,
			Username:   user,
			Password:   pass,
			SourceIP:   ss.src,
			SourcePort: ss.sport,
			EventType:  "login_attempt",
			Summary:    strings.ToUpper(ss.s.Proto) + " login_attempt user=" + user,
			Raw:        ss.raw(mech),
		})
	}
	jarnis.Logf("%s capture %s user=%q mech=%s (denied)", ss.s.Proto, ss.src, clip(user, 64), mech)
	time.Sleep(denyDelay)
}

func (ss *session) raw(mech string) map[string]any {
	raw := map[string]any{"tls": ss.tls}
	if mech != "" {
		raw["authMech"] = mech
	}
	if _, port, err := net.SplitHostPort(ss.conn.LocalAddr().String()); err == nil {
		raw["port"] = port
	}
	if ss.mailFrom != "" {
		raw["mailFrom"] = ss.mailFrom
	}
	if len(ss.rcptTo) > 0 {
		raw["rcptTo"] = strings.Join(ss.rcptTo, ", ")
	}
	return raw
}

// reportConnection reports a session without a login (scans, relay tests).
func (ss *session) reportConnection() {
	if ss.captured || ss.s.Report == nil {
		return
	}
	summary := strings.ToUpper(ss.s.Proto) + " connection"
	if len(ss.rcptTo) > 0 {
		summary = "SMTP relay attempt"
	}
	ss.s.Report(queue.Event{
		Service:    ss.s.Proto,
		SourceIP:   ss.src,
		SourcePort: ss.sport,
		EventType:  "connection",
		Summary:    summary,
		Raw:        ss.raw(""),
	})
}

// saslPlain decodes "authzid NUL authcid NUL password".
func saslPlain(b64 string) (user, pass string, ok bool) {
	raw, ok := decode64(b64)
	if !ok {
		return "", "", false
	}
	parts := strings.SplitN(raw, "\x00", 3)
	if len(parts) != 3 {
		return "", "", false
	}
	user = parts[1]
	if user == "" {
		user = parts[0]
	}
	return user, parts[2], true
}

func decode64(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if b, err := base64.StdEncoding.DecodeString(s); err == nil {
		return string(b), true
	}
	if b, err := base64.RawStdEncoding.DecodeString(s); err == nil {
		return string(b), true
	}
	return "", false
}

// clean keeps printable text, max 200 bytes.
func clean(s string) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
	return clip(strings.TrimSpace(s), 200)
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// verb splits "CMD rest" and upper-cases CMD.
func verb(line string) (string, string) {
	line = strings.TrimSpace(line)
	cmd, rest, _ := strings.Cut(line, " ")
	return strings.ToUpper(cmd), strings.TrimSpace(rest)
}
