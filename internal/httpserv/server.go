package httpserv

import (
	"crypto/sha1"
	"crypto/tls"
	"encoding/json"
	"errors"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/textproto"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/j-a-r-n-i-s/honeypot/internal/cvematch"
	"github.com/j-a-r-n-i-s/honeypot/internal/jarnis"
	"github.com/j-a-r-n-i-s/honeypot/internal/netaddr"
	"github.com/j-a-r-n-i-s/honeypot/internal/queue"
	"github.com/j-a-r-n-i-s/honeypot/internal/rulepack"
)

// DecoyResponsesEnv enables static CVE decoy_response replies when set to
// exactly DecoyResponsesOn ("1"). Any other value (including unset) keeps the
// historical default login-page behaviour.
const (
	DecoyResponsesEnv = "JARNIS_DECOY_RESPONSES"
	DecoyResponsesOn  = "1"
)

// DecoyResponsesEnabled reports whether Köder-Antworten are on.
func DecoyResponsesEnabled() bool {
	return os.Getenv(DecoyResponsesEnv) == DecoyResponsesOn
}

// Active CVE matcher comes from rulepack (base at boot; portal packs swap via
// atomic.Pointer). Hits become one `http cve hit` log line each and
// raw.cve_hits / raw.rules_version on the event (P2-13/P2-14).

// CVE log clip lengths (before %q). Path and UA match logHit; query uses the
// path budget; method matches requestDetails (16). Body and headers are not
// logged (konzept 4.3; headers may carry Cookie/Authorization).
const (
	cveLogClipPath   = 200
	cveLogClipQuery  = 200
	cveLogClipUA     = 120
	cveLogClipMethod = 16
)

// maxConns caps concurrent connections per Server, like the SSH/Telnet cap.
const maxConns = 64

// Server is the HTTP decoy. With TLS set it serves HTTPS on the same handler
// (self-signed decoy certificate, see internal/tlscert).
type Server struct {
	Addr string
	// WrapListener (optional) wraps the bound listener, e.g. health.Tracker.Wrap.
	WrapListener func(net.Listener) net.Listener
	Designs      func() []jarnis.Design
	Mode         func() string
	Report       func(queue.Event)
	TLS          *tls.Config
	rr           atomic.Uint64
	mu           sync.Mutex
	server       *http.Server
	ln           net.Listener
}

// Listen opens the TCP listener without serving yet (see Serve).
func (s *Server) Listen() error {
	ln, err := net.Listen("tcp", s.Addr)
	if err != nil {
		return err
	}
	if s.WrapListener != nil {
		ln = s.WrapListener(ln)
	}
	// Outside WrapListener, so the health tracker keeps seeing every Accept;
	// inside TLS, so surplus connections are closed before any handshake.
	ln = &limitListener{Listener: ln, sem: make(chan struct{}, maxConns)}
	if s.TLS != nil {
		ln = tls.NewListener(ln, s.TLS)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handle)
	s.mu.Lock()
	s.ln = ln
	s.server = &http.Server{
		Addr:              s.Addr,
		Handler:           mux,
		ReadHeaderTimeout: 8 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	s.mu.Unlock()
	if s.TLS != nil {
		log.Printf("https listen %s (self-signed, no real sessions)", ln.Addr())
	} else {
		log.Printf("http listen %s (no real sessions)", ln.Addr())
	}
	return nil
}

// Serve serves HTTP on the listener opened by Listen.
func (s *Server) Serve() error {
	s.mu.Lock()
	srv, ln := s.server, s.ln
	s.mu.Unlock()
	if srv == nil || ln == nil {
		return errors.New("httpserv: Serve called before Listen")
	}
	return srv.Serve(ln)
}

func (s *Server) ListenAndServe() error {
	if err := s.Listen(); err != nil {
		return err
	}
	return s.Serve()
}

// ListenAddr is the bound address after Listen.
func (s *Server) ListenAddr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return nil
	}
	return s.ln.Addr()
}

func (s *Server) Close() error {
	s.mu.Lock()
	srv, ln := s.server, s.ln
	s.mu.Unlock()
	if srv != nil {
		err := srv.Close()
		if ln != nil {
			_ = ln.Close()
		}
		return err
	}
	return nil
}

// wroteResponse records whether the handler has already committed a status
// or body. A panic after that must not call WriteHeader again.
type wroteResponse struct {
	http.ResponseWriter
	wrote bool
}

func (w *wroteResponse) WriteHeader(code int) {
	// Set the flag before delegating: the underlying WriteHeader can panic
	// after the status is already committed.
	w.wrote = true
	w.ResponseWriter.WriteHeader(code)
}

func (w *wroteResponse) Write(b []byte) (int, error) {
	w.wrote = true
	return w.ResponseWriter.Write(b)
}

func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	src, sport := netaddr.Split(r.RemoteAddr)
	bw := &wroteResponse{ResponseWriter: w}
	w = bw
	// net/http would recover too, but log it our way and close the
	// connection instead of printing a stack trace per hostile request.
	defer func() {
		if rec := recover(); rec != nil {
			if rec == http.ErrAbortHandler {
				panic(rec)
			}
			// %q keeps a panic value that contains newlines or control
			// characters on one log line (log injection).
			log.Printf("http: recovered panic in request from %s: %q", src, rec)
			if !bw.wrote {
				w.Header().Set("Connection", "close")
				http.Error(w, "Internal Server Error", http.StatusInternalServerError)
				return
			}
			// Status or body already went out. http.Error would call
			// WriteHeader again ("superfluous response.WriteHeader") and
			// append a 500 body to the response already in flight.
			panic(http.ErrAbortHandler)
		}
	}()
	allowed := r.Method == http.MethodGet || r.Method == http.MethodPost || r.Method == http.MethodHead

	var posted []byte
	if allowed && r.Method == http.MethodPost {
		posted = readLimitedPost(r)
	} else if r.Method != http.MethodGet && r.Method != http.MethodHead {
		// PUT, PATCH, DELETE, PROPFIND ...: keep the body for the log.
		posted = readLimitedBody(r)
	}
	user, pass := "", ""
	if allowed {
		user, pass = extractCreds(r)
		if user == "" && pass == "" {
			user, pass = jsonCreds(r, posted)
		}
	}
	attack := php2shellAttempt(r, posted)
	nodeKind := ""
	if !attack { // php2shell takes precedence
		nodeKind = node2shellAttempt(r, posted)
	}
	cveRes := matchCVERules(r, posted, attack, nodeKind)

	if s.Report != nil {
		raw := requestDetails(r, posted)
		if attack || nodeKind != "" {
			// Tagged upload/RSC probes keep their existing contract: no body copy.
			delete(raw, "body")
		}
		loginSummary := "HTTP login_attempt user=" + user
		connSummary := "HTTP connection " + r.Method + " " + r.URL.Path
		if attack {
			raw["attack"] = "php2shell"
			loginSummary = "PHP2Shell probe"
			connSummary = "PHP2Shell probe"
		} else if nodeKind != "" {
			node2shellFields(raw, r, nodeKind, posted)
			loginSummary = "Node2Shell probe (" + nodeKind + ")"
			connSummary = loginSummary
		}
		attachCVEHits(raw, cveRes.Hits)
		if user != "" || pass != "" {
			s.Report(queue.Event{
				Service:    "http",
				Username:   user,
				Password:   pass,
				SourceIP:   src,
				SourcePort: sport,
				UserAgent:  clip(r.UserAgent(), 400),
				EventType:  "login_attempt",
				Summary:    loginSummary,
				Raw:        raw,
			})
		} else {
			s.Report(queue.Event{
				Service:    "http",
				SourceIP:   src,
				SourcePort: sport,
				UserAgent:  clip(r.UserAgent(), 400),
				EventType:  "connection",
				Summary:    connSummary,
				Raw:        raw,
			})
		}
	}

	logHit(src, r, user, pass, attack, nodeKind)
	logCVEHits(src, r, cveRes.Hits)

	if !allowed {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if DecoyResponsesEnabled() && cveRes.Decoy != nil {
		writeDecoyResponse(w, r.Method, cveRes.Decoy)
		return
	}

	page := s.pageFor(src)
	if r.Method == http.MethodPost || user != "" {
		page = injectError(page)
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	// Never set a session cookie.
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.WriteString(w, page)
	}
}

// writeDecoyResponse sends a validated static decoy_response verbatim (no
// templates, no request substitution). Cache-Control, X-Content-Type-Options
// and Referrer-Policy from the default answer stay unless the rule sets them.
// Content-Type is not forced (the rule may set it). Set-Cookie is never sent.
// Status 204/205/304 never get a body. HEAD omits the body (same as the
// default path; net/http.Server also strips HEAD bodies via response.bodyAllowed).
func writeDecoyResponse(w http.ResponseWriter, method string, d *cvematch.DecoyResponse) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	seen := map[string]bool{}
	for _, h := range d.Headers {
		if strings.EqualFold(h.Name, "Set-Cookie") {
			continue
		}
		canon := textproto.CanonicalMIMEHeaderKey(h.Name)
		if !seen[canon] {
			w.Header().Del(canon)
			seen[canon] = true
		}
		w.Header().Add(h.Name, h.Value)
	}
	w.WriteHeader(d.Status)
	if cvematch.NoBodyStatus(d.Status) || method == http.MethodHead {
		return
	}
	_, _ = io.WriteString(w, d.Body)
}

func extractCreds(r *http.Request) (user, pass string) {
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(nil, r.Body, 32<<10)
		_ = r.ParseForm()
	}
	form := r.Form
	if form == nil {
		form = r.URL.Query()
	}
	// Field names of common portals too: WordPress (log/pwd), Java/Tomcat
	// (j_username/j_password), Fortinet (credential), Microsoft (loginfmt).
	user = first(form, "username", "user", "email", "login", "userid", "account", "log", "j_username", "loginfmt", "upn", "uname", "mail")
	pass = first(form, "password", "pass", "passwd", "pwd", "j_password", "credential", "passwort", "secretkey")
	if u, p, ok := r.BasicAuth(); ok {
		if user == "" {
			user = u
		}
		if pass == "" {
			pass = p
		}
	}
	return clip(user, 200), clip(pass, 200)
}

// jsonCreds reads a login from a JSON body (API-style sign-in forms).
func jsonCreds(r *http.Request, body []byte) (user, pass string) {
	if len(body) == 0 || !strings.Contains(strings.ToLower(r.Header.Get("Content-Type")), "json") {
		return "", ""
	}
	var m map[string]any
	if json.Unmarshal(body, &m) != nil {
		return "", ""
	}
	pick := func(keys ...string) string {
		for _, k := range keys {
			for mk, v := range m {
				if strings.EqualFold(mk, k) {
					if s, ok := v.(string); ok && s != "" {
						return s
					}
				}
			}
		}
		return ""
	}
	user = pick("username", "user", "email", "login", "userid", "account", "loginfmt", "upn")
	pass = pick("password", "pass", "passwd", "pwd")
	return clip(user, 200), clip(pass, 200)
}

// Header names kept in the event (values clipped). Cookies and auth headers
// are left out on purpose: they add little and may carry third-party secrets.
var keepHeaders = []string{
	"Host", "Content-Type", "Content-Length", "Accept", "Accept-Language", "Accept-Encoding",
	"Referer", "Origin", "X-Forwarded-For", "X-Real-Ip", "X-Requested-With", "X-Api-Version",
	"Next-Action", "Rsc", "Upgrade", "Connection", "Transfer-Encoding", "Range", "Soapaction",
}

// requestDetails is the raw part of an HTTP event: what was asked for, how,
// and a clipped copy of the body, so the JARNIS log can match exploits (CVEs).
func requestDetails(r *http.Request, body []byte) map[string]any {
	raw := map[string]any{"path": clip(r.URL.Path, 1024), "method": clip(r.Method, 16)}
	if q := r.URL.RawQuery; q != "" {
		raw["query"] = clip(q, 1024)
	}
	if h := r.Host; h != "" {
		raw["host"] = clip(h, 200)
	}
	hdr := map[string]string{}
	for _, k := range keepHeaders {
		if v := r.Header.Get(k); v != "" {
			hdr[k] = clip(v, 512)
		}
	}
	// Any header value that looks like an injection payload is kept too
	// (Log4Shell, Shellshock and OGNL often hide in arbitrary headers).
	n := 0
	for k, vs := range r.Header {
		if n >= 8 || len(vs) == 0 {
			break
		}
		v := vs[0]
		if strings.Contains(v, "${") || strings.Contains(v, "() {") || strings.Contains(v, "%{") {
			hdr[clip(k, 64)] = clip(v, 512)
			n++
		}
	}
	if len(hdr) > 0 {
		raw["headers"] = hdr
	}
	// Multipart uploads (files, PHP2Shell) are not copied.
	if len(body) > 0 && !strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/") {
		raw["body"] = printable(body, 2048)
	}
	if r.TLS != nil {
		raw["tls"] = true
		if sni := r.TLS.ServerName; sni != "" {
			raw["sni"] = clip(sni, 200)
		}
	}
	return raw
}

// printable keeps the first n bytes of b as text: valid UTF-8 stays,
// control bytes other than tab/newline become '.'.
func printable(b []byte, n int) string {
	if len(b) > n {
		b = b[:n]
	}
	out := make([]rune, 0, len(b))
	for _, r := range strings.ToValidUTF8(string(b), ".") {
		switch {
		case r == '\n', r == '\t':
			out = append(out, r)
		case r < 32, r == 0x7f:
			out = append(out, '.')
		default:
			out = append(out, r)
		}
	}
	return string(out)
}

func first(v map[string][]string, keys ...string) string {
	for _, k := range keys {
		if xs := v[k]; len(xs) > 0 && xs[0] != "" {
			return xs[0]
		}
	}
	return ""
}

func (s *Server) pageFor(ip string) string {
	var designs []jarnis.Design
	if s.Designs != nil {
		designs = s.Designs()
	}
	if len(designs) == 0 {
		return defaultPage()
	}
	idx := 0
	mode := "sticky-per-ip"
	if s.Mode != nil {
		mode = strings.ToLower(s.Mode())
	}
	switch mode {
	case "round-robin":
		idx = int(s.rr.Add(1)-1) % len(designs)
	case "random":
		idx = int(s.rr.Add(1)-1) % len(designs)
	default:
		sum := sha1.Sum([]byte(ip))
		idx = int(sum[0]) % len(designs)
	}
	d := designs[idx]
	html := d.HTMLContent
	if html == "" {
		html = defaultPage()
	}
	if d.CSSContent != "" && !strings.Contains(html, d.CSSContent) {
		html = injectCSS(html, d.CSSContent)
	}
	return html
}

func injectCSS(html, css string) string {
	tag := "<style>" + css + "</style>"
	if i := strings.Index(strings.ToLower(html), "</head>"); i >= 0 {
		return html[:i] + tag + html[i:]
	}
	return tag + html
}

func injectError(html string) string {
	msg := `<p style="color:#b91c1c;font:14px/1.4 system-ui,sans-serif;margin:12px 0">Sign-in failed. Check your credentials and try again.</p>`
	low := strings.ToLower(html)
	if i := strings.Index(low, "<form"); i >= 0 {
		return html[:i] + msg + html[i:]
	}
	if i := strings.Index(low, "<body"); i >= 0 {
		if j := strings.Index(html[i:], ">"); j >= 0 {
			at := i + j + 1
			return html[:at] + msg + html[at:]
		}
	}
	return msg + html
}

func defaultPage() string {
	return `<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Sign in</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#0f0f1a;color:#fff;font-family:system-ui,sans-serif}
.card{width:min(22rem,92vw);background:#171728;border:1px solid #ffffff22;border-radius:1.25rem;padding:1.5rem}
label{display:block;font-size:11px;letter-spacing:.12em;text-transform:uppercase;color:#ffffff73;margin:12px 0 6px}
input{width:100%;box-sizing:border-box;border-radius:12px;border:1px solid #ffffff26;background:#ffffff0d;color:#fff;padding:10px 12px}
button{margin-top:16px;width:100%;border:0;border-radius:12px;padding:12px;font-weight:600;color:#fff;background:linear-gradient(180deg,#7c3aed,#5b21b6);cursor:pointer}
h1{margin:0 0 4px;font-size:1.25rem}p{margin:0 0 8px;color:#ffffff8a;font-size:.9rem}</style></head>
<body><div class="card"><h1>Sign in</h1><p>Enter your credentials to continue</p>
<form method="post" action="/login"><label>Username</label><input name="username" autocomplete="username">
<label>Password</label><input name="password" type="password" autocomplete="current-password">
<button type="submit">Sign in</button></form></div></body></html>`
}

func clip(s string, n int) string { return queue.Clip(s, n) }

// limitListener caps concurrent connections. When full, Accept still drains the
// listen queue but closes the surplus immediately instead of waiting for a slot.
type limitListener struct {
	net.Listener
	sem chan struct{}
}

func (l *limitListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.sem <- struct{}{}:
			return &limitConn{Conn: c, sem: l.sem}, nil
		default:
			_ = c.Close()
		}
	}
}

type limitConn struct {
	net.Conn
	sem  chan struct{}
	once sync.Once
}

func (c *limitConn) Close() error {
	err := c.Conn.Close()
	c.once.Do(func() { <-c.sem })
	return err
}

// Escape is available if templates ever interpolate attacker text into HTML.
func Escape(s string) string { return html.EscapeString(s) }

// logHit writes one container-log line per HTTP request (P28). Before, only
// requests with credentials were logged, so PHP2Shell probes and plain hits
// were reported to JARNIS but invisible in `docker logs`. Never logs the
// password; path and user agent are quoted and clipped.
func logHit(src string, r *http.Request, user, pass string, attack bool, nodeKind string) {
	path := clip(r.URL.Path, 200)
	ua := clip(r.UserAgent(), 120)
	switch {
	case attack:
		jarnis.Logf("http php2shell probe %s %s path=%q ua=%q", src, r.Method, path, ua)
	case nodeKind != "":
		jarnis.Logf("http node2shell probe kind=%s %s %s path=%q ua=%q", nodeKind, src, r.Method, path, ua)
	case user != "" || pass != "":
		jarnis.Logf("http capture %s user=%q path=%q (denied)", src, clip(user, 64), path) // L1: user clipped to 64
	default:
		jarnis.Logf("http hit %s %s path=%q ua=%q", src, r.Method, path, ua)
	}
}

// matchCVERules runs the built-in CVE matcher on the full posted body (up to
// 32 KiB). Callers attach hits to the event and log one line per hit.
func matchCVERules(r *http.Request, body []byte, attack bool, nodeKind string) cvematch.Result {
	ev := cvematch.Event{
		Method:  r.Method,
		Path:    r.URL.Path,
		Query:   r.URL.RawQuery,
		Body:    string(body),
		UA:      r.UserAgent(),
		Headers: map[string]string{},
	}
	for k, vs := range r.Header {
		if len(vs) > 0 {
			ev.Headers[k] = vs[0]
		}
	}
	if attack {
		ev.Attack = "php2shell"
	} else if nodeKind != "" {
		ev.Attack = "node2shell"
		ev.AttackKind = nodeKind
	}
	return rulepack.Matcher().Match(ev, cvematch.SensorCaps)
}

// attachCVEHits sets raw.cve_hits = [{rule, rev}] and raw.rules_version when
// there is at least one hit. Without hits the map is left unchanged (no empty
// keys). Sensor sends rule IDs only — no CVE IDs and no confidence (portal
// P2-15 / credentials.php will resolve those from the pack).
func attachCVEHits(raw map[string]any, hits []cvematch.Hit) {
	if len(hits) == 0 {
		return
	}
	out := make([]map[string]any, len(hits))
	for i, h := range hits {
		out[i] = map[string]any{"rule": h.RuleID, "rev": h.Rev}
	}
	raw["cve_hits"] = out
	raw["rules_version"] = rulepack.RulesVersion()
}

// logCVEHits writes one container-log line per CVE match.
// Konzept 4.3: attacker values (method, path, query, ua) are clipped then %q.
// cve/kind/confidence come from the active rule for the log only; the event
// stays {rule, rev}. Body and headers are not logged.
//
//	http cve hit cve=<ids|-> rule=<id> rev=<n> kind=<kind> confidence=<confidence> rules=<version> ip=<src> method=%q path=%q query=%q ua=%q
func logCVEHits(src string, r *http.Request, hits []cvematch.Hit) {
	if len(hits) == 0 {
		return
	}
	method := clip(r.Method, cveLogClipMethod)
	path := clip(r.URL.Path, cveLogClipPath)
	query := clip(r.URL.RawQuery, cveLogClipQuery)
	ua := clip(r.UserAgent(), cveLogClipUA)
	rules := rulepack.RulesVersion()
	for _, h := range hits {
		jarnis.Logf("http cve hit cve=%s rule=%s rev=%d kind=%s confidence=%s rules=%s ip=%s method=%q path=%q query=%q ua=%q",
			formatCVELogIDs(h.CVE), h.RuleID, h.Rev, h.Kind, h.Confidence, rules, src, method, path, query, ua)
	}
}

// formatCVELogIDs joins the rule's CVE IDs. "-" when the rule lists none.
func formatCVELogIDs(cves []string) string {
	if len(cves) == 0 {
		return "-"
	}
	return strings.Join(cves, ",")
}
