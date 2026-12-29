package jarnis

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// getenv reads process environment. Tests replace it to inject
// JARNIS_IMAGE_REF / JARNIS_IMAGE_DIGEST without touching the real env.
var getenv = os.Getenv

// Same rules as website jarnis_honeypot_parse_image_ref / parse_image_digest.
const maxImageRefBytes = 255

var (
	imageDigestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	imageRefBadRe = regexp.MustCompile(`[\x00-\x1f\x7f\s]`)
)

func validImageRef(v string) bool {
	if v == "" || len(v) > maxImageRefBytes {
		return false
	}
	return !imageRefBadRe.MatchString(v)
}

func validImageDigest(v string) bool {
	return imageDigestRe.MatchString(v)
}

// imageCheckinFromEnv returns optional imageRef / imageDigest from env.
// Missing or invalid values are omitted (ok=false); never an error.
func imageCheckinFromEnv() (ref string, refOK bool, digest string, digestOK bool) {
	if v := getenv("JARNIS_IMAGE_REF"); validImageRef(v) {
		ref, refOK = v, true
	}
	if v := getenv("JARNIS_IMAGE_DIGEST"); validImageDigest(v) {
		digest, digestOK = v, true
	}
	return ref, refOK, digest, digestOK
}

// Version is the binary build id, set at link time:
//
//	-ldflags "-X github.com/j-a-r-n-i-s/honeypot/internal/jarnis.Version=<id>"
//
// The image Dockerfile passes ARG VERSION (default dev) and keeps the first
// 12 characters, the same short id deploy/release.json publishes. A build
// that does not set the variable stays "dev" (local go build, or an image
// built without --build-arg VERSION).
var Version = "dev"

// processStartedAt is this Go process start time.
// It is NOT host or Docker daemon uptime: a container recreate or process
// restart resets it. For the typical single-process honeypot image,
// process start ≈ container start. We never read /proc/uptime.
var processStartedAt time.Time

func init() {
	processStartedAt = time.Now().UTC()
}

// ProcessStartedAt returns when THIS Go process started (UTC).
func ProcessStartedAt() time.Time {
	if processStartedAt.IsZero() {
		processStartedAt = time.Now().UTC()
	}
	return processStartedAt.UTC()
}

// ProcessStartedAtRFC3339 is ProcessStartedAt as RFC3339 UTC (boot_time / process_started_at).
func ProcessStartedAtRFC3339() string {
	return ProcessStartedAt().Format(time.RFC3339)
}

// ProcessUptimeSeconds is seconds since THIS Go process started (uptime_seconds).
// Never reads /proc/uptime (host/container wall uptime would be a different field).
func ProcessUptimeSeconds() int {
	sec := int(time.Since(ProcessStartedAt()).Seconds())
	if sec < 0 {
		return 0
	}
	return sec
}

// ReportedVersion is the build id sent on the config poll and on credential
// check-in. A blank link-time value (ldflags -X …Version=) is "dev".
func ReportedVersion() string {
	v := strings.TrimSpace(Version)
	if v == "" {
		return "dev"
	}
	return v
}

func AgentString() string {
	return "jarnis-honeypot/" + ReportedVersion()
}

// Client talks to the JARNIS control plane (config poll + credential backhaul).
type Client struct {
	API   string
	Token string
	HTTP  *http.Client

	idMu       sync.RWMutex
	honeypotID string
}

// HoneypotID is the sensor identity sent with every request ("" until the
// first successful live config fetch, unless set by the constructor).
func (c *Client) HoneypotID() string {
	c.idMu.RLock()
	defer c.idMu.RUnlock()
	return c.honeypotID
}

// SetHoneypotID updates the identity. Only call it with the honeypotId of a
// live, validated config response — never with a cached value: the API
// rejects (403) a honeypotId that does not belong to the token.
func (c *Client) SetHoneypotID(id string) {
	c.idMu.Lock()
	c.honeypotID = id
	c.idMu.Unlock()
}

type ServiceSSH struct {
	Enabled       bool   `json:"enabled"`
	Port          int    `json:"port"`
	HostPort      int    `json:"hostPort"`
	ContainerPort int    `json:"containerPort"`
	Banner        string `json:"banner"`
	// ServerVersion optionally overrides the SSH identification string
	// ("SSH-2.0-…"). The SSH_SERVER_VERSION env var takes precedence.
	ServerVersion string `json:"serverVersion,omitempty"`
}

type ServiceTelnet struct {
	Enabled       bool   `json:"enabled"`
	Port          int    `json:"port"`
	HostPort      int    `json:"hostPort"`
	ContainerPort int    `json:"containerPort"`
	Banner        string `json:"banner"`
}

type Design struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	HTMLContent string `json:"htmlContent"`
	CSSContent  string `json:"cssContent"`
}

type ServiceHTTP struct {
	Enabled       bool     `json:"enabled"`
	Port          int      `json:"port"`
	HostPort      int      `json:"hostPort"`
	ContainerPort int      `json:"containerPort"`
	RotationMode  string   `json:"rotationMode"`
	Designs       []Design `json:"designs"`
}

type Config struct {
	OK                    bool            `json:"ok"`
	HoneypotID            string          `json:"honeypotId"`
	Name                  string          `json:"name"`
	Status                string          `json:"status"`
	UpdateIntervalSeconds IntervalSeconds `json:"updateIntervalSeconds"`
	// RulesVersion is the active portal rule-pack version (P2-14). Absent on
	// old portals; when empty the sensor never calls rules.php.
	RulesVersion string `json:"rulesVersion,omitempty"`
	Services     struct {
		SSH    ServiceSSH    `json:"ssh"`
		Telnet ServiceTelnet `json:"telnet"`
		HTTP   ServiceHTTP   `json:"http"`
	} `json:"services"`
}

type CredEvent struct {
	HoneypotID string         `json:"honeypotId"`
	Token      string         `json:"token,omitempty"`
	Service    string         `json:"service"`
	Username   string         `json:"username"`
	Password   string         `json:"password"`
	SourceIP   string         `json:"sourceIp"`
	SourcePort int            `json:"sourcePort,omitempty"`
	PublicIP   string         `json:"publicIp,omitempty"`
	UserAgent  string         `json:"userAgent,omitempty"`
	SessionID  string         `json:"sessionId,omitempty"`
	Version    string         `json:"version,omitempty"`
	EventType  string         `json:"eventType"`
	Summary    string         `json:"summary,omitempty"`
	Raw        map[string]any `json:"raw,omitempty"`
}

func NormalizeAPI(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimRight(s, "/")
	if s == "" {
		return "https://jarnis.io/api"
	}
	if strings.HasSuffix(s, "/api") {
		return s
	}
	// Accept origin-only values from operators.
	if !strings.Contains(s, "/api/") && !strings.HasSuffix(s, "/api") {
		return s + "/api"
	}
	return s
}

// DefaultAPIFallbackIP is dialed for the API host (jarnis.io) only when the
// normal DNS-based connect fails, e.g. on networks whose firewall blocks
// public DNS resolvers. TLS is still verified against the host name, so a
// wrong or stale IP can only make the fallback fail, never impersonate the
// API. Override or disable with JARNIS_API_FALLBACK_IP.
const DefaultAPIFallbackIP = "116.204.196.220"

// Options tune the control-plane client.
type Options struct {
	// FallbackIP is dialed for the API host when resolving or connecting to
	// it by name fails. "" disables the fallback.
	FallbackIP string
}

// New returns a client with the default options (DNS first, fallback IP
// DefaultAPIFallbackIP).
func New(api, honeypotID, token string) *Client {
	return NewWithOptions(api, honeypotID, token, Options{FallbackIP: DefaultAPIFallbackIP})
}

func NewWithOptions(api, honeypotID, token string, opt Options) *Client {
	base := NormalizeAPI(api)
	u, _ := url.Parse(base)
	sni := "jarnis.io"
	apiHost := ""
	if u != nil && u.Hostname() != "" && net.ParseIP(u.Hostname()) == nil {
		sni = u.Hostname()
		apiHost = u.Hostname()
	}
	fd := &fallbackDialer{
		Host:       apiHost,
		FallbackIP: opt.FallbackIP,
		Dial:       (&net.Dialer{Timeout: 7 * time.Second}).DialContext,
	}
	tr := &http.Transport{
		Proxy:               nil,
		DialContext:         fd.DialContext,
		TLSClientConfig:     &tls.Config{ServerName: sni, MinVersion: tls.VersionTLS12},
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &Client{
		API:        base,
		honeypotID: honeypotID,
		Token:      token,
		HTTP: &http.Client{
			Timeout:   20 * time.Second,
			Transport: tr,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return fmt.Errorf("redirects disabled")
			},
		},
	}
}

// fallbackDialer connects by name (normal DNS) and, for the API host only,
// retries on FallbackIP when that fails.
type fallbackDialer struct {
	Host       string // API host name; "" = never fall back
	FallbackIP string
	Dial       func(ctx context.Context, network, addr string) (net.Conn, error)
}

func (d *fallbackDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil || port == "" {
		host, port = addr, "443"
	}
	target := net.JoinHostPort(host, port)
	conn, err := d.Dial(ctx, "tcp", target)
	if err == nil {
		return conn, nil
	}
	if d.FallbackIP == "" || d.Host == "" || !strings.EqualFold(host, d.Host) || ctx.Err() != nil {
		return nil, err
	}
	conn, ferr := d.Dial(ctx, "tcp", net.JoinHostPort(d.FallbackIP, port))
	if ferr != nil {
		return nil, fmt.Errorf("%w; fallback %s: %v", err, d.FallbackIP, ferr)
	}
	return conn, nil
}

func (c *Client) FetchConfig() (*Config, error) {
	u, err := url.Parse(c.API + "/honeypots/config.php")
	if err != nil {
		return nil, err
	}
	q := u.Query()
	if id := c.HoneypotID(); id != "" {
		q.Set("honeypotId", id)
	}
	// Refresh egress IP on each config poll; best-effort, never fails the request.
	if ip := refreshPublicIP(); ip != "" {
		q.Set("publicIp", ip)
	}
	// Process uptime (not host/Docker daemon uptime). Optional on the Hub:
	// older Hub builds ignore unknown query keys; newer ones store boot time
	// and detect restarts when processStartedAt / bootTime changes.
	q.Set("uptimeSeconds", strconv.Itoa(ProcessUptimeSeconds()))
	started := ProcessStartedAtRFC3339()
	q.Set("bootTime", started)
	q.Set("processStartedAt", started)
	// Binary build id. Unknown query keys are ignored by older Hubs.
	q.Set("version", ReportedVersion())
	// Optional image identity from the updater (JARNIS_IMAGE_REF / DIGEST).
	// Same query transport as uptimeSeconds/version; invalid/missing → omit.
	if ref, ok, dig, dok := imageCheckinFromEnv(); ok || dok {
		if ok {
			q.Set("imageRef", ref)
		}
		if dok {
			q.Set("imageDigest", dig)
		}
	}
	u.RawQuery = q.Encode()
	req, err := http.NewRequest(http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	c.auth(req)
	res, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 2<<20))
	if res.StatusCode != 200 {
		return nil, &StatusError{Op: "config", Code: res.StatusCode, Body: clip(body, 200)}
	}
	return parseConfig(body)
}

// StatusError is a non-200 answer from the API.
type StatusError struct {
	Op   string
	Code int
	Body string
}

func (e *StatusError) Error() string { return fmt.Sprintf("%s %d: %s", e.Op, e.Code, e.Body) }

// IsAuthError reports whether err is a 401/403 from the API: the token (or
// its sensor) was rejected, which retrying quickly will not fix.
func IsAuthError(err error) bool {
	var se *StatusError
	return errors.As(err, &se) && (se.Code == http.StatusUnauthorized || se.Code == http.StatusForbidden)
}

// parseConfig decodes and validates a config response. Only a response with
// ok:true and a honeypotId is usable; anything else ({} or ok:false with
// status 200) is an error, so it neither replaces the live config (and
// clears the banners) nor overwrites a good cache.
func parseConfig(body []byte) (*Config, error) {
	var cfg Config
	if err := json.Unmarshal(body, &cfg); err != nil {
		return nil, err
	}
	if !cfg.OK {
		return nil, fmt.Errorf("config rejected: ok=false: %s", clip(body, 200))
	}
	if strings.TrimSpace(cfg.HoneypotID) == "" {
		return nil, fmt.Errorf("config rejected: no honeypotId")
	}
	cfg.UpdateIntervalSeconds = cfg.UpdateIntervalSeconds.Clamp()
	return &cfg, nil
}

const (
	MinUpdateIntervalSeconds = 30
	MaxUpdateIntervalSeconds = 86400
)

// IntervalSeconds is the poll interval. It accepts any JSON number (also
// 9.3e9 or 120.5) without failing the whole config and saturates instead of
// overflowing; Clamp limits it to 30..86400.
type IntervalSeconds int

func (s *IntervalSeconds) UnmarshalJSON(b []byte) error {
	v := strings.TrimSpace(string(b))
	if v == "null" {
		*s = 0
		return nil
	}
	f, err := strconv.ParseFloat(v, 64)
	if ne, ok := err.(*strconv.NumError); ok && ne.Err == strconv.ErrRange {
		err = nil // ±Inf: saturate below
	}
	if err != nil || math.IsNaN(f) {
		return fmt.Errorf("updateIntervalSeconds: not a number: %s", clip(b, 40))
	}
	switch {
	case f > math.MaxInt32:
		*s = math.MaxInt32
	case f < math.MinInt32:
		*s = math.MinInt32
	default:
		*s = IntervalSeconds(f)
	}
	return nil
}

// Clamp returns the interval limited to MinUpdateIntervalSeconds ..
// MaxUpdateIntervalSeconds (0 and negative values give the minimum).
func (s IntervalSeconds) Clamp() IntervalSeconds {
	if s < MinUpdateIntervalSeconds {
		return MinUpdateIntervalSeconds
	}
	if s > MaxUpdateIntervalSeconds {
		return MaxUpdateIntervalSeconds
	}
	return s
}

func (c *Client) PostCredential(ev CredEvent) error {
	ev.HoneypotID = c.HoneypotID()
	// Body token survives proxies that strip Authorization on POST.
	ev.Token = c.Token
	if ev.EventType == "" {
		ev.EventType = "login_attempt"
	}
	ev.Version = ReportedVersion()
	if ev.PublicIP == "" {
		if ip := getCachedPublicIP(); ip != "" {
			ev.PublicIP = ip
		} else if ip := refreshPublicIP(); ip != "" {
			ev.PublicIP = ip
		}
	}
	payload, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost, c.API+"/honeypots/credentials.php", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	c.auth(req)
	req.Header.Set("Content-Type", "application/json")
	res, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode >= 300 {
		return &StatusError{Op: "credentials", Code: res.StatusCode, Body: clip(body, 200)}
	}
	return nil
}

func (c *Client) auth(req *http.Request) {
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("X-Honeypot-Token", c.Token)
	req.Header.Set("User-Agent", AgentString())
	req.Header.Set("X-Jarnis-Agent", AgentString())
}

func clip(b []byte, n int) string {
	s := strings.TrimSpace(string(b))
	if len(s) > n {
		return s[:n]
	}
	return s
}

func Logf(format string, args ...any) {
	log.Printf(format, args...)
}
