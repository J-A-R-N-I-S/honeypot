package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/j-a-r-n-i-s/honeypot/internal/health"
	"github.com/j-a-r-n-i-s/honeypot/internal/httpserv"
	"github.com/j-a-r-n-i-s/honeypot/internal/jarnis"
	"github.com/j-a-r-n-i-s/honeypot/internal/mailserv"
	"github.com/j-a-r-n-i-s/honeypot/internal/probe"
	"github.com/j-a-r-n-i-s/honeypot/internal/queue"
	"github.com/j-a-r-n-i-s/honeypot/internal/rulepack"
	"github.com/j-a-r-n-i-s/honeypot/internal/sshserv"
	"github.com/j-a-r-n-i-s/honeypot/internal/telserv"
	"github.com/j-a-r-n-i-s/honeypot/internal/tlscert"
)

// extraServer is an optional decoy (HTTPS, mail). It only joins the health
// check once its port is open, so a busy port never takes the sensor down.
type extraServer struct {
	name string
	srv  interface {
		Listen() error
		Serve() error
	}
}

// startExtras opens the HTTPS and mail decoys (all capture-only). Set
// MAIL_SERVICES=off to skip the mail ports.
func startExtras(listeners *health.Tracker, report func(queue.Event), designs func() []jarnis.Design, mode func() string) {
	host := strings.TrimSpace(os.Getenv("MAIL_HOSTNAME"))
	if host == "" {
		host = "mail"
	}
	tlsCfg, err := tlscert.Config("/var/lib/jarnis-honeypot/tls.pem", host)
	if err != nil {
		log.Printf("tls decoy certificate: %v (https and mail tls off)", err)
	}
	var extras []extraServer
	if tlsCfg != nil {
		extras = append(extras, extraServer{"https", &httpserv.Server{WrapListener: listeners.Wrap("https"), Addr: ":" + strconv.Itoa(envInt("HTTPS_CONTAINER_PORT", 443)), Designs: designs, Mode: mode, Report: report, TLS: tlsCfg}})
	}
	if !strings.EqualFold(strings.TrimSpace(os.Getenv("MAIL_SERVICES")), "off") {
		mail := []struct {
			name, proto, env string
			port             int
			implicitTLS      bool
		}{
			{"smtp", "smtp", "SMTP_CONTAINER_PORT", 25, false},
			{"submission", "smtp", "SUBMISSION_CONTAINER_PORT", 587, false},
			{"smtps", "smtp", "SMTPS_CONTAINER_PORT", 465, true},
			{"imap", "imap", "IMAP_CONTAINER_PORT", 143, false},
			{"imaps", "imap", "IMAPS_CONTAINER_PORT", 993, true},
			{"pop3", "pop3", "POP3_CONTAINER_PORT", 110, false},
			{"pop3s", "pop3", "POP3S_CONTAINER_PORT", 995, true},
		}
		for _, m := range mail {
			if m.implicitTLS && tlsCfg == nil {
				continue
			}
			ms := &mailserv.Server{WrapListener: listeners.Wrap(m.name), Addr: ":" + strconv.Itoa(envInt(m.env, m.port)), Proto: m.proto, Hostname: host, StartTLS: tlsCfg, Report: report}
			if m.implicitTLS {
				ms.TLS, ms.StartTLS = tlsCfg, nil
			}
			extras = append(extras, extraServer{m.name, ms})
		}
	}
	for _, x := range extras {
		if err := x.srv.Listen(); err != nil {
			log.Printf("%s listen: %v (skipped)", x.name, err)
			continue
		}
		listeners.Expect(x.name)
		go func(x extraServer) { log.Fatalf("%s: %v", x.name, x.srv.Serve()) }(x)
	}
}

func envInt(k string, def int) int {
	v := os.Getenv(k)
	if v == "" {
		return def
	}
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 || n > 65535 {
		return def
	}
	return n
}

func tokenFromEnv() string {
	t := strings.TrimSpace(os.Getenv("HONEYPOT_TOKEN"))
	return strings.Trim(t, `"'`)
}

// codeFromEnv is the one-time portal code of the short docker run command.
// HONEYPOT_TOKEN wins when both are set.
func codeFromEnv() string {
	return strings.Trim(strings.TrimSpace(os.Getenv("HONEYPOT_CODE")), `"'`)
}

func validToken(t string) bool {
	return len(t) >= 20 && t != "${HONEYPOT_TOKEN}"
}

// resolveToken picks the sensor API token for check-in.
// Priority: valid env token; else HONEYPOT_CODE via enroll; else a valid token
// already stored in enroll.json; else ok=false (caller waits for env).
// enroll is injected so tests need no network. logf must never receive the token.
func resolveToken(envToken, code, enrollPath string, enroll func(code, path string) (string, error), logf func(string, ...any)) (token string, ok bool) {
	if validToken(envToken) {
		return envToken, true
	}
	if code != "" {
		got, err := enroll(code, enrollPath)
		if err != nil {
			logf("HONEYPOT_CODE not accepted: %v. Get a new command in the portal and recreate the container", err)
		} else {
			token = got
		}
		if validToken(token) {
			return token, true
		}
		return "", false
	}
	stored, err := jarnis.LoadStoredToken(enrollPath)
	if err == nil && validToken(stored) {
		logf("using stored token from enroll.json")
		return stored, true
	}
	return "", false
}

// fallbackIPFromEnv reads JARNIS_API_FALLBACK_IP: unset/empty = default,
// "off"/"none" = disabled, otherwise an IP literal.
func fallbackIPFromEnv() string {
	v := strings.TrimSpace(os.Getenv("JARNIS_API_FALLBACK_IP"))
	switch strings.ToLower(v) {
	case "":
		return jarnis.DefaultAPIFallbackIP
	case "off", "none":
		return ""
	}
	if net.ParseIP(v) == nil {
		log.Printf("ignoring invalid JARNIS_API_FALLBACK_IP %q — using %s", v, jarnis.DefaultAPIFallbackIP)
		return jarnis.DefaultAPIFallbackIP
	}
	return v
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("jarnis-hp ")

	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "-version" || os.Args[1] == "version") {
		fmt.Println(jarnis.ReportedVersion())
		os.Exit(0)
	}

	// Docker HEALTHCHECK (P31): `jarnis-honeypot healthcheck` only reads the
	// heartbeat file; it never connects to the decoy ports (that would be
	// reported as an attack from 127.0.0.1).
	if len(os.Args) > 1 && os.Args[1] == "healthcheck" {
		now := time.Now()
		limit, warn := health.TokenWaitMax()
		if warn != "" {
			log.Print(warn)
		}
		beat, err := health.ReadBeat(health.Path(), now, health.MaxAge)
		if err == nil {
			// waiting-token: healthy up to JARNIS_TOKEN_WAIT_MAX (default 24h, H2a),
			// so autoheal does not restart-loop, but a stuck sensor still surfaces.
			var msg string
			msg, err = health.Evaluate(beat, now, limit)
			if err == nil {
				log.Print(msg)
				os.Exit(0)
			}
		}
		log.Printf("unhealthy: %v", err)
		os.Exit(1)
	}

	log.Printf("version %s", jarnis.ReportedVersion())

	token, ok := resolveToken(tokenFromEnv(), codeFromEnv(), jarnis.DefaultEnrollPath, func(code, path string) (string, error) {
		waitSince := time.Now()
		beat := func() {
			if err := health.TouchWaiting(health.Path(), time.Now(), waitSince); err != nil {
				log.Printf("health heartbeat: %v", err)
			}
		}
		beat()
		cli := jarnis.NewWithOptions("https://jarnis.io/api", "", "", jarnis.Options{FallbackIP: fallbackIPFromEnv()})
		return cli.Enroll(code, path, func(d time.Duration) {
			for ; d > 0; d -= 15 * time.Second {
				beat()
				time.Sleep(min(d, 15*time.Second))
			}
		})
	}, log.Printf)
	if !ok {
		log.Printf("waiting for HONEYPOT_TOKEN (env only — not the start command)")
		waitSince := time.Now()
		for {
			if err := health.TouchWaiting(health.Path(), time.Now(), waitSince); err != nil {
				log.Printf("health heartbeat: %v", err)
			}
			time.Sleep(15 * time.Second)
			token = tokenFromEnv()
			if validToken(token) {
				break
			}
		}
	}

	sshPort := envInt("SSH_CONTAINER_PORT", 22)
	telPort := envInt("TELNET_CONTAINER_PORT", 23)
	httpPort := envInt("HTTP_CONTAINER_PORT", 80)

	cli := jarnis.NewWithOptions("https://jarnis.io/api", "", token, jarnis.Options{FallbackIP: fallbackIPFromEnv()})
	q := queue.New(500)

	var mu sync.RWMutex
	var live jarnis.Config
	live.Services.SSH.Banner = "WARNING: This system is monitored.\n"
	live.Services.Telnet.Banner = live.Services.SSH.Banner
	interval := 300

	// SSH identification string: SSH_SERVER_VERSION > config
	// services.ssh.serverVersion > per-install default from the host key.
	sshVersionEnv := strings.TrimSpace(os.Getenv("SSH_SERVER_VERSION"))
	if sshVersionEnv != "" && !sshserv.ValidVersion(sshVersionEnv) {
		log.Printf("ignoring invalid SSH_SERVER_VERSION %q (want e.g. %q)", sshVersionEnv, sshserv.DefaultVersion)
		sshVersionEnv = ""
	}

	rulepack.SetLogf(jarnis.Logf)

	var rulesSync *jarnis.RulesSync // set after cachePath is known
	// skipRulesSync: config LoadCache must not count as the start rules fetch
	// (that needs a live config poll). Live Apply clears this flag.
	skipRulesSync := true

	apply := func(cfg *jarnis.Config) {
		mu.Lock()
		if v := cfg.Services.SSH.ServerVersion; v != "" && !sshserv.ValidVersion(v) {
			log.Printf("ignoring invalid config services.ssh.serverVersion %q", v)
		}
		live = *cfg
		interval = int(cfg.UpdateIntervalSeconds.Clamp())
		mu.Unlock()
		// Identity is NOT taken from here: see Poller.SetIdentity.
		if !skipRulesSync && rulesSync != nil {
			rulesSync.Sync(cfg.RulesVersion)
		}
	}
	bannerSSH := func() string {
		mu.RLock()
		defer mu.RUnlock()
		return live.Services.SSH.Banner
	}
	bannerTel := func() string {
		mu.RLock()
		defer mu.RUnlock()
		return live.Services.Telnet.Banner
	}
	sshVersion := func() string {
		if sshVersionEnv != "" {
			return sshVersionEnv
		}
		mu.RLock()
		defer mu.RUnlock()
		return live.Services.SSH.ServerVersion
	}
	designs := func() []jarnis.Design {
		mu.RLock()
		defer mu.RUnlock()
		return live.Services.HTTP.Designs
	}
	mode := func() string {
		mu.RLock()
		defer mu.RUnlock()
		return live.Services.HTTP.RotationMode
	}

	tracker := probe.New()
	report := tracker.Report(func(ev queue.Event) { q.Push(ev) })

	cachePath := strings.TrimSpace(os.Getenv("CONFIG_CACHE_PATH"))
	switch strings.ToLower(cachePath) {
	case "":
		cachePath = jarnis.DefaultConfigCachePath
	case "off", "none":
		cachePath = ""
	}
	rulesPath := ""
	if cachePath != "" {
		rulesPath = jarnis.RulesCachePathBeside(cachePath)
	}
	rulesSync = &jarnis.RulesSync{
		Fetch:     cli.FetchRules,
		CachePath: rulesPath,
	}
	// Last good signed pack first (full re-verify); bad cache → base rules.
	rulesSync.LoadCache()

	auth := &jarnis.AuthWatch{}
	poller := &jarnis.Poller{
		Auth:        auth,
		Fetch:       cli.FetchConfig,
		Apply:       apply,
		SetIdentity: cli.SetHoneypotID,
		CachePath:   cachePath,
		Interval: func() time.Duration {
			mu.RLock()
			defer mu.RUnlock()
			return time.Duration(interval) * time.Second
		},
	}
	// Last good config first (banners, designs — never the honeypot ID), so
	// the listeners have the right look even when the API is unreachable.
	poller.LoadCache()
	skipRulesSync = false

	// H1: the heartbeat is only refreshed while all three listeners accept.
	listeners := health.NewTracker("ssh", "telnet", "http")

	// Open every port BEFORE talking to the API: a slow or unreachable
	// control plane must never keep the decoy offline.
	sshSrv := &sshserv.Server{WrapListener: listeners.Wrap("ssh"), Addr: ":" + strconv.Itoa(sshPort), KeyPath: "/var/lib/jarnis-honeypot/ssh_host_ecdsa", Banner: bannerSSH, Version: sshVersion, Report: report}
	if err := sshSrv.Listen(); err != nil {
		log.Fatalf("ssh listen %s: %v", sshSrv.Addr, err)
	}
	telSrv := &telserv.Server{WrapListener: listeners.Wrap("telnet"), Addr: ":" + strconv.Itoa(telPort), Banner: bannerTel, Report: report}
	if err := telSrv.Listen(); err != nil {
		log.Fatalf("telnet listen %s: %v", telSrv.Addr, err)
	}
	httpSrv := &httpserv.Server{WrapListener: listeners.Wrap("http"), Addr: ":" + strconv.Itoa(httpPort), Designs: designs, Mode: mode, Report: report}
	if err := httpSrv.Listen(); err != nil {
		log.Fatalf("http listen %s: %v", httpSrv.Addr, err)
	}
	go func() { log.Fatalf("ssh: %v", sshSrv.Serve()) }()
	go func() { log.Fatalf("telnet: %v", telSrv.Serve()) }()
	go func() { log.Fatalf("http: %v", httpSrv.Serve()) }()
	startExtras(listeners, report, designs, mode)

	log.Printf("sensor up ports ssh=:%d telnet=:%d http=:%d", sshPort, telPort, httpPort)

	// Heartbeat for the container HEALTHCHECK (H1): refreshed every 15s only
	// while every decoy listener is still accepting; otherwise it goes stale
	// and the healthcheck turns unhealthy after health.MaxAge.
	go func() {
		hp := health.Path()
		lastErr := ""
		time.Sleep(2 * time.Second) // let the Serve goroutines reach Accept()
		for {
			err := listeners.Healthy(time.Now(), 30*time.Second)
			if err == nil {
				// H2a: a rejected token is not "OK" — report waiting-token
				// (healthy only up to JARNIS_TOKEN_WAIT_MAX).
				if w, since := auth.Waiting(); w {
					err = health.TouchWaiting(hp, time.Now(), since)
				} else {
					err = health.Touch(hp, time.Now())
				}
			}
			msg := ""
			if err != nil {
				msg = err.Error()
			}
			if msg != lastErr {
				if msg != "" {
					log.Printf("health: heartbeat not refreshed: %s", msg)
				} else if lastErr != "" {
					log.Printf("health: listeners accepting again")
				}
				lastErr = msg
			}
			time.Sleep(15 * time.Second)
		}
	}()
	log.Printf("no interactive login is possible — credentials are captured and sent to JARNIS only")

	// Config: fetch now, retry with backoff 5s/10s/30s/60s/60s…, then poll.
	go poller.Run(context.Background())

	go func() {
		// Stats() is reported from this credential check-in loop. The first
		// sample is logged at startup; later samples only when dropped
		// changed, and at most once a minute, so a retry storm cannot flood
		// the log. Each discard is also logged, rate-limited, inside the queue.
		var (
			logged     bool
			loggedDrop int
			nextStats  time.Time
		)
		for {
			now := time.Now()
			n, dropped := q.Stats()
			if !logged || (dropped != loggedDrop && !now.Before(nextStats)) {
				log.Printf("queue check-in: queued=%d dropped=%d", n, dropped)
				logged = true
				loggedDrop = dropped
				nextStats = now.Add(time.Minute)
			}
			ev, ok := q.PopReady(now)
			if !ok {
				time.Sleep(400 * time.Millisecond)
				continue
			}
			ce := jarnis.CredEvent{
				Service: ev.Service, Username: ev.Username, Password: ev.Password,
				SourceIP: ev.SourceIP, SourcePort: ev.SourcePort, UserAgent: ev.UserAgent, SessionID: ev.SessionID,
				EventType: ev.EventType, Summary: ev.Summary, Raw: ev.Raw,
			}
			err := cli.PostCredential(ce)
			auth.Observe(err, time.Now())
			if err != nil {
				log.Printf("backhaul retry: %v", err)
				delay := time.Duration(2+ev.Tries) * time.Second
				if jarnis.IsAuthError(err) {
					// Rejected token: do not hammer the API (same back-off as config).
					delay = jarnis.AuthRetryDelay
				}
				q.Retry(ev, delay)
			}
		}
	}()

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	log.Printf("shutdown")
}
