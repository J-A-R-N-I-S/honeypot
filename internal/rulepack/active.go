package rulepack

import (
	"fmt"
	"log"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/j-a-r-n-i-s/honeypot/internal/cvematch"
)

// RulesStaleAfter is how long without a successful rules.php contact (200,
// 304, or 204) before an active portal pack is reported rules_stale.
// The CVE rule format (ops/docs/cve-rule-format.md) has no expires field;
// staleness is therefore measured by last successful portal contact, not by
// pack contents. Detection keeps using the pack; only the status bit changes.
const RulesStaleAfter = 7 * 24 * time.Hour

// Snapshot is the currently active matcher (request path reads via atomic load).
type Snapshot struct {
	Matcher    *cvematch.Matcher
	Version    int
	VersionStr string
	KeyID      string
	ETag       string
	FromPack   bool // true when a portal pack is active (not only base)
}

var active atomic.Pointer[Snapshot]

// lastOKUnix is the Unix time of the last successful rules.php contact
// (200/304/204). Zero means never.
var lastOKUnix atomic.Int64

// staleLogged avoids flooding the log while rules stay stale.
var staleLogged atomic.Bool

func init() {
	StoreBase()
}

// StoreBase installs the embedded base rules as the active matcher.
// Version is 0: base is not a portal pack, so a signed portal pack with
// pack_version 1 may still activate (see ActivateVerified). VersionStr stays
// BaseRulesVersion() for events/logs while FromPack is false.
func StoreBase() {
	active.Store(&Snapshot{
		Matcher:    cvematch.NewBase(),
		Version:    0,
		VersionStr: cvematch.BaseRulesVersion(),
		FromPack:   false,
	})
}

// Current returns the active snapshot (never nil after init).
func Current() *Snapshot {
	s := active.Load()
	if s == nil {
		StoreBase()
		return active.Load()
	}
	return s
}

// RulesVersion returns the active rules_version string for events/logs.
func RulesVersion() string { return Current().VersionStr }

// Matcher returns the active CVE matcher for the request path.
func Matcher() *cvematch.Matcher { return Current().Matcher }

// NoteRulesContact records a successful rules.php response (200/304/204).
func NoteRulesContact(now time.Time) {
	lastOKUnix.Store(now.Unix())
	staleLogged.Store(false)
}

// LastRulesContact returns when rules.php last answered 200/304/204 (zero if never).
func LastRulesContact() time.Time {
	u := lastOKUnix.Load()
	if u == 0 {
		return time.Time{}
	}
	return time.Unix(u, 0).UTC()
}

// IsStale reports whether an active portal pack has gone too long without a
// successful rules.php contact. Base-only sensors are never stale.
func IsStale(now time.Time) bool {
	s := Current()
	if s == nil || !s.FromPack {
		return false
	}
	last := LastRulesContact()
	if last.IsZero() {
		return true
	}
	return now.Sub(last) > RulesStaleAfter
}

// ReportStaleIfNeeded logs rules_stale once while the condition holds.
// Channel: jarnis-style container log (log.Printf via Logf hook). Returns true
// when currently stale.
func ReportStaleIfNeeded(now time.Time, logf func(string, ...any)) bool {
	if !IsStale(now) {
		return false
	}
	if staleLogged.Swap(true) {
		return true
	}
	s := Current()
	last := LastRulesContact()
	lastS := "never"
	if !last.IsZero() {
		lastS = last.Format(time.RFC3339)
	}
	if logf == nil {
		logf = defaultLogf
	}
	logf("rules_stale=1 version=%s last_rules_ok=%s threshold=%s — detection continues with last good pack",
		s.VersionStr, lastS, RulesStaleAfter)
	return true
}

var defaultLogf = func(format string, args ...any) {
	log.Printf(format, args...)
}

// SetLogf replaces the stale log sink (tests / main wires jarnis.Logf).
// Pass nil to restore log.Printf.
func SetLogf(fn func(string, ...any)) {
	if fn == nil {
		defaultLogf = func(format string, args ...any) { log.Printf(format, args...) }
		return
	}
	defaultLogf = fn
}

// ActivateVerified installs vr when the version policy allows it:
//   - base only (FromPack=false): any verified portal pack (pack_version ≥ 1)
//   - portal pack active: only a strictly higher numeric pack_version
//
// On success etag is stored on the snapshot. Returns activated=false (and
// keeps the previous pack) when the version is not accepted — that is not an
// error (idempotent fetch / 200 of current).
func ActivateVerified(vr *VerifyResult, etag string) (activated bool, err error) {
	if vr == nil || vr.Matcher == nil {
		return false, fmt.Errorf("rulepack: nil verify result")
	}
	cur := Current()
	if cur.FromPack && vr.Version <= cur.Version {
		return false, nil
	}
	active.Store(&Snapshot{
		Matcher:    vr.Matcher,
		Version:    vr.Version,
		VersionStr: strconv.Itoa(vr.Version),
		KeyID:      vr.KeyID,
		ETag:       etag,
		FromPack:   true,
	})
	return true, nil
}

// ForceActivate installs vr without the upgrade check (cache restore at start
// when the process still holds only base rules, or tests). Prefer
// ActivateVerified for live fetches.
func ForceActivate(vr *VerifyResult, etag string) {
	if vr == nil || vr.Matcher == nil {
		StoreBase()
		return
	}
	active.Store(&Snapshot{
		Matcher:    vr.Matcher,
		Version:    vr.Version,
		VersionStr: strconv.Itoa(vr.Version),
		KeyID:      vr.KeyID,
		ETag:       etag,
		FromPack:   true,
	})
}

// ResetForTest installs base rules and clears contact/stale state (tests only).
func ResetForTest() {
	StoreBase()
	lastOKUnix.Store(0)
	staleLogged.Store(false)
}
