package jarnis

import (
	"errors"
	"io/fs"
	"strings"
	"sync"
	"time"

	"github.com/j-a-r-n-i-s/honeypot/internal/rulepack"
)

// RulesSync loads, fetches, verifies and activates CVE rule packs (P2-14).
// It is safe for concurrent Sync calls from the config poller.
type RulesSync struct {
	// Fetch retrieves rules.php (injectable for tests). nil → no network.
	Fetch func(etag string) (*RulesFetch, error)
	// CachePath is the rules.cache file. "" disables persistence.
	CachePath string
	// Keys overrides embedded production keys (tests). nil → EmbeddedKeys.
	Keys rulepack.TrustedKeys
	// Now is replaced in tests (nil = time.Now).
	Now func() time.Time

	mu sync.Mutex
	// lastConfigVersion is the last rulesVersion seen from config.php.
	lastConfigVersion string
	// startedFetchDone is true after the first Sync that saw a non-empty
	// rulesVersion (forces a fetch at start even when the version matches).
	startedFetchDone bool
	etag             string
}

func (s *RulesSync) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// LoadCache restores a previously verified pack from disk. The envelope is
// fully re-verified (signature, key_id, version, compile). A bad cache is
// ignored and removed; base rules stay active.
func (s *RulesSync) LoadCache() {
	if s.CachePath == "" {
		return
	}
	f, err := LoadRulesCache(s.CachePath)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			Logf("rules cache unusable: %v — using base rules", err)
			RemoveRulesCache(s.CachePath)
		}
		return
	}
	vr, err := rulepack.Verify(f.Content, f.Signature, f.KeyID, f.Version, s.Keys)
	if err != nil {
		Logf("rules cache verify failed: %v — using base rules", err)
		RemoveRulesCache(s.CachePath)
		return
	}
	rulepack.ForceActivate(vr, f.ETag)
	s.mu.Lock()
	s.etag = f.ETag
	s.mu.Unlock()
	if !f.FetchedAt.IsZero() {
		rulepack.NoteRulesContact(f.FetchedAt)
	}
	Logf("rules from cache version=%s key_id=%s", f.Version, f.KeyID)
}

// Sync reacts to a config.php rulesVersion. Empty version (old portal): no
// fetch. Otherwise fetches on first sight at start, then only when the
// version string changes. Failures keep the last good pack (or base).
func (s *RulesSync) Sync(rulesVersion string) {
	rulepack.ReportStaleIfNeeded(s.now(), Logf)

	rulesVersion = strings.TrimSpace(rulesVersion)
	if rulesVersion == "" {
		// Old portal: never call rules.php; keep base / last good.
		return
	}

	s.mu.Lock()
	needFetch := !s.startedFetchDone || rulesVersion != s.lastConfigVersion
	etag := s.etag
	s.mu.Unlock()
	if !needFetch {
		return
	}

	s.fetchAndApply(rulesVersion, etag)
}

func (s *RulesSync) fetchAndApply(rulesVersion, etag string) {
	if s.Fetch == nil {
		s.mu.Lock()
		s.startedFetchDone = true
		s.lastConfigVersion = rulesVersion
		s.mu.Unlock()
		return
	}
	res, err := s.Fetch(etag)
	if err != nil {
		// Transport / non-soft HTTP errors: do not mark this rulesVersion as
		// done, so the next poll retries. Soft outcomes (200/304/204) below
		// do mark done — including a 200 whose body fails verify — so we do
		// not re-download the same rejected pack every interval.
		Logf("rules fetch failed: %v — keeping last good pack; will retry next poll", err)
		return
	}
	now := s.now()
	switch res.Outcome {
	case RulesFetchNoContent:
		rulepack.NoteRulesContact(now)
		Logf("rules: portal has no pack (204) — keeping last good / base")
	case RulesFetchNotModified:
		rulepack.NoteRulesContact(now)
		// 304: nothing to reload; refresh contact time only.
	case RulesFetchOK:
		if err := s.applyOK(res, now); err != nil {
			Logf("rules apply failed: %v — keeping last good pack", err)
		}
	}
	s.mu.Lock()
	s.startedFetchDone = true
	s.lastConfigVersion = rulesVersion
	if res.ETag != "" && (res.Outcome == RulesFetchOK || res.Outcome == RulesFetchNotModified) {
		s.etag = res.ETag
	}
	s.mu.Unlock()
}

func (s *RulesSync) applyOK(res *RulesFetch, now time.Time) error {
	vr, err := rulepack.Verify(res.Body, res.Signature, res.KeyID, res.Version, s.Keys)
	if err != nil {
		return err
	}
	ok, err := rulepack.ActivateVerified(vr, res.ETag)
	if err != nil {
		return err
	}
	rulepack.NoteRulesContact(now)
	if !ok {
		// Same or lower version: keep current matcher; still refresh contact.
		return nil
	}
	if s.CachePath != "" {
		if err := SaveRulesCache(s.CachePath, &RulesCacheFile{
			Version:   res.Version,
			KeyID:     res.KeyID,
			Signature: res.Signature,
			ETag:      res.ETag,
			Content:   res.Body,
			FetchedAt: now.UTC(),
		}); err != nil {
			Logf("rules cache not written (%v)", err)
		}
	}
	Logf("rules activated version=%s key_id=%s", res.Version, res.KeyID)
	return nil
}

// ETag returns the last known ETag (tests).
func (s *RulesSync) ETag() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.etag
}
