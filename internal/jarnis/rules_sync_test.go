package jarnis

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/j-a-r-n-i-s/honeypot/internal/cvematch"
	"github.com/j-a-r-n-i-s/honeypot/internal/rulepack"
)

func testKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub)
	return pub, priv, hex.EncodeToString(sum[:8])
}

func packBody(t *testing.T, ver int, pathEq string) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"pack_version": ver,
		"created_at":   "2026-01-01T00:00:00Z",
		"rules": []map[string]any{{
			"id": "sync-rule", "rev": 1,
			"cve": []string{"CVE-2099-9999"}, "title": "t",
			"kind": "probe", "confidence": "high", "service": "http",
			"requires": []any{},
			"all":      []map[string]any{{"field": "path", "op": "eq", "value": pathEq}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func sign(priv ed25519.PrivateKey, body []byte) string {
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
}

func TestRulesSyncValidPack(t *testing.T) {
	rulepack.ResetForTest()
	pub, priv, kid := testKey(t)
	keys := rulepack.TrustedKeys{kid: pub}
	body := packBody(t, 5, "/sync-hit")
	sig := sign(priv, body)
	etag := `"5-abc"`

	var fetches atomic.Int32
	s := &RulesSync{
		Keys: keys,
		Fetch: func(gotETag string) (*RulesFetch, error) {
			fetches.Add(1)
			return &RulesFetch{
				Outcome: RulesFetchOK, Body: body, ETag: etag,
				Version: "5", KeyID: kid, Signature: sig,
			}, nil
		},
		CachePath: filepath.Join(t.TempDir(), "rules.cache"),
	}
	s.Sync("5")
	if fetches.Load() != 1 {
		t.Fatalf("fetches=%d", fetches.Load())
	}
	if rulepack.RulesVersion() != "5" {
		t.Fatalf("version=%s", rulepack.RulesVersion())
	}
	res := rulepack.Matcher().Match(cvematch.Event{Path: "/sync-hit"}, nil)
	if len(res.Hits) != 1 {
		t.Fatalf("hits=%v", res.Hits)
	}
	// Same version again: no fetch.
	s.Sync("5")
	if fetches.Load() != 1 {
		t.Fatalf("unexpected refetch fetches=%d", fetches.Load())
	}
	// Version change: fetch again.
	body2 := packBody(t, 6, "/sync-hit")
	sig2 := sign(priv, body2)
	s.Fetch = func(string) (*RulesFetch, error) {
		fetches.Add(1)
		return &RulesFetch{
			Outcome: RulesFetchOK, Body: body2, ETag: `"6"`,
			Version: "6", KeyID: kid, Signature: sig2,
		}, nil
	}
	s.Sync("6")
	if rulepack.RulesVersion() != "6" {
		t.Fatalf("version=%s", rulepack.RulesVersion())
	}
}

func TestRulesSyncNoFetchWithoutRulesVersion(t *testing.T) {
	rulepack.ResetForTest()
	var fetches atomic.Int32
	s := &RulesSync{
		Fetch: func(string) (*RulesFetch, error) {
			fetches.Add(1)
			return nil, errors.New("should not fetch")
		},
	}
	s.Sync("")
	s.Sync("  ")
	if fetches.Load() != 0 {
		t.Fatalf("old portal must not fetch: %d", fetches.Load())
	}
}

func TestRulesSyncFetchAtStartOnlyOncePerVersion(t *testing.T) {
	rulepack.ResetForTest()
	pub, priv, kid := testKey(t)
	body := packBody(t, 2, "/x")
	sig := sign(priv, body)
	var fetches atomic.Int32
	s := &RulesSync{
		Keys: rulepack.TrustedKeys{kid: pub},
		Fetch: func(string) (*RulesFetch, error) {
			fetches.Add(1)
			return &RulesFetch{Outcome: RulesFetchNotModified, ETag: `"2"`, Version: "2", KeyID: kid}, nil
		},
	}
	_ = sig
	s.Sync("2") // start
	s.Sync("2") // no change
	if fetches.Load() != 1 {
		t.Fatalf("fetches=%d want 1", fetches.Load())
	}
}

func TestRulesSync204KeepsLastGood(t *testing.T) {
	rulepack.ResetForTest()
	pub, priv, kid := testKey(t)
	body := packBody(t, 4, "/keep")
	sig := sign(priv, body)
	vr, err := rulepack.Verify(body, sig, kid, "4", rulepack.TrustedKeys{kid: pub})
	if err != nil {
		t.Fatal(err)
	}
	rulepack.ForceActivate(vr, "")
	s := &RulesSync{
		Keys: rulepack.TrustedKeys{kid: pub},
		Fetch: func(string) (*RulesFetch, error) {
			return &RulesFetch{Outcome: RulesFetchNoContent}, nil
		},
	}
	s.Sync("4")
	if rulepack.RulesVersion() != "4" {
		t.Fatalf("204 must keep last good, got %s", rulepack.RulesVersion())
	}
}

func TestRulesSync304NoReload(t *testing.T) {
	rulepack.ResetForTest()
	pub, priv, kid := testKey(t)
	body := packBody(t, 4, "/keep")
	sig := sign(priv, body)
	vr, _ := rulepack.Verify(body, sig, kid, "4", rulepack.TrustedKeys{kid: pub})
	rulepack.ForceActivate(vr, `"etag-4"`)
	before := rulepack.Matcher()
	s := &RulesSync{
		Keys: rulepack.TrustedKeys{kid: pub},
		Fetch: func(etag string) (*RulesFetch, error) {
			if etag != `"etag-4"` {
				// etag may be empty on first sync before we set it on struct
			}
			return &RulesFetch{Outcome: RulesFetchNotModified, ETag: `"etag-4"`, Version: "4"}, nil
		},
	}
	s.etag = `"etag-4"`
	s.Sync("4")
	if rulepack.Matcher() != before {
		t.Fatal("304 must not replace matcher")
	}
}

func TestRulesSyncPortalFailureKeepsLastGood(t *testing.T) {
	rulepack.ResetForTest()
	pub, priv, kid := testKey(t)
	body := packBody(t, 7, "/keep")
	sig := sign(priv, body)
	vr, _ := rulepack.Verify(body, sig, kid, "7", rulepack.TrustedKeys{kid: pub})
	rulepack.ForceActivate(vr, "")
	cases := []error{
		&StatusError{Op: "rules", Code: 500, Body: "nope"},
		fmt.Errorf("timeout"),
		fmt.Errorf("connection refused"),
	}
	for _, ferr := range cases {
		s := &RulesSync{
			Keys:  rulepack.TrustedKeys{kid: pub},
			Fetch: func(string) (*RulesFetch, error) { return nil, ferr },
		}
		s.startedFetchDone = false
		s.lastConfigVersion = ""
		s.Sync("7")
		if rulepack.RulesVersion() != "7" {
			t.Fatalf("after %v version=%s", ferr, rulepack.RulesVersion())
		}
	}
}

func TestRulesSyncBadPackKeepsLastGood(t *testing.T) {
	rulepack.ResetForTest()
	pub, priv, kid := testKey(t)
	good := packBody(t, 8, "/keep")
	gsig := sign(priv, good)
	vr, _ := rulepack.Verify(good, gsig, kid, "8", rulepack.TrustedKeys{kid: pub})
	rulepack.ForceActivate(vr, "")

	badBody := packBody(t, 9, "/keep")
	s := &RulesSync{
		Keys: rulepack.TrustedKeys{kid: pub},
		Fetch: func(string) (*RulesFetch, error) {
			return &RulesFetch{
				Outcome: RulesFetchOK, Body: badBody, ETag: `"9"`,
				Version: "9", KeyID: kid, Signature: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 64)),
			}, nil
		},
	}
	s.Sync("9")
	if rulepack.RulesVersion() != "8" {
		t.Fatalf("bad sig must keep 8, got %s", rulepack.RulesVersion())
	}
}

func TestRulesCacheCorruptFallsBackToBase(t *testing.T) {
	rulepack.ResetForTest()
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.cache")
	pub, priv, kid := testKey(t)
	keys := rulepack.TrustedKeys{kid: pub}

	body := packBody(t, 10, "/c")
	sig := sign(priv, body)
	if err := SaveRulesCache(path, &RulesCacheFile{
		Version: "10", KeyID: kid, Signature: sig, ETag: `"10"`, Content: body, FetchedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	// Truncate content inside JSON by rewriting a broken envelope.
	if err := os.WriteFile(path, []byte(`{"version":"10","key_id":"`+kid+`","signature":"`+sig+`","etag":"x","content":"`+base64.StdEncoding.EncodeToString(body[:len(body)/2])+`"}`), 0o600); err != nil {
		// content is raw bytes in JSON as base64 by encoding/json for []byte — write truncated raw JSON instead
		_ = err
	}
	// Simpler: write truncated file
	raw, _ := os.ReadFile(path)
	if err := os.WriteFile(path, raw[:len(raw)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	s := &RulesSync{Keys: keys, CachePath: path}
	s.LoadCache()
	if rulepack.RulesVersion() != cvematch.BaseRulesVersion() {
		t.Fatalf("corrupt cache → base, got %s", rulepack.RulesVersion())
	}

	// Wrong signature in otherwise well-formed cache.
	rulepack.ResetForTest()
	badSig := sign(priv, append(body, 'x'))
	if err := SaveRulesCache(path, &RulesCacheFile{
		Version: "10", KeyID: kid, Signature: badSig, Content: body,
	}); err != nil {
		t.Fatal(err)
	}
	s.LoadCache()
	if rulepack.RulesVersion() != cvematch.BaseRulesVersion() {
		t.Fatalf("bad sig cache → base, got %s", rulepack.RulesVersion())
	}

	// Foreign/mismatched version in envelope vs body.
	rulepack.ResetForTest()
	if err := SaveRulesCache(path, &RulesCacheFile{
		Version: "99", KeyID: kid, Signature: sig, Content: body, // body pack_version=10
	}); err != nil {
		t.Fatal(err)
	}
	s.LoadCache()
	if rulepack.RulesVersion() != cvematch.BaseRulesVersion() {
		t.Fatalf("version mismatch cache → base, got %s", rulepack.RulesVersion())
	}
}

func TestRulesCacheRoundTrip(t *testing.T) {
	rulepack.ResetForTest()
	pub, priv, kid := testKey(t)
	path := filepath.Join(t.TempDir(), "rules.cache")
	body := packBody(t, 11, "/round")
	sig := sign(priv, body)
	if err := SaveRulesCache(path, &RulesCacheFile{
		Version: "11", KeyID: kid, Signature: sig, ETag: `"11"`, Content: body, FetchedAt: time.Now().UTC(),
	}); err != nil {
		t.Fatal(err)
	}
	s := &RulesSync{Keys: rulepack.TrustedKeys{kid: pub}, CachePath: path}
	s.LoadCache()
	if rulepack.RulesVersion() != "11" {
		t.Fatalf("got %s", rulepack.RulesVersion())
	}
}

func TestFetchRulesHTTPStatuses(t *testing.T) {
	_, priv, kid := testKey(t)
	body := packBody(t, 3, "/h")
	sig := sign(priv, body)

	mux := http.NewServeMux()
	var stage atomic.Int32
	mux.HandleFunc("/api/honeypots/rules.php", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Honeypot-Token") == "" {
			http.Error(w, "no", 401)
			return
		}
		switch stage.Load() {
		case 0:
			w.WriteHeader(204)
		case 1:
			w.Header().Set("ETag", `"3"`)
			w.Header().Set(HeaderRulesVersion, "3")
			w.Header().Set(HeaderRulesKeyID, kid)
			w.WriteHeader(304)
		case 2:
			w.Header().Set("ETag", `"3"`)
			w.Header().Set(HeaderRulesVersion, "3")
			w.Header().Set(HeaderRulesKeyID, kid)
			w.Header().Set(HeaderRulesSignature, sig)
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(body)
		case 3:
			w.Header().Set(HeaderRulesVersion, "3")
			w.Header().Set(HeaderRulesKeyID, kid)
			w.Header().Set(HeaderRulesSignature, sig)
			_, _ = w.Write(bytes.Repeat([]byte("x"), cvematch.MaxPackBytes+8))
		default:
			w.WriteHeader(500)
		}
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	cli := New(srv.URL+"/api", "", "tok")
	cli.HTTP = srv.Client()

	stage.Store(0)
	r, err := cli.FetchRules("")
	if err != nil || r.Outcome != RulesFetchNoContent {
		t.Fatalf("204: %+v err=%v", r, err)
	}
	stage.Store(1)
	r, err = cli.FetchRules(`"3"`)
	if err != nil || r.Outcome != RulesFetchNotModified {
		t.Fatalf("304: %+v err=%v", r, err)
	}
	stage.Store(2)
	r, err = cli.FetchRules("")
	if err != nil || r.Outcome != RulesFetchOK || !bytes.Equal(r.Body, body) {
		t.Fatalf("200: %+v err=%v", r, err)
	}
	stage.Store(3)
	_, err = cli.FetchRules("")
	if err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatalf("oversize err=%v", err)
	}
}

func TestRulesSyncConcurrentActivate(t *testing.T) {
	rulepack.ResetForTest()
	pub, priv, kid := testKey(t)
	keys := rulepack.TrustedKeys{kid: pub}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(n int) {
			defer wg.Done()
			ver := 20 + n%5
			body := packBody(t, ver, "/race")
			sig := sign(priv, body)
			s := &RulesSync{
				Keys: keys,
				Fetch: func(string) (*RulesFetch, error) {
					return &RulesFetch{
						Outcome: RulesFetchOK, Body: body,
						Version: strconv.Itoa(ver), KeyID: kid, Signature: sig, ETag: `"r"`,
					}, nil
				},
			}
			s.Sync(strconv.Itoa(ver))
			_ = rulepack.Matcher().Match(cvematch.Event{Path: "/race"}, nil)
		}(i)
	}
	wg.Wait()
	v := rulepack.Current().Version
	if v < 20 {
		t.Fatalf("version %d", v)
	}
}

func TestConfigParsesRulesVersion(t *testing.T) {
	cfg, err := parseConfig([]byte(`{"ok":true,"honeypotId":"hp1","rulesVersion":"42","updateIntervalSeconds":60}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.RulesVersion != "42" {
		t.Fatalf("got %q", cfg.RulesVersion)
	}
	cfg2, err := parseConfig([]byte(`{"ok":true,"honeypotId":"hp1","updateIntervalSeconds":60}`))
	if err != nil {
		t.Fatal(err)
	}
	if cfg2.RulesVersion != "" {
		t.Fatalf("want empty, got %q", cfg2.RulesVersion)
	}
}

func TestRulesSyncPortalV1OverBaseAndCache(t *testing.T) {
	rulepack.ResetForTest()
	pub, priv, kid := testKey(t)
	keys := rulepack.TrustedKeys{kid: pub}
	body := packBody(t, 1, "/v1-hit")
	sig := sign(priv, body)
	dir := t.TempDir()
	cache := filepath.Join(dir, "rules.cache")

	s := &RulesSync{
		Keys:      keys,
		CachePath: cache,
		Fetch: func(string) (*RulesFetch, error) {
			return &RulesFetch{
				Outcome: RulesFetchOK, Body: body, ETag: `"1"`,
				Version: "1", KeyID: kid, Signature: sig,
			}, nil
		},
	}
	s.Sync("1")
	if rulepack.RulesVersion() != "1" || !rulepack.Current().FromPack {
		t.Fatalf("version=%s FromPack=%v", rulepack.RulesVersion(), rulepack.Current().FromPack)
	}
	if hits := rulepack.Matcher().Match(cvematch.Event{Path: "/v1-hit"}, nil).Hits; len(hits) != 1 {
		t.Fatalf("hits=%v", hits)
	}
	// Cache restore after reset: v1 activates over base again.
	rulepack.ResetForTest()
	s2 := &RulesSync{Keys: keys, CachePath: cache}
	s2.LoadCache()
	if rulepack.RulesVersion() != "1" || !rulepack.Current().FromPack {
		t.Fatalf("cache version=%s FromPack=%v", rulepack.RulesVersion(), rulepack.Current().FromPack)
	}
	if hits := rulepack.Matcher().Match(cvematch.Event{Path: "/v1-hit"}, nil).Hits; len(hits) != 1 {
		t.Fatalf("cache hits=%v", hits)
	}
	// After portal v1: same v1 rejected, v2 accepted (via ActivateVerified).
	body1b := packBody(t, 1, "/other")
	sig1b := sign(priv, body1b)
	vr1, err := rulepack.Verify(body1b, sig1b, kid, "1", keys)
	if err != nil {
		t.Fatal(err)
	}
	if ok, _ := rulepack.ActivateVerified(vr1, ""); ok {
		t.Fatal("repeat portal v1 must not activate")
	}
	body2 := packBody(t, 2, "/v1-hit")
	sig2 := sign(priv, body2)
	vr2, err := rulepack.Verify(body2, sig2, kid, "2", keys)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := rulepack.ActivateVerified(vr2, ""); err != nil || !ok {
		t.Fatalf("v2 ok=%v err=%v", ok, err)
	}
}

func TestRulesSyncRetriesAfterTransportError(t *testing.T) {
	rulepack.ResetForTest()
	pub, priv, kid := testKey(t)
	keys := rulepack.TrustedKeys{kid: pub}
	body := packBody(t, 1, "/retry-hit")
	sig := sign(priv, body)
	var n atomic.Int32
	s := &RulesSync{
		Keys: keys,
		Fetch: func(string) (*RulesFetch, error) {
			i := n.Add(1)
			if i == 1 {
				return nil, fmt.Errorf("timeout")
			}
			return &RulesFetch{
				Outcome: RulesFetchOK, Body: body, ETag: `"1"`,
				Version: "1", KeyID: kid, Signature: sig,
			}, nil
		},
	}
	s.Sync("1") // transport fail — not marked done
	if rulepack.Current().FromPack {
		t.Fatal("must stay on base after transport fail")
	}
	s.Sync("1") // same rulesVersion retries
	if n.Load() != 2 {
		t.Fatalf("fetches=%d want 2", n.Load())
	}
	if rulepack.RulesVersion() != "1" {
		t.Fatalf("version=%s", rulepack.RulesVersion())
	}
	s.Sync("1") // success + same version: no third fetch
	if n.Load() != 2 {
		t.Fatalf("extra fetch after success: %d", n.Load())
	}
}

func TestRulesSyncRetriesOnVersionChangeAfterError(t *testing.T) {
	rulepack.ResetForTest()
	pub, priv, kid := testKey(t)
	keys := rulepack.TrustedKeys{kid: pub}
	body := packBody(t, 3, "/chg")
	sig := sign(priv, body)
	var n atomic.Int32
	var wantVer atomic.Value
	wantVer.Store("2")
	s := &RulesSync{
		Keys: keys,
		Fetch: func(string) (*RulesFetch, error) {
			n.Add(1)
			v := wantVer.Load().(string)
			if v == "2" {
				return nil, &StatusError{Op: "rules", Code: 500, Body: "down"}
			}
			return &RulesFetch{
				Outcome: RulesFetchOK, Body: body, ETag: `"3"`,
				Version: "3", KeyID: kid, Signature: sig,
			}, nil
		},
	}
	s.Sync("2") // fail
	wantVer.Store("3")
	s.Sync("3") // version change + retry after prior error
	if n.Load() != 2 {
		t.Fatalf("fetches=%d", n.Load())
	}
	if rulepack.RulesVersion() != "3" {
		t.Fatalf("version=%s", rulepack.RulesVersion())
	}
}

func TestRulesSyncBadPackMarksDoneNoRefetch(t *testing.T) {
	// A 200 with a bad signature is "done": do not re-fetch every poll.
	rulepack.ResetForTest()
	pub, priv, kid := testKey(t)
	body := packBody(t, 4, "/bad")
	_ = sign(priv, body)
	var n atomic.Int32
	s := &RulesSync{
		Keys: rulepack.TrustedKeys{kid: pub},
		Fetch: func(string) (*RulesFetch, error) {
			n.Add(1)
			return &RulesFetch{
				Outcome: RulesFetchOK, Body: body, ETag: `"4"`,
				Version: "4", KeyID: kid,
				Signature: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 64)),
			}, nil
		},
	}
	s.Sync("4")
	s.Sync("4")
	if n.Load() != 1 {
		t.Fatalf("bad pack must not refetch every poll: %d", n.Load())
	}
	if rulepack.Current().FromPack {
		t.Fatal("bad pack must not activate")
	}
}
