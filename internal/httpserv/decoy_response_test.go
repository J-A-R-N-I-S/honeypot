package httpserv

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/j-a-r-n-i-s/honeypot/internal/cvematch"
	"github.com/j-a-r-n-i-s/honeypot/internal/queue"
	"github.com/j-a-r-n-i-s/honeypot/internal/rulepack"
)

func TestDecoyResponsesEnvDefaultOff(t *testing.T) {
	t.Setenv(DecoyResponsesEnv, "")
	if DecoyResponsesEnabled() {
		t.Fatal("empty env must keep decoy responses off")
	}
	t.Setenv(DecoyResponsesEnv, "0")
	if DecoyResponsesEnabled() {
		t.Fatal("0 must keep decoy responses off")
	}
	t.Setenv(DecoyResponsesEnv, "true")
	if DecoyResponsesEnabled() {
		t.Fatal("true must keep decoy responses off")
	}
	t.Setenv(DecoyResponsesEnv, "1")
	if !DecoyResponsesEnabled() {
		t.Fatal("exactly 1 must enable decoy responses")
	}
}

func activateDecoyPack(t *testing.T, version int, rules []map[string]any) {
	t.Helper()
	rulepack.ResetForTest()
	t.Cleanup(rulepack.ResetForTest)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub)
	kid := hex.EncodeToString(sum[:8])
	body, err := json.Marshal(map[string]any{
		"pack_version": version,
		"created_at":   "2026-01-01T00:00:00Z",
		"rules":        rules,
	})
	if err != nil {
		t.Fatal(err)
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
	vr, err := rulepack.Verify(body, sig, kid, strconv.Itoa(version), rulepack.TrustedKeys{kid: pub})
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	rulepack.ForceActivate(vr, "")
}

func decoyRule(id, path string, decoy map[string]any) map[string]any {
	r := map[string]any{
		"id": id, "rev": 1,
		"cve": []string{"CVE-2099-7001"}, "title": "t",
		"kind": "probe", "confidence": "high", "service": "http",
		"requires": []any{},
		"all":      []map[string]any{{"field": "path", "op": "eq", "value": path}},
	}
	if decoy != nil {
		r["decoy_response"] = decoy
	}
	return r
}

func validDecoy(status int, body string, headers ...[2]string) map[string]any {
	hs := make([]any, 0, len(headers))
	for _, h := range headers {
		hs = append(hs, map[string]any{"name": h[0], "value": h[1]})
	}
	return map[string]any{"status": status, "headers": hs, "body": body}
}

func TestDecoySwitchOffUsesDefaultByteEqual(t *testing.T) {
	t.Setenv(DecoyResponsesEnv, "") // default off — not "0", so mutant D fails
	activateDecoyPack(t, 91, []map[string]any{
		decoyRule("decoy-off", "/decoy-off", validDecoy(404, "nope", [2]string{"Content-Type", "text/plain"})),
	})

	s := &Server{Report: func(queue.Event) {}}
	req := httptest.NewRequest(http.MethodGet, "/decoy-off", nil)
	req.RemoteAddr = "203.0.113.10:1"
	rr := httptest.NewRecorder()
	s.handle(rr, req)

	wantPage := s.pageFor("203.0.113.10")
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d want 200", rr.Code)
	}
	if rr.Body.String() != wantPage {
		t.Fatalf("body not byte-equal to default page")
	}
	if rr.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("Content-Type=%q", rr.Header().Get("Content-Type"))
	}
	if rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("Cache-Control=%q", rr.Header().Get("Cache-Control"))
	}
	if rr.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("X-Content-Type-Options=%q", rr.Header().Get("X-Content-Type-Options"))
	}
	if rr.Header().Get("Set-Cookie") != "" {
		t.Fatal("Set-Cookie must be absent")
	}
}

func TestDecoySwitchOnSendsExactResponse(t *testing.T) {
	t.Setenv(DecoyResponsesEnv, "1")
	activateDecoyPack(t, 92, []map[string]any{
		decoyRule("decoy-on", "/decoy-on", validDecoy(404, "not found\n",
			[2]string{"Content-Type", "text/plain"},
			[2]string{"X-Decoy", "static"},
		)),
	})
	s := &Server{Report: func(queue.Event) {}}
	req := httptest.NewRequest(http.MethodGet, "/decoy-on", nil)
	req.RemoteAddr = "203.0.113.11:2"
	rr := httptest.NewRecorder()
	s.handle(rr, req)
	if rr.Code != 404 {
		t.Fatalf("status=%d", rr.Code)
	}
	if rr.Body.String() != "not found\n" {
		t.Fatalf("body=%q", rr.Body.String())
	}
	if rr.Header().Get("Content-Type") != "text/plain" {
		t.Fatalf("Content-Type=%q", rr.Header().Get("Content-Type"))
	}
	if rr.Header().Get("X-Decoy") != "static" {
		t.Fatalf("X-Decoy=%q", rr.Header().Get("X-Decoy"))
	}
	if rr.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("missing X-Content-Type-Options")
	}
	if rr.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("missing Cache-Control")
	}
	if rr.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("missing Referrer-Policy default, got %q", rr.Header().Get("Referrer-Policy"))
	}
	if rr.Header().Get("Set-Cookie") != "" {
		t.Fatal("Set-Cookie must not be sent")
	}
}

func TestDecoyReferrerPolicyDefaultAndOverride(t *testing.T) {
	t.Setenv(DecoyResponsesEnv, "1")
	activateDecoyPack(t, 96, []map[string]any{
		decoyRule("decoy-ref-default", "/decoy-ref-default", validDecoy(200, "ok")),
		decoyRule("decoy-ref-override", "/decoy-ref-override", validDecoy(200, "ok",
			[2]string{"Referrer-Policy", "same-origin"},
		)),
	})
	s := &Server{Report: func(queue.Event) {}}

	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/decoy-ref-default", nil)
	req.RemoteAddr = "203.0.113.15:5"
	s.handle(rr, req)
	if rr.Header().Get("Referrer-Policy") != "no-referrer" {
		t.Fatalf("default Referrer-Policy=%q", rr.Header().Get("Referrer-Policy"))
	}

	rr2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/decoy-ref-override", nil)
	req2.RemoteAddr = "203.0.113.15:6"
	s.handle(rr2, req2)
	if rr2.Header().Get("Referrer-Policy") != "same-origin" {
		t.Fatalf("overridden Referrer-Policy=%q", rr2.Header().Get("Referrer-Policy"))
	}
}

func TestDecoySecurityHeadersOverriddenByRule(t *testing.T) {
	t.Setenv(DecoyResponsesEnv, "1")
	activateDecoyPack(t, 93, []map[string]any{
		decoyRule("decoy-hdr", "/decoy-hdr", validDecoy(200, "ok",
			[2]string{"Cache-Control", "max-age=9"},
			[2]string{"X-Content-Type-Options", "nosniff"},
		)),
	})
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/decoy-hdr", nil)
	req.RemoteAddr = "203.0.113.12:3"
	(&Server{Report: func(queue.Event) {}}).handle(rr, req)
	if rr.Header().Get("Cache-Control") != "max-age=9" {
		t.Fatalf("Cache-Control=%q", rr.Header().Get("Cache-Control"))
	}
}

func TestDecoyRuleWithoutResponseUsesDefault(t *testing.T) {
	t.Setenv(DecoyResponsesEnv, "1")
	activateDecoyPack(t, 94, []map[string]any{
		decoyRule("no-decoy", "/no-decoy", nil),
	})
	s := &Server{Report: func(queue.Event) {}}
	req := httptest.NewRequest(http.MethodGet, "/no-decoy", nil)
	req.RemoteAddr = "203.0.113.13:4"
	rr := httptest.NewRecorder()
	s.handle(rr, req)
	if rr.Code != 200 {
		t.Fatalf("status=%d", rr.Code)
	}
	want := s.pageFor("203.0.113.13")
	if rr.Body.String() != want {
		t.Fatal("expected default page when rule has no decoy_response")
	}
}

func TestDecoyTwoHitsPackOrderWins(t *testing.T) {
	t.Setenv(DecoyResponsesEnv, "1")
	activateDecoyPack(t, 95, []map[string]any{
		decoyRule("pack-first", "/two-decoy", validDecoy(201, "first-body", [2]string{"X-Which", "first"})),
		decoyRule("pack-second", "/two-decoy", validDecoy(202, "second-body", [2]string{"X-Which", "second"})),
	})
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/two-decoy", nil)
	req.RemoteAddr = "203.0.113.14:5"
	(&Server{Report: func(queue.Event) {}}).handle(rr, req)
	if rr.Code != 201 || rr.Body.String() != "first-body" || rr.Header().Get("X-Which") != "first" {
		t.Fatalf("want first-in-pack decoy, got status=%d body=%q x=%q", rr.Code, rr.Body.String(), rr.Header().Get("X-Which"))
	}
}

func TestDecoyInvalidRulesFallBackKeepPack(t *testing.T) {
	t.Setenv(DecoyResponsesEnv, "1")
	cases := []struct {
		name  string
		decoy any
	}{
		{"body_over", map[string]any{"status": 200, "headers": []any{}, "body": strings.Repeat("x", cvematch.DecoyBodyMaxBytes+1)}},
		{"forbidden", map[string]any{"status": 200, "headers": []any{map[string]any{"name": "Set-Cookie", "value": "a=b"}}, "body": "x"}},
		{"status_bad", map[string]any{"status": 199, "headers": []any{}, "body": "x"}},
		{"headers_object", map[string]any{"status": 200, "headers": map[string]any{"Content-Type": "text/plain"}, "body": "x"}},
		{"crlf", map[string]any{"status": 200, "headers": []any{map[string]any{"name": "X-A", "value": "a\r\nb"}}, "body": "x"}},
	}
	for i, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ruleID := "bad-" + tc.name
			activateDecoyPack(t, 150+i, []map[string]any{
				{
					"id": ruleID, "rev": 1,
					"cve": []string{"CVE-2099-7002"}, "title": "t",
					"kind": "probe", "confidence": "high", "service": "http",
					"requires":       []any{},
					"all":            []map[string]any{{"field": "path", "op": "eq", "value": "/bad-" + tc.name}},
					"decoy_response": tc.decoy,
				},
				decoyRule("good-"+tc.name, "/good-"+tc.name, validDecoy(203, "sibling-ok", [2]string{"X-Ok", "1"})),
			})

			buf := captureLog(t)
			var got queue.Event
			s := &Server{Report: func(ev queue.Event) { got = ev }}
			rrBad := httptest.NewRecorder()
			reqBad := httptest.NewRequest(http.MethodGet, "/bad-"+tc.name, nil)
			reqBad.RemoteAddr = "203.0.113.20:6"
			s.handle(rrBad, reqBad)
			want := s.pageFor("203.0.113.20")
			if rrBad.Code != 200 || rrBad.Body.String() != want {
				t.Fatalf("invalid decoy must fall back to default: status=%d", rrBad.Code)
			}
			if rrBad.Header().Get("Set-Cookie") != "" {
				t.Fatal("Set-Cookie must not appear")
			}
			if len(cveHitLines(buf.String())) != 1 {
				t.Fatalf("want one cve hit for invalid-decoy rule, log=%q", buf.String())
			}
			hits, _ := got.Raw["cve_hits"].([]map[string]any)
			if len(hits) != 1 || hits[0]["rule"] != ruleID {
				t.Fatalf("cve_hits=%v want rule %s", hits, ruleID)
			}

			rrGood := httptest.NewRecorder()
			reqGood := httptest.NewRequest(http.MethodGet, "/good-"+tc.name, nil)
			reqGood.RemoteAddr = "203.0.113.21:7"
			s.handle(rrGood, reqGood)
			if rrGood.Code != 203 || rrGood.Body.String() != "sibling-ok" {
				t.Fatalf("sibling decoy must still work: status=%d body=%q", rrGood.Code, rrGood.Body.String())
			}
		})
	}
}

func TestDecoyNoBodyFor204205304(t *testing.T) {
	t.Setenv(DecoyResponsesEnv, "1")
	for i, status := range []int{204, 205, 304} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			path := "/empty-" + strconv.Itoa(status)
			activateDecoyPack(t, 200+i, []map[string]any{
				decoyRule("empty-"+strconv.Itoa(status), path, validDecoy(status, "SHOULD-NOT-APPEAR", [2]string{"X-Empty", "1"})),
			})
			rr := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, path, nil)
			req.RemoteAddr = "203.0.113.30:8"
			(&Server{Report: func(queue.Event) {}}).handle(rr, req)
			if rr.Code != status {
				t.Fatalf("status=%d", rr.Code)
			}
			if rr.Body.Len() != 0 {
				t.Fatalf("body must be empty for %d, got %q", status, rr.Body.String())
			}
			if rr.Header().Get("X-Empty") != "1" {
				t.Fatalf("headers still required, got %q", rr.Header().Get("X-Empty"))
			}
		})
	}
}

func TestDecoyLoggingMatchesStandard(t *testing.T) {
	rule := decoyRule("decoy-log", "/decoy-log", validDecoy(404, "x", [2]string{"Content-Type", "text/plain"}))
	const packVer = 210

	t.Setenv(DecoyResponsesEnv, "")
	activateDecoyPack(t, packVer, []map[string]any{rule})
	bufOff := captureLog(t)
	var evOff queue.Event
	reqOff := httptest.NewRequest(http.MethodGet, "/decoy-log", nil)
	reqOff.RemoteAddr = "203.0.113.40:9"
	(&Server{Report: func(ev queue.Event) { evOff = ev }}).handle(httptest.NewRecorder(), reqOff)
	offLines := cveHitLines(bufOff.String())

	t.Setenv(DecoyResponsesEnv, "1")
	activateDecoyPack(t, packVer, []map[string]any{rule})
	bufOn := captureLog(t)
	var evOn queue.Event
	reqOn := httptest.NewRequest(http.MethodGet, "/decoy-log", nil)
	reqOn.RemoteAddr = "203.0.113.40:9"
	rrOn := httptest.NewRecorder()
	(&Server{Report: func(ev queue.Event) { evOn = ev }}).handle(rrOn, reqOn)
	onLines := cveHitLines(bufOn.String())

	if rrOn.Code != 404 {
		t.Fatalf("decoy status=%d", rrOn.Code)
	}
	if len(offLines) != 1 || len(onLines) != 1 {
		t.Fatalf("cve lines off=%d on=%d off=%q on=%q", len(offLines), len(onLines), offLines, onLines)
	}
	if offLines[0] != onLines[0] {
		t.Fatalf("cve log must match\n off %q\n on  %q", offLines[0], onLines[0])
	}
	offHits, _ := evOff.Raw["cve_hits"].([]map[string]any)
	onHits, _ := evOn.Raw["cve_hits"].([]map[string]any)
	if len(offHits) != 1 || len(onHits) != 1 || offHits[0]["rule"] != onHits[0]["rule"] {
		t.Fatalf("event cve_hits off=%v on=%v", offHits, onHits)
	}
}

func TestDecoyHeadHasNoBodyViaHandler(t *testing.T) {
	// Handler mirrors the default path: no body write on HEAD. Production
	// net/http.Server also discards HEAD bodies (see net/http/server.go
	// response.bodyAllowed). httptest.ResponseRecorder does not, so the
	// handler guard is what this test observes.
	t.Setenv(DecoyResponsesEnv, "1")
	activateDecoyPack(t, 212, []map[string]any{
		decoyRule("decoy-head", "/decoy-head", validDecoy(200, "secret-body", [2]string{"Content-Type", "text/plain"})),
	})
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodHead, "/decoy-head", nil)
	req.RemoteAddr = "203.0.113.41:10"
	(&Server{Report: func(queue.Event) {}}).handle(rr, req)
	if rr.Code != 200 {
		t.Fatalf("status=%d", rr.Code)
	}
	if rr.Body.Len() != 0 {
		t.Fatalf("HEAD body=%q", rr.Body.String())
	}
	if rr.Header().Get("Content-Type") != "text/plain" {
		t.Fatalf("headers still set on HEAD: %q", rr.Header().Get("Content-Type"))
	}
}

func TestDecoySetCookieNeverSentEvenIfPresent(t *testing.T) {
	// Validation rejects Set-Cookie → answer dropped, rule still matches, default page.
	t.Setenv(DecoyResponsesEnv, "1")
	activateDecoyPack(t, 213, []map[string]any{
		{
			"id": "cookie-rule", "rev": 1,
			"cve": []string{"CVE-2099-7003"}, "title": "t",
			"kind": "probe", "confidence": "high", "service": "http",
			"requires": []any{},
			"all":      []map[string]any{{"field": "path", "op": "eq", "value": "/cookie"}},
			"decoy_response": map[string]any{
				"status":  200,
				"headers": []any{map[string]any{"name": "Set-Cookie", "value": "sid=1"}},
				"body":    "with-cookie",
			},
		},
	})
	buf := captureLog(t)
	var got queue.Event
	s := &Server{Report: func(ev queue.Event) { got = ev }}
	rr := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/cookie", nil)
	req.RemoteAddr = "203.0.113.42:11"
	s.handle(rr, req)
	if rr.Header().Get("Set-Cookie") != "" {
		t.Fatal("Set-Cookie must never be sent")
	}
	if rr.Body.String() == "with-cookie" {
		t.Fatal("Set-Cookie decoy must be discarded, not served")
	}
	if rr.Body.String() != s.pageFor("203.0.113.42") {
		t.Fatal("expected default page after dropping Set-Cookie decoy answer")
	}
	if len(cveHitLines(buf.String())) != 1 {
		t.Fatalf("rule must still log a cve hit: %q", buf.String())
	}
	hits, _ := got.Raw["cve_hits"].([]map[string]any)
	if len(hits) != 1 || hits[0]["rule"] != "cookie-rule" {
		t.Fatalf("cve_hits=%v", hits)
	}
}
