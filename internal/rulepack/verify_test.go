package rulepack

import (
	"bytes"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/j-a-r-n-i-s/honeypot/internal/cvematch"
)

func TestVerifyValidActivatesMatcher(t *testing.T) {
	ResetForTest()
	k := newTestKey(t)
	body := mustPackJSON(t, 2, []map[string]any{sampleRule("p2-14-hit")})
	sig := signPack(t, k.Priv, body)
	vr, err := Verify(body, sig, k.ID, hdrVer(2), k.keys())
	if err != nil {
		t.Fatal(err)
	}
	ok, err := ActivateVerified(vr, `"2-abc"`)
	if err != nil || !ok {
		t.Fatalf("activate ok=%v err=%v", ok, err)
	}
	if RulesVersion() != "2" {
		t.Fatalf("version=%s", RulesVersion())
	}
	res := Matcher().Match(cvematch.Event{Method: "GET", Path: "/p2-14-hit"}, nil)
	if len(res.Hits) != 1 || res.Hits[0].RuleID != "p2-14-hit" {
		t.Fatalf("hits=%v", res.Hits)
	}
}

func TestVerifyBadSignature(t *testing.T) {
	k := newTestKey(t)
	body := mustPackJSON(t, 2, []map[string]any{sampleRule("x")})
	sig := signPack(t, k.Priv, body)
	raw, _ := base64.StdEncoding.DecodeString(sig)
	raw[0] ^= 0xff
	bad := base64.StdEncoding.EncodeToString(raw)
	if _, err := Verify(body, bad, k.ID, hdrVer(2), k.keys()); err == nil {
		t.Fatal("expected signature failure")
	}
}

func TestVerifyUnknownKeyID(t *testing.T) {
	k := newTestKey(t)
	body := mustPackJSON(t, 2, []map[string]any{sampleRule("x")})
	sig := signPack(t, k.Priv, body)
	if _, err := Verify(body, sig, "deadbeefdeadbeef", hdrVer(2), k.keys()); err == nil || !strings.Contains(err.Error(), "unknown key_id") {
		t.Fatalf("err=%v", err)
	}
}

func TestVerifyKeyIDHeaderMismatch(t *testing.T) {
	k1 := newTestKey(t)
	k2 := newTestKey(t)
	// Map claims k1.ID but holds k2's public key → header does not match key.
	keys := TrustedKeys{k1.ID: k2.Pub}
	body := mustPackJSON(t, 2, []map[string]any{sampleRule("x")})
	sig := signPack(t, k2.Priv, body)
	if _, err := Verify(body, sig, k1.ID, hdrVer(2), keys); err == nil || !strings.Contains(err.Error(), "does not match") {
		t.Fatalf("err=%v", err)
	}
}

func TestVerifyPackVersionHeaderMismatch(t *testing.T) {
	k := newTestKey(t)
	body := mustPackJSON(t, 2, []map[string]any{sampleRule("x")})
	sig := signPack(t, k.Priv, body)
	if _, err := Verify(body, sig, k.ID, "99", k.keys()); err == nil || !strings.Contains(err.Error(), "pack_version") {
		t.Fatalf("err=%v", err)
	}
}

func TestActivateRejectsDowngradeAndSame(t *testing.T) {
	ResetForTest()
	k := newTestKey(t)
	mk := func(ver int) *VerifyResult {
		body := mustPackJSON(t, ver, []map[string]any{sampleRule("x")})
		sig := signPack(t, k.Priv, body)
		vr, err := Verify(body, sig, k.ID, hdrVer(ver), k.keys())
		if err != nil {
			t.Fatal(err)
		}
		return vr
	}
	if ok, _ := ActivateVerified(mk(3), ""); !ok {
		t.Fatal("want activate 3")
	}
	if ok, err := ActivateVerified(mk(3), ""); err != nil || ok {
		t.Fatalf("same version must not activate ok=%v err=%v", ok, err)
	}
	if ok, err := ActivateVerified(mk(2), ""); err != nil || ok {
		t.Fatalf("downgrade must not activate ok=%v err=%v", ok, err)
	}
	if RulesVersion() != "3" {
		t.Fatalf("still want 3, got %s", RulesVersion())
	}
}

func TestPortalPackV1OverBase(t *testing.T) {
	// Portal pack_version 1 must activate over embedded base (FromPack=false).
	ResetForTest()
	if Current().FromPack {
		t.Fatal("expected base-only")
	}
	if RulesVersion() != cvematch.BaseRulesVersion() {
		t.Fatalf("base RulesVersion=%s", RulesVersion())
	}
	k := newTestKey(t)
	body := mustPackJSON(t, 1, []map[string]any{sampleRule("p2-14-hit")})
	sig := signPack(t, k.Priv, body)
	vr, err := Verify(body, sig, k.ID, hdrVer(1), k.keys())
	if err != nil {
		t.Fatal(err)
	}
	ok, err := ActivateVerified(vr, `"1"`)
	if err != nil || !ok {
		t.Fatalf("v1 over base ok=%v err=%v", ok, err)
	}
	if !Current().FromPack || RulesVersion() != "1" {
		t.Fatalf("FromPack=%v version=%s", Current().FromPack, RulesVersion())
	}
	res := Matcher().Match(cvematch.Event{Method: "GET", Path: "/p2-14-hit"}, nil)
	if len(res.Hits) != 1 || res.Hits[0].RuleID != "p2-14-hit" {
		t.Fatalf("portal matcher hits=%v", res.Hits)
	}
	// Same v1 again rejected; pack_version 0 fails Verify; v2 accepted.
	if ok, _ := ActivateVerified(vr, `"1"`); ok {
		t.Fatal("repeat v1 must not activate")
	}
	body0 := mustPackJSON(t, 0, []map[string]any{sampleRule("p2-14-hit")})
	sig0 := signPack(t, k.Priv, body0)
	if _, err := Verify(body0, sig0, k.ID, hdrVer(0), k.keys()); err == nil {
		t.Fatal("pack_version 0 must fail Verify")
	}
	body2 := mustPackJSON(t, 2, []map[string]any{sampleRule("p2-14-hit")})
	sig2 := signPack(t, k.Priv, body2)
	vr2, err := Verify(body2, sig2, k.ID, hdrVer(2), k.keys())
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := ActivateVerified(vr2, `"2"`); err != nil || !ok {
		t.Fatalf("v2 after v1 ok=%v err=%v", ok, err)
	}
	if RulesVersion() != "2" {
		t.Fatalf("got %s", RulesVersion())
	}
}

func TestActivateNumericNotStringOrder(t *testing.T) {
	// "9" > "10" as strings; numeric must accept 10 after 9.
	ResetForTest()
	k := newTestKey(t)
	mk := func(ver int) *VerifyResult {
		body := mustPackJSON(t, ver, []map[string]any{sampleRule("x")})
		sig := signPack(t, k.Priv, body)
		vr, err := Verify(body, sig, k.ID, hdrVer(ver), k.keys())
		if err != nil {
			t.Fatal(err)
		}
		return vr
	}
	if ok, _ := ActivateVerified(mk(9), ""); !ok {
		t.Fatal("activate 9")
	}
	if ok, err := ActivateVerified(mk(10), ""); err != nil || !ok {
		t.Fatalf("numeric upgrade 9→10 ok=%v err=%v", ok, err)
	}
	if RulesVersion() != "10" {
		t.Fatalf("got %s", RulesVersion())
	}
}

func TestVerifyOversize(t *testing.T) {
	k := newTestKey(t)
	body := bytes.Repeat([]byte("a"), cvematch.MaxPackBytes+1)
	sig := signPack(t, k.Priv, body)
	if _, err := Verify(body, sig, k.ID, "1", k.keys()); err == nil {
		t.Fatal("expected oversize reject")
	}
}

func TestVerifyCompileError(t *testing.T) {
	k := newTestKey(t)
	bad := map[string]any{
		"id": "bad-re", "rev": 1,
		"cve": []string{"CVE-2099-0002"}, "title": "t",
		"kind": "probe", "confidence": "low", "service": "http",
		"requires": []any{},
		"all": []map[string]any{
			{"field": "path", "op": "regex", "value": "(unclosed"},
		},
	}
	body := mustPackJSON(t, 2, []map[string]any{bad})
	sig := signPack(t, k.Priv, body)
	if _, err := Verify(body, sig, k.ID, hdrVer(2), k.keys()); err == nil {
		t.Fatal("expected compile reject")
	}
}

func TestStaleContinuesAndReports(t *testing.T) {
	ResetForTest()
	k := newTestKey(t)
	body := mustPackJSON(t, 2, []map[string]any{sampleRule("p2-14-hit")})
	sig := signPack(t, k.Priv, body)
	vr, err := Verify(body, sig, k.ID, hdrVer(2), k.keys())
	if err != nil {
		t.Fatal(err)
	}
	ForceActivate(vr, "")
	NoteRulesContact(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC))

	var logs []string
	SetLogf(func(f string, a ...any) {
		logs = append(logs, strings.TrimSpace(f))
	})
	t.Cleanup(func() {
		SetLogf(func(format string, args ...any) {})
		ResetForTest()
	})

	now := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC).Add(RulesStaleAfter + time.Hour)
	if !IsStale(now) {
		t.Fatal("expected stale")
	}
	if !ReportStaleIfNeeded(now, nil) {
		t.Fatal("ReportStaleIfNeeded")
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "rules_stale=1") {
		t.Fatalf("logs=%v", logs)
	}
	// Detection still works.
	res := Matcher().Match(cvematch.Event{Method: "GET", Path: "/p2-14-hit"}, nil)
	if len(res.Hits) != 1 {
		t.Fatalf("stale pack must keep matching: %v", res.Hits)
	}
	// Second report does not flood.
	ReportStaleIfNeeded(now, nil)
	if len(logs) != 1 {
		t.Fatalf("stale log flooded: %v", logs)
	}
}
