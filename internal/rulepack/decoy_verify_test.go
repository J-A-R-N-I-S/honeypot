package rulepack

import (
	"strings"
	"testing"

	"github.com/j-a-r-n-i-s/honeypot/internal/cvematch"
)

// Headers typed as a JSON object must not fail Verify of the whole pack —
// only that rule is discarded; a sibling rule stays matchable.
func TestVerifyKeepsPackWhenDecoyHeadersNotArray(t *testing.T) {
	ResetForTest()
	t.Cleanup(ResetForTest)
	k := newTestKey(t)
	body := mustPackJSON(t, 77, []map[string]any{
		{
			"id": "bad-headers-shape", "rev": 1,
			"cve": []string{"CVE-2099-8801"}, "title": "t",
			"kind": "probe", "confidence": "high", "service": "http",
			"requires": []any{},
			"all":      []map[string]any{{"field": "path", "op": "eq", "value": "/bad-shape"}},
			"decoy_response": map[string]any{
				"status":  200,
				"headers": map[string]any{"Content-Type": "text/plain"},
				"body":    "nope",
			},
		},
		{
			"id": "good-shape", "rev": 1,
			"cve": []string{"CVE-2099-8802"}, "title": "t",
			"kind": "probe", "confidence": "high", "service": "http",
			"requires": []any{},
			"all":      []map[string]any{{"field": "path", "op": "eq", "value": "/good-shape"}},
			"decoy_response": map[string]any{
				"status":  200,
				"headers": []any{map[string]any{"name": "X-Ok", "value": "1"}},
				"body":    "yes",
			},
		},
	})
	sig := signPack(t, k.Priv, body)
	vr, err := Verify(body, sig, k.ID, hdrVer(77), k.keys())
	if err != nil {
		t.Fatalf("Verify must succeed (invalid decoy is per-rule): %v", err)
	}
	ForceActivate(vr, "")
	bad := Matcher().Match(cvematch.Event{Method: "GET", Path: "/bad-shape"}, nil)
	if len(bad.Hits) != 0 {
		t.Fatalf("bad decoy rule must be discarded, hits=%v", bad.Hits)
	}
	good := Matcher().Match(cvematch.Event{Method: "GET", Path: "/good-shape"}, nil)
	if len(good.Hits) != 1 || good.Hits[0].RuleID != "good-shape" {
		t.Fatalf("sibling must match: %v", good.Hits)
	}
	if good.Decoy == nil || good.Decoy.Body != "yes" {
		t.Fatalf("sibling decoy=%v", good.Decoy)
	}
	if strings.Contains(string(body), `"headers":{`) == false {
		t.Fatal("fixture must embed headers as object")
	}
}
