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
	"testing"

	"github.com/j-a-r-n-i-s/honeypot/internal/queue"
	"github.com/j-a-r-n-i-s/honeypot/internal/rulepack"
)

func TestActivePackRulesVersionOnEvent(t *testing.T) {
	rulepack.ResetForTest()
	t.Cleanup(rulepack.ResetForTest)

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pub)
	kid := hex.EncodeToString(sum[:8])
	body, _ := json.Marshal(map[string]any{
		"pack_version": 42,
		"created_at":   "2026-01-01T00:00:00Z",
		"rules": []map[string]any{{
			"id": "active-pack-rule", "rev": 1,
			"cve": []string{"CVE-2099-4242"}, "title": "t",
			"kind": "probe", "confidence": "high", "service": "http",
			"requires": []any{},
			"all":      []map[string]any{{"field": "path", "op": "eq", "value": "/active-pack"}},
		}},
	})
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
	vr, err := rulepack.Verify(body, sig, kid, "42", rulepack.TrustedKeys{kid: pub})
	if err != nil {
		t.Fatal(err)
	}
	rulepack.ForceActivate(vr, "")

	buf := captureLog(t)
	var got queue.Event
	s := &Server{Report: func(ev queue.Event) { got = ev }}
	req := httptest.NewRequest(http.MethodGet, "/active-pack", nil)
	req.RemoteAddr = "203.0.113.81:4400"
	s.handle(httptest.NewRecorder(), req)

	if got.Raw["rules_version"] != "42" {
		t.Fatalf("rules_version=%v want 42 raw=%v", got.Raw["rules_version"], got.Raw)
	}
	out := buf.String()
	if !containsRules(out, "rules=42") {
		t.Fatalf("log missing rules=42: %s", out)
	}
}

func containsRules(s, sub string) bool {
	return len(s) >= len(sub) && (s == sub || len(sub) == 0 ||
		findSub(s, sub))
}

func findSub(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
