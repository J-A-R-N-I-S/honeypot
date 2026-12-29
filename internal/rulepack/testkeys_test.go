package rulepack

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strconv"
	"testing"
)

// testKeyPair is an ephemeral Ed25519 key for tests only (never committed as prod).
type testKeyPair struct {
	Pub  ed25519.PublicKey
	Priv ed25519.PrivateKey
	ID   string
}

func newTestKey(t *testing.T) testKeyPair {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return testKeyPair{Pub: pub, Priv: priv, ID: KeyID(pub)}
}

func (k testKeyPair) keys() TrustedKeys {
	return TrustedKeys{k.ID: k.Pub}
}

func signPack(t *testing.T, priv ed25519.PrivateKey, body []byte) string {
	t.Helper()
	return base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
}

func mustPackJSON(t *testing.T, version int, rules []map[string]any) []byte {
	t.Helper()
	p := map[string]any{
		"pack_version": version,
		"created_at":   "2026-01-01T00:00:00Z",
		"rules":        rules,
	}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func sampleRule(id string) map[string]any {
	return map[string]any{
		"id": id, "rev": 1,
		"cve": []string{"CVE-2099-0001"}, "title": "t",
		"kind": "probe", "confidence": "high", "service": "http",
		"requires": []any{},
		"all": []map[string]any{
			{"field": "path", "op": "eq", "value": "/p2-14-hit"},
		},
	}
}

func hdrVer(n int) string { return strconv.Itoa(n) }
