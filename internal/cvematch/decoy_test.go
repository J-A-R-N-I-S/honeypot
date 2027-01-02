package cvematch

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseDecoyResponseValid(t *testing.T) {
	raw := json.RawMessage(`{"status":404,"headers":[{"name":"Content-Type","value":"text/plain"},{"name":"X-Decoy","value":"static"}],"body":"not found\n"}`)
	d, err := ParseDecoyResponse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if d.Status != 404 {
		t.Fatalf("status=%d", d.Status)
	}
	if len(d.Headers) != 2 || d.Headers[0].Name != "Content-Type" || d.Headers[1].Value != "static" {
		t.Fatalf("headers=%v", d.Headers)
	}
	if d.Body != "not found\n" {
		t.Fatalf("body=%q", d.Body)
	}
}

func TestParseDecoyResponseRejects(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{"status_low", `{"status":199,"headers":[],"body":""}`},
		{"status_high", `{"status":600,"headers":[],"body":""}`},
		{"status_float", `{"status":200.5,"headers":[],"body":""}`},
		{"status_string", `{"status":"200","headers":[],"body":""}`},
		{"body_over", `{"status":200,"headers":[],"body":"` + strings.Repeat("a", DecoyBodyMaxBytes+1) + `"}`},
		{"set_cookie", `{"status":200,"headers":[{"name":"Set-Cookie","value":"a=b"}],"body":""}`},
		{"set_cookie_ci", `{"status":200,"headers":[{"name":"SET-COOKIE","value":"a=b"}],"body":""}`},
		{"connection", `{"status":200,"headers":[{"name":"Connection","value":"close"}],"body":""}`},
		{"content_length", `{"status":200,"headers":[{"name":"Content-Length","value":"1"}],"body":""}`},
		{"cr_inject", `{"status":200,"headers":[{"name":"X-A","value":"ok\rsmuggle"}],"body":""}`},
		{"lf_inject", `{"status":200,"headers":[{"name":"X-A","value":"ok\nsmuggle"}],"body":""}`},
		{"nul_inject", `{"status":200,"headers":[{"name":"X-A","value":"ok\u0000x"}],"body":""}`},
		{"headers_object", `{"status":200,"headers":{"Content-Type":"text/plain"},"body":""}`},
		{"unknown_key", `{"status":200,"headers":[],"body":"","template":"x"}`},
		{"missing_status", `{"headers":[],"body":""}`},
		{"not_object", `"x"`},
		{"null", `null`},
		{"bad_token_name", `{"status":200,"headers":[{"name":"Bad Name","value":"x"}],"body":""}`},
		{"name_too_long", `{"status":200,"headers":[{"name":"` + strings.Repeat("A", DecoyHeaderNameMax+1) + `","value":"v"}],"body":""}`},
		{"value_too_long", `{"status":200,"headers":[{"name":"X-A","value":"` + strings.Repeat("b", DecoyHeaderValueMax+1) + `"}],"body":""}`},
		{"too_many_headers", tooManyHeadersJSON(t)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseDecoyResponse(json.RawMessage(tc.raw)); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func tooManyHeadersJSON(t *testing.T) string {
	t.Helper()
	hs := make([]map[string]string, DecoyHeadersMax+1)
	for i := range hs {
		hs[i] = map[string]string{"name": "X-H", "value": "v"}
	}
	b, err := json.Marshal(map[string]any{"status": 200, "headers": hs, "body": ""})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestInvalidDecoyDropsAnswerKeepsRule(t *testing.T) {
	cases := []struct {
		name  string
		decoy any
	}{
		{"body_over", map[string]any{"status": 200, "headers": []any{}, "body": strings.Repeat("a", DecoyBodyMaxBytes+1)}},
		{"forbidden_header", map[string]any{"status": 200, "headers": []any{map[string]any{"name": "Set-Cookie", "value": "a=b"}}, "body": ""}},
		{"status_out", map[string]any{"status": 199, "headers": []any{}, "body": ""}},
		{"headers_object", map[string]any{"status": 200, "headers": map[string]any{"Content-Type": "text/plain"}, "body": ""}},
		{"crlf", map[string]any{"status": 200, "headers": []any{map[string]any{"name": "X-A", "value": "ok\r\nX-Injected: 1"}}, "body": ""}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := json.Marshal(map[string]any{
				"pack_version": 7,
				"created_at":   "2026-01-01T00:00:00Z",
				"rules": []map[string]any{
					{
						"id": "bad-decoy", "rev": 1,
						"cve": []string{"CVE-2099-0001"}, "title": "t",
						"kind": "probe", "confidence": "high", "service": "http",
						"requires":       []any{},
						"all":            []map[string]any{{"field": "path", "op": "eq", "value": "/bad"}},
						"decoy_response": tc.decoy,
					},
					{
						"id": "good-sibling", "rev": 1,
						"cve": []string{"CVE-2099-0002"}, "title": "t",
						"kind": "probe", "confidence": "high", "service": "http",
						"requires": []any{},
						"all":      []map[string]any{{"field": "path", "op": "eq", "value": "/good"}},
						"decoy_response": map[string]any{
							"status":  418,
							"headers": []any{map[string]any{"name": "X-Good", "value": "1"}},
							"body":    "teapot",
						},
					},
				},
			})
			if err != nil {
				t.Fatal(err)
			}
			pack, err := ParsePack(raw)
			if err != nil {
				t.Fatalf("ParsePack must accept pack with invalid decoy_response typed field: %v", err)
			}
			m, err := NewStrict(pack)
			if err != nil {
				t.Fatalf("NewStrict must keep pack active when only decoy_response is invalid: %v", err)
			}
			bad := m.Match(Event{Method: "GET", Path: "/bad"}, nil)
			if !hitHas(bad, "bad-decoy") {
				t.Fatalf("rule must still match after invalid decoy, hits=%v errors=%v", hitIDs(bad), bad.Errors)
			}
			if len(bad.Hits) != 1 || bad.Hits[0].RuleID != "bad-decoy" || len(bad.Hits[0].CVE) != 1 || bad.Hits[0].CVE[0] != "CVE-2099-0001" {
				t.Fatalf("hit identity: %#v", bad.Hits)
			}
			if bad.Decoy != nil {
				t.Fatal("invalid decoy must not be selected")
			}
			if len(bad.Errors) == 0 || !strings.Contains(strings.Join(bad.Errors, "\n"), "decoy_response") {
				t.Fatalf("decoy error must be recorded in Result.Errors: %v", bad.Errors)
			}
			good := m.Match(Event{Method: "GET", Path: "/good"}, nil)
			if !hitHas(good, "good-sibling") {
				t.Fatalf("sibling rule must remain active, hits=%v errors=%v", hitIDs(good), good.Errors)
			}
			if good.Decoy == nil || good.Decoy.Status != 418 || good.Decoy.Body != "teapot" {
				t.Fatalf("sibling decoy=%v", good.Decoy)
			}
		})
	}
}

func TestBadRegexWithInvalidDecoyRejectsNewStrict(t *testing.T) {
	// Same fail-closed behaviour as main: a broken regex rejects the pack
	// under NewStrict even when decoy_response is also invalid.
	raw, err := json.Marshal(map[string]any{
		"pack_version": 1,
		"created_at":   "2026-01-01T00:00:00Z",
		"rules": []map[string]any{{
			"id": "broken-regex-and-decoy", "rev": 1,
			"cve": []string{"CVE-2099-0099"}, "title": "t",
			"kind": "probe", "confidence": "high", "service": "http",
			"requires": []any{},
			"all": []map[string]any{
				{"field": "path", "op": "regex", "value": "["},
			},
			"decoy_response": map[string]any{
				"status":  200,
				"headers": map[string]any{"Content-Type": "text/plain"},
				"body":    "x",
			},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	pack, err := ParsePack(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewStrict(pack); err == nil {
		t.Fatal("NewStrict must reject broken regex even with invalid decoy_response")
	}
	// Control: same broken regex without decoy_response also fails.
	raw2, err := json.Marshal(map[string]any{
		"pack_version": 1,
		"created_at":   "2026-01-01T00:00:00Z",
		"rules": []map[string]any{{
			"id": "broken-regex-only", "rev": 1,
			"cve": []string{"CVE-2099-0099"}, "title": "t",
			"kind": "probe", "confidence": "high", "service": "http",
			"requires": []any{},
			"all":      []map[string]any{{"field": "path", "op": "regex", "value": "["}},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	pack2, err := ParsePack(raw2)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewStrict(pack2); err == nil {
		t.Fatal("control: NewStrict must reject broken regex without decoy")
	}
}

func TestDecoyPackOrderFirstWins(t *testing.T) {
	// Pack order: zzz-second first, aaa-first second. Hit sort puts aaa-first
	// first; decoy selection must still follow pack order (zzz-second).
	raw, err := json.Marshal(map[string]any{
		"pack_version": 1,
		"created_at":   "2026-01-01T00:00:00Z",
		"rules": []map[string]any{
			{
				"id": "zzz-second", "rev": 1, "cve": []string{"CVE-2099-2"}, "title": "t",
				"kind": "probe", "confidence": "high", "service": "http", "requires": []any{},
				"all":            []map[string]any{{"field": "path", "op": "eq", "value": "/multi"}},
				"decoy_response": map[string]any{"status": 202, "headers": []any{map[string]any{"name": "X-Which", "value": "second"}}, "body": "two"},
			},
			{
				"id": "aaa-first", "rev": 1, "cve": []string{"CVE-2099-1"}, "title": "t",
				"kind": "probe", "confidence": "high", "service": "http", "requires": []any{},
				"all":            []map[string]any{{"field": "path", "op": "eq", "value": "/multi"}},
				"decoy_response": map[string]any{"status": 201, "headers": []any{map[string]any{"name": "X-Which", "value": "first"}}, "body": "one"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	p, err := ParsePack(raw)
	if err != nil {
		t.Fatal(err)
	}
	m, err := NewStrict(p)
	if err != nil {
		t.Fatal(err)
	}
	res := m.Match(Event{Method: "GET", Path: "/multi"}, nil)
	if len(res.Hits) != 2 {
		t.Fatalf("hits=%v", hitIDs(res))
	}
	if res.Hits[0].RuleID != "aaa-first" {
		t.Fatalf("sorted hits want aaa-first first, got %v", hitIDs(res))
	}
	if res.Decoy == nil || res.Decoy.Status != 202 || res.Decoy.Body != "two" {
		t.Fatalf("pack-order decoy want zzz-second (status 202), got %#v", res.Decoy)
	}
}

func TestRuleWithoutDecoyHasNilDecoy(t *testing.T) {
	raw, _ := json.Marshal(map[string]any{
		"pack_version": 1,
		"created_at":   "2026-01-01T00:00:00Z",
		"rules": []map[string]any{{
			"id": "plain", "rev": 1, "cve": []string{"CVE-2099-3"}, "title": "t",
			"kind": "probe", "confidence": "high", "service": "http", "requires": []any{},
			"all": []map[string]any{{"field": "path", "op": "eq", "value": "/plain"}},
		}},
	})
	p, err := ParsePack(raw)
	if err != nil {
		t.Fatal(err)
	}
	m := New(p)
	res := m.Match(Event{Method: "GET", Path: "/plain"}, nil)
	if !hitHas(res, "plain") {
		t.Fatalf("hits=%v", hitIDs(res))
	}
	if res.Decoy != nil {
		t.Fatalf("expected nil decoy, got %#v", res.Decoy)
	}
}
