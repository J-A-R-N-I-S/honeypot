package cvematch

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestBasePackLoads(t *testing.T) {
	if err := BasePackErr(); err != nil {
		t.Fatal(err)
	}
	p := BasePack()
	if p == nil || len(p.Rules) == 0 {
		t.Fatal("base pack empty")
	}
	t.Logf("base rules: %d", len(p.Rules))
}

func TestVectorsMatchPHPExpectations(t *testing.T) {
	raw, err := os.ReadFile("testdata/cve_rule_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var pack Pack
	if err := json.Unmarshal(raw, &pack); err != nil {
		t.Fatal(err)
	}
	type ruleEx struct {
		Rule
		Examples struct {
			Hit  []map[string]any `json:"hit"`
			Miss []map[string]any `json:"miss"`
		} `json:"examples"`
	}
	var full struct {
		Rules []ruleEx `json:"rules"`
	}
	if err := json.Unmarshal(raw, &full); err != nil {
		t.Fatal(err)
	}

	vectorCount := 0
	for _, r := range full.Rules {
		one := &Pack{
			PackVersion: pack.PackVersion,
			CreatedAt:   pack.CreatedAt,
			Rules:       []Rule{r.Rule},
		}
		m := New(one)
		caps := append([]string(nil), r.Requires...)
		for i, ev := range r.Examples.Hit {
			vectorCount++
			res := m.Match(EventFromMap(ev), caps)
			if !hitHas(res, r.ID) {
				t.Errorf("FAIL hit miss for %s#%d hits=%v errors=%v", r.ID, i, hitIDs(res), res.Errors)
			}
		}
		for i, ev := range r.Examples.Miss {
			vectorCount++
			res := m.Match(EventFromMap(ev), caps)
			if hitHas(res, r.ID) {
				t.Errorf("FAIL unexpected hit for %s miss#%d hits=%v", r.ID, i, hitIDs(res))
			}
		}
	}
	t.Logf("vectors evaluated: %d", vectorCount)
	if vectorCount == 0 {
		t.Fatal("no vectors")
	}
	fmt.Fprintf(os.Stdout, "cvematch vectors: %d\n", vectorCount)
}

func TestBodyBeyond2048Within32KiB(t *testing.T) {
	pack := &Pack{PackVersion: 1, Rules: []Rule{{
		ID: "body-deep", Rev: 1, Kind: "probe", Confidence: "high", Service: "http",
		All: []Condition{{Field: "body", Op: "contains", Value: "DEEPHIT"}},
	}}}
	m := New(pack)

	// Marker only after byte 2048, still within 32 KiB → must hit (Go sensor).
	bodyHit := strings.Repeat("a", 3000) + "DEEPHIT"
	res := m.Match(Event{Method: "POST", Path: "/", Body: bodyHit}, nil)
	if !hitHas(res, "body-deep") {
		t.Fatalf("expected hit for marker after 2048 within 32KiB; errors=%v", res.Errors)
	}

	// Marker only after 32 KiB → must miss.
	bodyMiss := strings.Repeat("b", MaxBody+10) + "DEEPHIT"
	res = m.Match(Event{Method: "POST", Path: "/", Body: bodyMiss}, nil)
	if hitHas(res, "body-deep") {
		t.Fatal("marker past 32KiB must not match")
	}

	// Control: marker inside first 2048 still hits.
	res = m.Match(Event{Method: "POST", Path: "/", Body: "DEEPHIT" + strings.Repeat("c", 100)}, nil)
	if !hitHas(res, "body-deep") {
		t.Fatal("early marker must hit")
	}
}

func TestRequiresSkipsOnlyThatRule(t *testing.T) {
	pack := &Pack{PackVersion: 1, Rules: []Rule{
		{
			ID: "needs-cap", Rev: 1, Kind: "probe", Confidence: "high", Service: "http",
			Requires: []string{"raw_path"},
			All:      []Condition{{Field: "method", Op: "eq", Value: "GET"}},
		},
		{
			ID: "always", Rev: 1, Kind: "probe", Confidence: "high", Service: "http",
			All: []Condition{{Field: "method", Op: "eq", Value: "GET"}},
		},
	}}
	m := New(pack)
	ev := Event{Method: "GET", Path: "/"}

	res := m.Match(ev, nil)
	if hitHas(res, "needs-cap") {
		t.Fatal("requires must skip needs-cap without capability")
	}
	if !hitHas(res, "always") {
		t.Fatalf("other rules must still hit; got %v", hitIDs(res))
	}

	res = m.Match(ev, []string{"raw_path"})
	if !hitHas(res, "needs-cap") || !hitHas(res, "always") {
		t.Fatalf("with cap both should hit: %v", hitIDs(res))
	}
}

func TestBaseRulesPHP2ShellNode2Shell(t *testing.T) {
	m := NewBase()
	if BasePackErr() != nil {
		t.Fatal(BasePackErr())
	}

	phpBody := "--bound\r\nContent-Disposition: form-data; name=\"PHP_SESSION_UPLOAD_PROGRESS\"\r\n\r\n1\r\n--bound--"
	res := m.Match(Event{
		Method:  "POST",
		Path:    "/login",
		Body:    phpBody,
		Headers: map[string]string{"Content-Type": "multipart/form-data; boundary=bound"},
	}, SensorCaps)
	if !hitHas(res, "php2shell-upload-progress") {
		t.Fatalf("php2shell body rule miss: %v errors=%v", hitIDs(res), res.Errors)
	}

	res = m.Match(Event{Method: "POST", Path: "/", Attack: "php2shell"}, SensorCaps)
	if !hitHas(res, "php2shell-tag") {
		t.Fatalf("php2shell tag miss: %v", hitIDs(res))
	}

	res = m.Match(Event{
		Method:  "POST",
		Path:    "/api",
		Body:    "\x0b\x02\x80hello",
		Headers: map[string]string{"Content-Encoding": "br"},
	}, SensorCaps)
	if !hitHas(res, "node2shell-brotli") {
		t.Fatalf("node2shell brotli miss: %v errors=%v", hitIDs(res), res.Errors)
	}

	res = m.Match(Event{
		Method: "POST", Path: "/", Attack: "node2shell", AttackKind: "brotli",
	}, SensorCaps)
	if !hitHas(res, "node2shell-brotli-tag") {
		t.Fatalf("node2shell brotli tag miss: %v", hitIDs(res))
	}

	res = m.Match(Event{Method: "POST", Path: "/", Body: "x child_process y"}, SensorCaps)
	if !hitHas(res, "node2shell-rce") {
		t.Fatalf("node2shell rce miss: %v", hitIDs(res))
	}

	res = m.Match(Event{Method: "GET", Path: "/_next/static/x"}, SensorCaps)
	if !hitHas(res, "node2shell-probe") {
		t.Fatalf("node2shell probe miss: %v", hitIDs(res))
	}
}

func TestBadRegexSkipsRuleNoPanic(t *testing.T) {
	pack := &Pack{PackVersion: 1, Rules: []Rule{
		{
			ID: "boom", Rev: 1, Kind: "probe", Confidence: "high", Service: "http",
			All: []Condition{{Field: "path", Op: "regex", Value: "(?P<"}},
		},
		{
			ID: "ok", Rev: 1, Kind: "probe", Confidence: "high", Service: "http",
			All: []Condition{{Field: "path", Op: "eq", Value: "/"}},
		},
	}}
	var res Result
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				t.Fatalf("panic: %v", rec)
			}
		}()
		res = New(pack).Match(Event{Method: "GET", Path: "/"}, nil)
	}()
	if hitHas(res, "boom") {
		t.Fatal("bad regex rule must not hit")
	}
	if !hitHas(res, "ok") {
		t.Fatalf("sibling rule should hit: %v errors=%v", hitIDs(res), res.Errors)
	}
	if len(res.Errors) == 0 {
		t.Fatal("expected compile error counted")
	}
}

func TestAllAndAnyConjunction(t *testing.T) {
	pack := &Pack{PackVersion: 1, Rules: []Rule{{
		ID: "both", Rev: 1, Kind: "probe", Confidence: "high", Service: "http",
		All: []Condition{{Field: "method", Op: "eq", Value: "GET"}},
		Any: []Condition{{Field: "path", Op: "prefix", Value: "/cgi"}},
	}}}
	m := New(pack)
	if hitHas(m.Match(Event{Method: "POST", Path: "/cgi"}, nil), "both") {
		t.Fatal("all failed should miss")
	}
	if hitHas(m.Match(Event{Method: "GET", Path: "/other"}, nil), "both") {
		t.Fatal("any failed should miss")
	}
	if !hitHas(m.Match(Event{Method: "GET", Path: "/cgi-bin"}, nil), "both") {
		t.Fatal("both groups ok should hit")
	}
}

// TestPercentEncodedFieldsMatchSame checks that Match (via hayCache) still hits
// the same %-encoded vector examples as before the per-Match decode cache:
//   - apache-traversal-41773 hit paths /cgi-bin/.%2e/.%2e/etc/passwd and
//     /icons/%2e%2e/%2e%2e/bin/sh (path raw + decoded haystacks)
//   - BasePack php-cgi query %ADd+allow_url_include… (baserules_coverage)
//
// These go through hayCache.values for path/query; hits must match expectations.
func TestPercentEncodedFieldsMatchSame(t *testing.T) {
	raw, err := os.ReadFile("testdata/cve_rule_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var pack Pack
	if err := json.Unmarshal(raw, &pack); err != nil {
		t.Fatal(err)
	}
	m := New(&pack)
	for _, path := range []string{
		"/cgi-bin/.%2e/.%2e/etc/passwd",
		"/icons/%2e%2e/%2e%2e/bin/sh",
	} {
		res := m.Match(Event{Method: "GET", Path: path}, []string{"raw_path"})
		if !hitHas(res, "apache-traversal-41773") {
			t.Fatalf("apache-traversal-41773 miss for path %q hits=%v errors=%v", path, hitIDs(res), res.Errors)
		}
	}
	// Decoded query must still hit php-cgi-arg (BasePack), same as baserules_coverage.
	base := NewBase()
	q := "%ADd+allow_url_include%3d1+%ADd+auto_prepend_file%3dphp://input"
	res := base.Match(Event{Method: "GET", Path: "/php-cgi/php-cgi.exe", Query: q}, SensorCaps)
	if !hitHas(res, "php-cgi-arg") {
		t.Fatalf("php-cgi-arg percent-encoded query miss hits=%v errors=%v", hitIDs(res), res.Errors)
	}
}

func hitHas(res Result, id string) bool {
	for _, h := range res.Hits {
		if h.RuleID == id {
			return true
		}
	}
	return false
}

func hitIDs(res Result) []string {
	ids := make([]string, len(res.Hits))
	for i, h := range res.Hits {
		ids[i] = h.RuleID
	}
	return ids
}
