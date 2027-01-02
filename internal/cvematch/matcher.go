// Package cvematch evaluates declarative CVE JSON rules (website format from
// #1179/#1182) against HTTP events. Semantics follow the PHP matcher in
// api/honeypots/cve_rule_matcher.php, with one intentional sensor difference:
// the body haystack is clipped to MaxBody (32 KiB, the httpserv read limit),
// not PHP's 2048-byte field clip. Other fields still clip at MaxField (2048).
package cvematch

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Limits from ops/docs/cve-rule-format.md and the honeypot body read path.
const (
	MaxField     = 2048
	MaxBody      = 32 << 10 // matches internal/httpserv postBodyLimit
	MaxRules     = 500
	MaxPackBytes = 512 << 10
)

// SensorCaps are capabilities the honeypot always exposes today.
var SensorCaps = []string{"raw_path"}

// Pack is a versioned rule list (JSON rule format).
type Pack struct {
	PackVersion int    `json:"pack_version"`
	CreatedAt   string `json:"created_at"`
	Rules       []Rule `json:"rules"`
}

// Rule is one declarative match rule.
type Rule struct {
	ID         string      `json:"id"`
	Rev        int         `json:"rev"`
	CVE        []string    `json:"cve"`
	Title      string      `json:"title"`
	Kind       string      `json:"kind"`
	Confidence string      `json:"confidence"`
	Service    string      `json:"service"`
	Requires   []string    `json:"requires"`
	All        []Condition `json:"all"`
	Any        []Condition `json:"any"`
	// DecoyRaw holds optional decoy_response JSON. Parsed per rule so a wrong
	// type (e.g. headers as object) cannot fail the whole pack Unmarshal.
	DecoyRaw json.RawMessage `json:"decoy_response,omitempty"`
}

// Condition is one field/op/value check.
type Condition struct {
	Field string `json:"field"`
	Op    string `json:"op"`
	Value string `json:"value"`
}

// Event is the request view the matcher evaluates.
type Event struct {
	Method     string
	Path       string
	Query      string
	Body       string
	UA         string
	Attack     string
	AttackKind string
	Headers    map[string]string
}

// Hit is one matching rule.
type Hit struct {
	RuleID     string   `json:"rule_id"`
	Rev        int      `json:"rev"`
	CVE        []string `json:"cve"`
	Kind       string   `json:"kind"`
	Confidence string   `json:"confidence"`
}

// Result is the match outcome.
type Result struct {
	Hits []Hit
	// Decoy is the first matching rule's validated decoy_response in pack
	// order (not hit sort order). Nil when no matching rule has one.
	Decoy  *DecoyResponse
	Errors []string
}

// Matcher holds compiled rules (base pack and/or a loaded pack).
type Matcher struct {
	rules []compiledRule
}

type compiledRule struct {
	id, kind, confidence string
	rev                  int
	cve                  []string
	requires             []string
	all, any             []compiledCond
	decoy                *DecoyResponse
	decoyErr             string // invalid decoy_response; decoy stays nil, rule still matches
	skip                 bool
	skipErr              string
}

type compiledCond struct {
	field, op, value string
	re               *regexp.Regexp // nil when op != regex or compile failed
	reBad            bool
}

// ParsePack decodes a rule pack from JSON bytes.
func ParsePack(data []byte) (*Pack, error) {
	var p Pack
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, err
	}
	return &p, nil
}

// New builds a matcher from pack. A nil pack uses the embedded base rules.
// Rules that fail to compile are skipped (see NewStrict for fail-closed).
func New(pack *Pack) *Matcher {
	if pack == nil {
		pack = BasePack()
	}
	m, _ := compilePack(pack, false)
	return m
}

// NewStrict builds a matcher and fails if any rule cannot be compiled.
// Used when activating a signed portal pack (reject the whole pack).
func NewStrict(pack *Pack) (*Matcher, error) {
	if pack == nil {
		return nil, fmt.Errorf("cvematch: nil pack")
	}
	return compilePack(pack, true)
}

// NewBase is New(nil): matcher with only the built-in base rules.
func NewBase() *Matcher { return New(nil) }

func compilePack(pack *Pack, strict bool) (*Matcher, error) {
	m := &Matcher{}
	if pack == nil || pack.Rules == nil {
		return m, nil
	}
	for _, r := range pack.Rules {
		cr := compiledRule{
			id:         r.ID,
			rev:        r.Rev,
			cve:        append([]string(nil), r.CVE...),
			kind:       r.Kind,
			confidence: r.Confidence,
			requires:   append([]string(nil), r.Requires...),
		}
		// Invalid decoy_response drops only the answer (decoy stays nil).
		// The rule still compiles and matches; Match records decoyErr in
		// Result.Errors. Condition / regex failures stay fail-closed.
		if len(r.DecoyRaw) > 0 {
			decoy, err := ParseDecoyResponse(r.DecoyRaw)
			if err != nil {
				cr.decoyErr = fmt.Sprintf("cve rule decoy_response error for %s: %v", r.ID, err)
			} else {
				cr.decoy = decoy
			}
		}
		var bad string
		cr.all, bad = compileConds(r.All, r.ID)
		if bad == "" {
			cr.any, bad = compileConds(r.Any, r.ID)
		}
		if bad != "" {
			if strict {
				return nil, fmt.Errorf("%s", bad)
			}
			cr.skip = true
			cr.skipErr = bad
		}
		m.rules = append(m.rules, cr)
	}
	return m, nil
}

func compileConds(conds []Condition, ruleID string) ([]compiledCond, string) {
	out := make([]compiledCond, 0, len(conds))
	for _, c := range conds {
		cc := compiledCond{field: c.Field, op: c.Op, value: c.Value}
		if c.Op == "regex" {
			pat := c.Value
			re, err := regexp.Compile(pat)
			if err != nil {
				return nil, fmt.Sprintf("cve rule regex error for %s", ruleID)
			}
			cc.re = re
		}
		out = append(out, cc)
	}
	return out, ""
}

// hayCache memoizes path/query/body decode and headers join once per Match.
// Without this, each rule re-ran rawURLDecode on MaxBody (~16 MiB/Match at
// MaxRules when the body contains '%'), which broke the 64 MiB budget even
// with the no-'%' fast-path and a concurrency semaphore.
type hayCache struct {
	ev Event

	body, path, query, headers                 []string
	bodyDone, pathDone, queryDone, headersDone bool
}

func (h *hayCache) values(field string) []string {
	switch field {
	case "body":
		if !h.bodyDone {
			h.body = decodeFieldValues(h.ev.Body)
			h.bodyDone = true
		}
		return h.body
	case "path":
		if !h.pathDone {
			h.path = decodeFieldValues(h.ev.Path)
			h.pathDone = true
		}
		return h.path
	case "query":
		if !h.queryDone {
			h.query = decodeFieldValues(h.ev.Query)
			h.queryDone = true
		}
		return h.query
	case "headers":
		if !h.headersDone {
			h.headers = headersFieldValues(h.ev.Headers)
			h.headersDone = true
		}
		return h.headers
	default:
		return fieldValues(h.ev, field)
	}
}

func decodeFieldValues(raw string) []string {
	dec := rawURLDecode(raw)
	if dec == raw {
		return []string{raw}
	}
	return []string{raw, dec}
}

func headersFieldValues(hdrs map[string]string) []string {
	if hdrs == nil {
		return []string{""}
	}
	keys := make([]string, 0, len(hdrs))
	for k := range hdrs {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		return strings.ToLower(keys[i]) < strings.ToLower(keys[j])
	})
	lines := make([]string, 0, len(keys))
	for _, k := range keys {
		lines = append(lines, strings.ToLower(k)+": "+hdrs[k])
	}
	return []string{strings.Join(lines, "\n")}
}

// Match evaluates all rules against ev. Missing requires skips only that rule.
func (m *Matcher) Match(ev Event, capabilities []string) Result {
	if m == nil {
		return Result{}
	}
	capSet := map[string]bool{}
	for _, c := range capabilities {
		if c != "" {
			capSet[c] = true
		}
	}
	hay := &hayCache{ev: ev}
	var res Result
	for _, r := range m.rules {
		if r.decoyErr != "" {
			res.Errors = append(res.Errors, r.decoyErr)
		}
		if r.skip {
			res.Errors = append(res.Errors, r.skipErr)
			continue
		}
		if skipRequires(r.requires, capSet) {
			continue
		}
		ok, errMsg := ruleMatches(r, hay, &res.Errors)
		if errMsg != "" {
			res.Errors = append(res.Errors, errMsg)
		}
		if ok {
			cve := r.cve
			if cve == nil {
				cve = []string{}
			}
			res.Hits = append(res.Hits, Hit{
				RuleID:     r.id,
				Rev:        r.rev,
				CVE:        append([]string(nil), cve...),
				Kind:       r.kind,
				Confidence: r.confidence,
			})
			// First matching rule in pack order with a decoy wins.
			if res.Decoy == nil && r.decoy != nil {
				res.Decoy = r.decoy
			}
		}
	}
	sort.Slice(res.Hits, func(i, j int) bool {
		if res.Hits[i].RuleID != res.Hits[j].RuleID {
			return res.Hits[i].RuleID < res.Hits[j].RuleID
		}
		return res.Hits[i].Rev < res.Hits[j].Rev
	})
	return res
}

func skipRequires(needs []string, caps map[string]bool) bool {
	for _, n := range needs {
		if n == "" {
			continue
		}
		if !caps[n] {
			return true
		}
	}
	return false
}

func ruleMatches(r compiledRule, hay *hayCache, errors *[]string) (bool, string) {
	hasAll := len(r.all) > 0
	hasAny := len(r.any) > 0
	switch {
	case hasAll && hasAny:
		a, e1 := groupAll(r.all, hay, errors, r.id)
		if e1 != "" {
			return false, e1
		}
		if !a {
			return false, ""
		}
		b, e2 := groupAny(r.any, hay, errors, r.id)
		return b, e2
	case hasAll:
		return groupAll(r.all, hay, errors, r.id)
	case hasAny:
		return groupAny(r.any, hay, errors, r.id)
	default:
		return false, ""
	}
}

func groupAll(conds []compiledCond, hay *hayCache, errors *[]string, ruleID string) (bool, string) {
	if len(conds) == 0 {
		return false, ""
	}
	for _, c := range conds {
		ok, errNull := condMatch(c, hay, errors, ruleID)
		if errNull {
			return false, ""
		}
		if !ok {
			return false, ""
		}
	}
	return true, ""
}

func groupAny(conds []compiledCond, hay *hayCache, errors *[]string, ruleID string) (bool, string) {
	for _, c := range conds {
		ok, errNull := condMatch(c, hay, errors, ruleID)
		if errNull {
			return false, ""
		}
		if ok {
			return true, ""
		}
	}
	return false, ""
}

func condMatch(c compiledCond, hay *hayCache, errors *[]string, ruleID string) (ok bool, errNull bool) {
	if c.field == "" || c.op == "" {
		return false, false
	}
	values := hay.values(c.field)
	for _, s := range values {
		r, null := opMatch(c, s, errors, ruleID)
		if null {
			return false, true
		}
		if r {
			return true, false
		}
	}
	return false, false
}

func fieldValues(ev Event, field string) []string {
	if strings.HasPrefix(field, "header:") && len(field) > 7 {
		name := field[7:]
		if ev.Headers == nil {
			return []string{""}
		}
		for k, v := range ev.Headers {
			if strings.EqualFold(k, name) {
				return []string{v}
			}
		}
		return []string{""}
	}
	switch field {
	case "headers":
		return headersFieldValues(ev.Headers)
	case "ua":
		if ev.UA != "" {
			return []string{ev.UA}
		}
		if ev.Headers != nil {
			for k, v := range ev.Headers {
				if strings.EqualFold(k, "User-Agent") {
					return []string{v}
				}
			}
		}
		return []string{""}
	case "method":
		return []string{ev.Method}
	case "attack":
		return []string{ev.Attack}
	case "attack_kind":
		return []string{ev.AttackKind}
	case "path", "query", "body":
		raw := ""
		switch field {
		case "path":
			raw = ev.Path
		case "query":
			raw = ev.Query
		case "body":
			raw = ev.Body
		}
		return decodeFieldValues(raw)
	default:
		return []string{""}
	}
}

func clipHay(field, s string) string {
	lim := MaxField
	if field == "body" {
		lim = MaxBody
	}
	if len(s) > lim {
		return s[:lim]
	}
	return s
}

func opMatch(c compiledCond, hay string, errors *[]string, ruleID string) (ok bool, errNull bool) {
	hay = clipHay(c.field, hay)
	switch c.op {
	case "eq":
		return hay == c.value, false
	case "prefix":
		return strings.HasPrefix(hay, c.value), false
	case "contains":
		return strings.Contains(hay, c.value), false
	case "regex":
		if c.reBad || c.re == nil {
			msg := "cve rule regex error for " + ruleID
			*errors = append(*errors, msg)
			return false, true
		}
		return c.re.MatchString(hay), false
	default:
		return false, false
	}
}

// rawURLDecode mirrors PHP rawurldecode: decode %XX, leave '+' as '+',
// leave incomplete/invalid escapes unchanged.
// Fast path: no '%' means the input is already final — return it without
// allocating. Without this, Match on a MaxBody haystack copied 32 KiB once
// per rule (~16 MiB/Match at MaxRules), which blew the 64 MiB sensor budget
// under concurrent workers.
func rawURLDecode(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]) {
			b.WriteByte(unhex(s[i+1])<<4 | unhex(s[i+2]))
			i += 2
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10
	}
	return 0
}

// EventFromMap builds an Event from a JSON-ish map (vector fixtures).
func EventFromMap(m map[string]any) Event {
	ev := Event{Headers: map[string]string{}}
	if m == nil {
		return ev
	}
	ev.Method = asString(m["method"])
	ev.Path = asString(m["path"])
	ev.Query = asString(m["query"])
	ev.Body = asString(m["body"])
	ev.UA = asString(m["ua"])
	ev.Attack = asString(m["attack"])
	ev.AttackKind = asString(m["attack_kind"])
	if h, ok := m["headers"].(map[string]any); ok {
		for k, v := range h {
			ev.Headers[k] = asString(v)
		}
	} else if h, ok := m["headers"].(map[string]string); ok {
		for k, v := range h {
			ev.Headers[k] = v
		}
	}
	return ev
}

func asString(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case float64:
		return fmt.Sprintf("%v", t)
	case json.Number:
		return t.String()
	case nil:
		return ""
	default:
		return fmt.Sprint(t)
	}
}
