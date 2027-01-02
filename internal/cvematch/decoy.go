package cvematch

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Decoy response limits — same numbers as website
// api/honeypots/cve_rule_validator.php (merge 7f835c62 / #1339).
const (
	DecoyStatusMin      = 200
	DecoyStatusMax      = 599
	DecoyHeaderNameMax  = 64
	DecoyHeaderValueMax = 1024
	DecoyHeadersMax     = 32
	DecoyBodyMaxBytes   = 8192
)

// RFC 9110 token for header names.
var decoyHeaderNameToken = regexp.MustCompile(`^[!#$%&'*+.^_|~0-9A-Za-z-]+$`)

// Forbidden decoy header names (case-insensitive), matching the portal validator.
var decoyForbiddenHeaders = map[string]struct{}{
	"set-cookie":          {},
	"connection":          {},
	"keep-alive":          {},
	"proxy-connection":    {},
	"transfer-encoding":   {},
	"te":                  {},
	"trailer":             {},
	"upgrade":             {},
	"proxy-authenticate":  {},
	"proxy-authorization": {},
	"content-length":      {},
}

// DecoyHeader is one name/value pair from decoy_response.headers.
type DecoyHeader struct {
	Name  string
	Value string
}

// DecoyResponse is the validated static response for a CVE rule.
type DecoyResponse struct {
	Status  int
	Headers []DecoyHeader
	Body    string
}

// NoBodyStatus reports whether HTTP forbids a response body for status.
func NoBodyStatus(status int) bool {
	return status == 204 || status == 205 || status == 304
}

// ParseDecoyResponse validates raw JSON for decoy_response.
// The sensor applies the same rules as the portal and does not trust prior validation.
func ParseDecoyResponse(raw json.RawMessage) (*DecoyResponse, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("decoy_response empty")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var top any
	if err := dec.Decode(&top); err != nil {
		return nil, fmt.Errorf("decoy_response: %w", err)
	}
	obj, ok := top.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("decoy_response must be object")
	}
	allowed := map[string]struct{}{"status": {}, "headers": {}, "body": {}}
	for k := range obj {
		if _, ok := allowed[k]; !ok {
			return nil, fmt.Errorf("unknown decoy_response key %s", k)
		}
	}
	for _, k := range []string{"status", "headers", "body"} {
		if _, ok := obj[k]; !ok {
			return nil, fmt.Errorf("decoy_response missing %s", k)
		}
	}

	statusNum, ok := obj["status"].(json.Number)
	if !ok {
		return nil, fmt.Errorf("decoy_response status must be int")
	}
	if strings.ContainsAny(string(statusNum), ".eE") {
		return nil, fmt.Errorf("decoy_response status must be int")
	}
	status64, err := statusNum.Int64()
	if err != nil {
		return nil, fmt.Errorf("decoy_response status must be int")
	}
	if status64 < DecoyStatusMin || status64 > DecoyStatusMax {
		return nil, fmt.Errorf("decoy_response status out of range")
	}

	headersVal := obj["headers"]
	headerList, ok := headersVal.([]any)
	if !ok {
		return nil, fmt.Errorf("decoy_response headers must be array")
	}
	if len(headerList) > DecoyHeadersMax {
		return nil, fmt.Errorf("decoy_response too many headers")
	}
	headers := make([]DecoyHeader, 0, len(headerList))
	for i, entry := range headerList {
		pair, ok := entry.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("decoy_response header entry must be object at index %d", i)
		}
		for hk := range pair {
			if hk != "name" && hk != "value" {
				return nil, fmt.Errorf("unknown decoy_response header key %s", hk)
			}
		}
		if _, ok := pair["name"]; !ok {
			return nil, fmt.Errorf("decoy_response header needs name and value")
		}
		if _, ok := pair["value"]; !ok {
			return nil, fmt.Errorf("decoy_response header needs name and value")
		}
		name, ok := pair["name"].(string)
		if !ok {
			return nil, fmt.Errorf("decoy_response header name must be string")
		}
		value, ok := pair["value"].(string)
		if !ok {
			return nil, fmt.Errorf("decoy_response header value must be string")
		}
		if name == "" || len(name) > DecoyHeaderNameMax {
			return nil, fmt.Errorf("decoy_response header name length invalid")
		}
		if !decoyHeaderNameToken.MatchString(name) {
			return nil, fmt.Errorf("decoy_response header name not a token")
		}
		if len(value) > DecoyHeaderValueMax {
			return nil, fmt.Errorf("decoy_response header value too long")
		}
		if hasCTL(value) {
			return nil, fmt.Errorf("decoy_response header value has control characters")
		}
		lower := strings.ToLower(name)
		if _, bad := decoyForbiddenHeaders[lower]; bad {
			return nil, fmt.Errorf("decoy_response forbidden header %s", lower)
		}
		headers = append(headers, DecoyHeader{Name: name, Value: value})
	}

	body, ok := obj["body"].(string)
	if !ok {
		return nil, fmt.Errorf("decoy_response body must be string")
	}
	if len(body) > DecoyBodyMaxBytes {
		return nil, fmt.Errorf("decoy_response body too large")
	}
	if !utf8.ValidString(body) {
		return nil, fmt.Errorf("decoy_response body must be UTF-8")
	}

	return &DecoyResponse{
		Status:  int(status64),
		Headers: headers,
		Body:    body,
	}, nil
}

func hasCTL(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x1F || c == 0x7F {
			return true
		}
	}
	return false
}
