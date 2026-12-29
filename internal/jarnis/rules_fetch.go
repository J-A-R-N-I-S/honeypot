package jarnis

import (
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/j-a-r-n-i-s/honeypot/internal/cvematch"
)

// Rules response headers from website api/honeypots/rules.php.
const (
	HeaderRulesVersion   = "X-Jarnis-Rules-Version"
	HeaderRulesKeyID     = "X-Jarnis-Rules-Key-Id"
	HeaderRulesSignature = "X-Jarnis-Rules-Signature"
)

// RulesFetchOutcome classifies a rules.php response.
type RulesFetchOutcome int

const (
	RulesFetchOK           RulesFetchOutcome = iota
	RulesFetchNotModified                    // 304
	RulesFetchNoContent                      // 204 — no pack; keep last good / base
	RulesFetchUnauthorized                   // 401
)

// RulesFetch is a successful or soft rules.php result (not a transport error).
type RulesFetch struct {
	Outcome   RulesFetchOutcome
	Body      []byte
	ETag      string
	Version   string
	KeyID     string
	Signature string // base64
}

// FetchRules GETs /honeypots/rules.php with the hpt token. If etag is non-empty
// it is sent as If-None-Match. The body is capped at cvematch.MaxPackBytes+1;
// oversize responses are discarded. Timeouts match the existing Client (20s).
func (c *Client) FetchRules(etag string) (*RulesFetch, error) {
	req, err := http.NewRequest(http.MethodGet, c.API+"/honeypots/rules.php", nil)
	if err != nil {
		return nil, err
	}
	c.auth(req)
	if etag = strings.TrimSpace(etag); etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	res, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, int64(cvematch.MaxPackBytes)+1))
	if err != nil {
		return nil, err
	}
	switch res.StatusCode {
	case http.StatusNoContent: // 204
		return &RulesFetch{Outcome: RulesFetchNoContent}, nil
	case http.StatusNotModified: // 304
		return &RulesFetch{
			Outcome: RulesFetchNotModified,
			ETag:    res.Header.Get("ETag"),
			Version: res.Header.Get(HeaderRulesVersion),
			KeyID:   res.Header.Get(HeaderRulesKeyID),
		}, nil
	case http.StatusUnauthorized: // 401
		return nil, &StatusError{Op: "rules", Code: res.StatusCode, Body: clip(body, 200)}
	case http.StatusOK: // 200
		if len(body) > cvematch.MaxPackBytes {
			return nil, fmt.Errorf("rules: body larger than %d bytes", cvematch.MaxPackBytes)
		}
		return &RulesFetch{
			Outcome:   RulesFetchOK,
			Body:      body,
			ETag:      res.Header.Get("ETag"),
			Version:   res.Header.Get(HeaderRulesVersion),
			KeyID:     res.Header.Get(HeaderRulesKeyID),
			Signature: res.Header.Get(HeaderRulesSignature),
		}, nil
	default:
		return nil, &StatusError{Op: "rules", Code: res.StatusCode, Body: clip(body, 200)}
	}
}
