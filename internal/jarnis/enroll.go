package jarnis

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"time"
)

// DefaultEnrollPath keeps the token a one-time portal code was exchanged for.
// It is on the state volume, so a restart or recreate does not need the code
// again (it works only once).
const DefaultEnrollPath = "/var/lib/jarnis-honeypot/enroll.json"

const maxEnrollBytes = 4 << 10

var (
	installCodeRE = regexp.MustCompile(`^hpi_[A-Za-z0-9_-]{16,128}$`)
	apiTokenRE    = regexp.MustCompile(`^hpt_[A-Za-z0-9_-]{16,128}$`)
)

// ErrCodeRejected means that the portal refused the code. Retrying the same
// code cannot help: it was used, has expired, or was replaced by a newer one.
var ErrCodeRejected = errors.New("install code rejected")

type enrollment struct {
	CodeHash string `json:"codeHash"`
	Token    string `json:"token"`
}

func hashCode(code string) string {
	sum := sha256.Sum256([]byte(code))
	return hex.EncodeToString(sum[:])
}

func loadEnrollment(path string) (enrollment, error) {
	var e enrollment
	f, _, err := openCacheFile(path)
	if err != nil {
		return e, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxEnrollBytes))
	if err != nil {
		return e, err
	}
	if err := json.Unmarshal(data, &e); err != nil {
		return enrollment{}, fmt.Errorf("%s: invalid content", path)
	}
	if !apiTokenRE.MatchString(e.Token) {
		return enrollment{}, fmt.Errorf("%s: no usable token", path)
	}
	return e, nil
}

// LoadStoredToken returns the API token from a previously written enroll.json.
// Errors never include the token value; callers must not log the token.
func LoadStoredToken(path string) (string, error) {
	e, err := loadEnrollment(path)
	if err != nil {
		return "", err
	}
	return e.Token, nil
}

// RedeemCode exchanges a one-time install code for the sensor token. Neither
// value is part of a returned error.
func (c *Client) RedeemCode(code string) (string, error) {
	if !installCodeRE.MatchString(code) {
		return "", fmt.Errorf("%w: wrong format", ErrCodeRejected)
	}
	body, err := json.Marshal(map[string]string{"code": code})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequest(http.MethodPost, c.API+"/honeypots/install-code.php", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", AgentString())
	res, err := c.HTTP.Do(req)
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	data, err := io.ReadAll(io.LimitReader(res.Body, maxEnrollBytes))
	if err != nil {
		return "", err
	}
	switch {
	case res.StatusCode == http.StatusOK:
	case res.StatusCode == http.StatusTooManyRequests, res.StatusCode == http.StatusRequestTimeout, res.StatusCode >= 500:
		return "", fmt.Errorf("install code: status %d", res.StatusCode)
	default:
		return "", fmt.Errorf("%w: status %d", ErrCodeRejected, res.StatusCode)
	}
	var out struct {
		APIToken string `json:"apiToken"`
	}
	if err := json.Unmarshal(data, &out); err != nil || !apiTokenRE.MatchString(out.APIToken) {
		return "", errors.New("install code: unexpected answer")
	}
	return out.APIToken, nil
}

// Enroll returns the sensor token for code. A token saved for the same code is
// reused. A new code is redeemed and the token saved to path. Network errors
// and 429/5xx are retried; wait is called before each retry. When the portal
// rejects the code, a token saved earlier on the volume is kept in use.
func (c *Client) Enroll(code, path string, wait func(time.Duration)) (string, error) {
	saved, loadErr := loadEnrollment(path)
	if loadErr == nil && saved.CodeHash == hashCode(code) {
		return saved.Token, nil
	}
	delays := []time.Duration{5 * time.Second, 10 * time.Second, 30 * time.Second, time.Minute}
	for i := 0; ; i++ {
		token, err := c.RedeemCode(code)
		if err == nil {
			data, merr := json.Marshal(enrollment{CodeHash: hashCode(code), Token: token})
			if merr == nil {
				merr = writeFileAtomic(path, data, 0o600)
			}
			if merr != nil {
				Logf("cannot save the sensor token: %v — a recreated container will need a new code", merr)
			}
			return token, nil
		}
		if errors.Is(err, ErrCodeRejected) {
			if loadErr == nil {
				Logf("%v — keeping the token already saved on this volume", err)
				return saved.Token, nil
			}
			return "", err
		}
		d := delays[min(i, len(delays)-1)]
		Logf("%v — retry in %s", err, d)
		wait(d)
	}
}
