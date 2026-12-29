package rulepack

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"

	"github.com/j-a-r-n-i-s/honeypot/internal/cvematch"
)

// VerifyResult is a successfully verified and compiled pack ready to activate.
type VerifyResult struct {
	Body    []byte
	Pack    *cvematch.Pack
	Matcher *cvematch.Matcher
	Version int
	KeyID   string
	SigB64  string
}

// Verify checks signature, key_id, header/pack version agreement, size limits,
// and compiles the pack. keys may be nil to use EmbeddedKeys (production).
// headerVersion is X-Jarnis-Rules-Version; sigB64 is X-Jarnis-Rules-Signature
// (standard base64 of the 64-byte Ed25519 signature); keyID is
// X-Jarnis-Rules-Key-Id. Errors never include the pack body.
func Verify(body []byte, sigB64, keyID, headerVersion string, keys TrustedKeys) (*VerifyResult, error) {
	if len(body) == 0 {
		return nil, fmt.Errorf("rulepack: empty body")
	}
	if len(body) > cvematch.MaxPackBytes {
		return nil, fmt.Errorf("rulepack: body larger than %d bytes", cvematch.MaxPackBytes)
	}
	if keys == nil {
		var err error
		keys, err = EmbeddedKeys()
		if err != nil {
			return nil, err
		}
	}
	pub, ok := keys[keyID]
	if !ok {
		return nil, fmt.Errorf("rulepack: unknown key_id %q", keyID)
	}
	// Header key_id must identify the verifying key (recompute from raw bytes).
	if got := KeyID(pub); got != keyID {
		return nil, fmt.Errorf("rulepack: key_id header %q does not match key %q", keyID, got)
	}
	sig, err := base64.StdEncoding.DecodeString(sigB64)
	if err != nil {
		return nil, fmt.Errorf("rulepack: signature base64: %w", err)
	}
	if len(sig) != ed25519.SignatureSize {
		return nil, fmt.Errorf("rulepack: signature must be %d bytes", ed25519.SignatureSize)
	}
	if !ed25519.Verify(pub, body, sig) {
		return nil, fmt.Errorf("rulepack: signature verification failed")
	}
	pack, err := cvematch.ParsePack(body)
	if err != nil {
		return nil, fmt.Errorf("rulepack: parse: %w", err)
	}
	if pack.PackVersion <= 0 {
		return nil, fmt.Errorf("rulepack: invalid pack_version")
	}
	if len(pack.Rules) > cvematch.MaxRules {
		return nil, fmt.Errorf("rulepack: more than %d rules", cvematch.MaxRules)
	}
	// pack_version in signed content must match the reported header version.
	wantHdr := strconv.Itoa(pack.PackVersion)
	if headerVersion != wantHdr {
		return nil, fmt.Errorf("rulepack: pack_version %d != header version %q", pack.PackVersion, headerVersion)
	}
	m, err := cvematch.NewStrict(pack)
	if err != nil {
		return nil, fmt.Errorf("rulepack: compile: %w", err)
	}
	return &VerifyResult{
		Body:    append([]byte(nil), body...),
		Pack:    pack,
		Matcher: m,
		Version: pack.PackVersion,
		KeyID:   keyID,
		SigB64:  sigB64,
	}, nil
}

// PeekPackVersion reads pack_version without full verification (tests only).
func PeekPackVersion(body []byte) (int, error) {
	var p struct {
		PackVersion int `json:"pack_version"`
	}
	if err := json.Unmarshal(body, &p); err != nil {
		return 0, err
	}
	return p.PackVersion, nil
}
