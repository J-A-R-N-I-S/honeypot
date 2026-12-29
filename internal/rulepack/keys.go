package rulepack

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"

	_ "embed"
)

// Production Ed25519 public keys from website config/rule-signing (PEM SPKI),
// byte-equal to website main. Private keys never ship in this repo.

//go:embed keys/active.pub
var activePubPEM []byte

//go:embed keys/reserve.pub
var reservePubPEM []byte

// Expected key_ids (first 16 hex of SHA-256 over the 32 raw public key bytes).
const (
	ActiveKeyID  = "507190c068c8c212"
	ReserveKeyID = "1acb5afb3dd3c9aa"
)

// KeyID returns the first 16 hex characters of SHA-256 over the 32-byte
// Ed25519 public key (same as website jarnis_cve_rule_pack_key_id_from_raw).
func KeyID(pub ed25519.PublicKey) string {
	if len(pub) != ed25519.PublicKeySize {
		return ""
	}
	sum := sha256.Sum256(pub)
	return hex.EncodeToString(sum[:8])
}

// ParseSPKIPublicKey parses a PEM-encoded SubjectPublicKeyInfo Ed25519 key.
func ParseSPKIPublicKey(pemBytes []byte) (ed25519.PublicKey, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, fmt.Errorf("rulepack: no PEM block")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("rulepack: parse SPKI: %w", err)
	}
	ed, ok := pub.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("rulepack: not an Ed25519 public key")
	}
	if len(ed) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("rulepack: bad Ed25519 length %d", len(ed))
	}
	return ed, nil
}

// TrustedKeys maps key_id → Ed25519 public key.
type TrustedKeys map[string]ed25519.PublicKey

// EmbeddedKeys returns the two production verification keys (active + reserve).
func EmbeddedKeys() (TrustedKeys, error) {
	out := make(TrustedKeys, 2)
	for _, pemBytes := range [][]byte{activePubPEM, reservePubPEM} {
		pub, err := ParseSPKIPublicKey(pemBytes)
		if err != nil {
			return nil, err
		}
		id := KeyID(pub)
		if id == "" {
			return nil, fmt.Errorf("rulepack: empty key id")
		}
		if _, dup := out[id]; dup {
			return nil, fmt.Errorf("rulepack: duplicate key id %s", id)
		}
		out[id] = pub
	}
	if len(out) != 2 {
		return nil, fmt.Errorf("rulepack: expected 2 keys, got %d", len(out))
	}
	return out, nil
}

// ActivePubPEM returns a copy of the embedded active.pub PEM bytes.
func ActivePubPEM() []byte { return append([]byte(nil), activePubPEM...) }

// ReservePubPEM returns a copy of the embedded reserve.pub PEM bytes.
func ReservePubPEM() []byte { return append([]byte(nil), reservePubPEM...) }
