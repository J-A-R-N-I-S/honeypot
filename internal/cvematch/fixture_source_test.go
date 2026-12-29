package cvematch

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestFixtureVectorsSHA256 matches testdata/SOURCE pins the copy's digest.
// Network fetches and website comparison are not part of go test.
func TestFixtureVectorsSHA256(t *testing.T) {
	local, err := os.ReadFile(filepath.Join("testdata", "cve_rule_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(local)
	localHex := hex.EncodeToString(sum[:])
	want := readSOURCESHA256(t)
	if localHex != want {
		t.Fatalf("sha256(testdata/cve_rule_vectors.json)=%s want testdata/SOURCE %s", localHex, want)
	}
}

func readSOURCESHA256(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "SOURCE"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "sha256:") {
			return strings.TrimSpace(strings.TrimPrefix(line, "sha256:"))
		}
	}
	t.Fatal("sha256: missing in testdata/SOURCE")
	return ""
}
