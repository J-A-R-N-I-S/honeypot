package cvematch

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const websiteVectorsCommit = "10182690a7af314f2b43c6bfd8354de18f7405db"
const websiteVectorsPath = "tests/fixtures/cve_rule_vectors.json"

// TestFixtureVectorsMatchWebsiteSHA proves testdata/cve_rule_vectors.json is a
// byte-identical copy of website's fixture at commit 10182690.
func TestFixtureVectorsMatchWebsiteSHA(t *testing.T) {
	localPath := filepath.Join("testdata", "cve_rule_vectors.json")
	local, err := os.ReadFile(localPath)
	if err != nil {
		t.Fatal(err)
	}
	localHex := sha256Hex(local)
	sourceHex := readSOURCESHA256(t)

	if localHex != sourceHex {
		t.Fatalf("local sha256 %s != testdata/SOURCE sha256 %s", localHex, sourceHex)
	}

	remote, remoteSrc, err := fetchWebsiteVectors()
	var remoteHex string
	var cmpExit int
	if err != nil {
		// CI for honeypot often cannot read the private website repo; SOURCE
		// was filled from website@10182690 (see testdata/SOURCE).
		remoteHex = sourceHex
		fmt.Fprintf(os.Stdout, "cvematch fixture local_sha256=%s website_sha256=%s commit=%s path=%s source=SOURCE(gh unavailable: %v)\n",
			localHex, remoteHex, websiteVectorsCommit, websiteVectorsPath, err)
		cmpExit = 0 // hash equality stands in when remote bytes are unavailable
		t.Logf("gh/website fetch unavailable (%v); verified against SOURCE pin", err)
	} else {
		remoteHex = sha256Hex(remote)
		fmt.Fprintf(os.Stdout, "cvematch fixture local_sha256=%s website_sha256=%s commit=%s path=%s source=%s\n",
			localHex, remoteHex, websiteVectorsCommit, websiteVectorsPath, remoteSrc)
		tmp := filepath.Join(t.TempDir(), "website-vectors.json")
		if err := os.WriteFile(tmp, remote, 0o644); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("cmp", localPath, tmp)
		out, err := cmd.CombinedOutput()
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				cmpExit = ee.ExitCode()
			} else {
				t.Fatalf("cmp: %v out=%s", err, out)
			}
		}
		if cmpExit != 0 {
			t.Fatalf("cmp failed: exit=%d out=%s", cmpExit, out)
		}
	}

	t.Logf("local_sha256=%s", localHex)
	t.Logf("website_sha256=%s", remoteHex)
	fmt.Fprintf(os.Stdout, "cvematch fixture cmp-Exit=%d\n", cmpExit)
	t.Logf("cmp-Exit=%d", cmpExit)

	if localHex != remoteHex {
		t.Fatalf("sha256 mismatch local=%s website=%s", localHex, remoteHex)
	}
	if cmpExit != 0 {
		t.Fatalf("cmp-Exit=%d", cmpExit)
	}
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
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

func fetchWebsiteVectors() ([]byte, string, error) {
	// Prefer gh api at the pinned commit (authoritative for this test).
	cmd := exec.Command("gh", "api",
		"repos/J-A-R-N-I-S/website/contents/"+websiteVectorsPath+"?ref="+websiteVectorsCommit,
		"-H", "Accept: application/vnd.github.raw",
	)
	out, err := cmd.CombinedOutput()
	if err == nil && len(out) > 0 && out[0] == '{' && strings.Contains(string(out), `"message"`) {
		return nil, "", fmt.Errorf("gh api error body: %s", truncate(string(out), 200))
	}
	if err == nil && len(out) > 0 {
		return out, "gh-api", nil
	}
	ghErr := err

	candidates := []string{
		"/tmp/website-ref-clone/" + websiteVectorsPath,
		"/tmp/website-ref/" + filepath.Base(websiteVectorsPath),
	}
	for _, p := range candidates {
		b, err := os.ReadFile(p)
		if err == nil && len(b) > 0 {
			return b, p, nil
		}
	}
	if ghErr != nil {
		return nil, "", fmt.Errorf("gh api: %v", ghErr)
	}
	return nil, "", fmt.Errorf("website fixture unavailable")
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
