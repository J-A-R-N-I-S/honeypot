// Package scripts: GHCR allowlist / default / Hub→GHCR migrate (issue #60).
package scripts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	ghcrLatest = "ghcr.io/j-a-r-n-i-s/honeypot:latest"
	ghcrDigest = "ghcr.io/j-a-r-n-i-s/honeypot@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	hubLatest  = "jarnis/honeypot:latest"
)

// T1: GHCR tag and digest are accepted as IMAGE (main rejects *ghcr.io*).
func TestGHCRImageTagAndDigestAccepted(t *testing.T) {
	for _, image := range []string{ghcrLatest, ghcrDigest} {
		image := image
		t.Run(image, func(t *testing.T) {
			h := newStubHost(t)
			h.addContainer("c1", "jarnis-honeypot", "sha256:new", true)
			code, out := h.run(
				"IMAGE="+image,
				"STUB_IMAGE="+image,
			)
			if code != 0 {
				t.Fatalf("GHCR IMAGE must be accepted; code=%d\n%s", code, out)
			}
			if strings.Contains(out, "IMAGE must be") || strings.Contains(out, "not Docker Hub") {
				t.Fatalf("rejection message for allowed GHCR image:\n%s", out)
			}
			if !strings.Contains(out, "up to date jarnis-honeypot") {
				t.Fatalf("expected up-to-date path; code=%d\n%s", code, out)
			}
			calls := h.calls()
			if !strings.Contains(calls, "pull "+image) {
				t.Fatalf("expected pull of %s; calls:\n%s", image, calls)
			}
		})
	}
}

// T2: without IMAGE, default is ghcr.io/j-a-r-n-i-s/honeypot:latest.
func TestDefaultImageIsGHCRLatest(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("c1", "jarnis-honeypot", "sha256:new", true)
	code, out := h.run("STUB_IMAGE=" + ghcrLatest)
	if code != 0 {
		t.Fatalf("code=%d\n%s", code, out)
	}
	calls := h.calls()
	if !strings.Contains(calls, "pull "+ghcrLatest) {
		t.Fatalf("default IMAGE must pull %s; calls:\n%s\nout:\n%s", ghcrLatest, calls, out)
	}
	if strings.Contains(calls, "pull "+hubLatest) {
		t.Fatalf("default must not pull Hub image; calls:\n%s", calls)
	}
}

// T3: a running Hub inventory container (Config.Image=jarnis/honeypot, no
// com.jarnis.honeypot label) is recognized and recreated onto the GHCR image;
// state volume and host-key mount stay identical in docker create.
func TestHubInventoryContainerMigratesToGHCR(t *testing.T) {
	h := newStubHost(t)
	// Recognition via Config.Image only (no honeypot label).
	h.addContainerLabels("old1", "jarnis-honeypot", "sha256:old", true, "")
	h.setFile("old1", "config_image", hubLatest+"\n")
	h.setFile("old1", "mounts", "volume|jarnis-honeypot-state|/var/lib/jarnis-honeypot|true\nbind|/etc/jarnis/host.key|/etc/jarnis/host.key|false\n")

	code, out := h.run(
		"IMAGE="+ghcrLatest,
		"STUB_IMAGE="+ghcrLatest,
	)
	if code != 0 || !strings.Contains(out, "recreated jarnis-honeypot") {
		t.Fatalf("Hub inventory must migrate to GHCR; code=%d\n%s", code, out)
	}
	ids := h.containerIDs()
	if len(ids) != 1 || ids[0] == "old1" {
		t.Fatalf("containers after migrate: %v\n%s", ids, out)
	}
	args := h.soleCreateArgs()
	if !strings.Contains(args, ghcrLatest) {
		t.Fatalf("create must use GHCR image; args:\n%s", args)
	}
	if strings.Contains(args, hubLatest) {
		t.Fatalf("create must not keep Hub image name; args:\n%s", args)
	}
	if !strings.Contains(args, "-v\njarnis-honeypot-state:/var/lib/jarnis-honeypot\n") {
		t.Fatalf("state volume mount missing from create:\n%s", args)
	}
	if !strings.Contains(args, "-v\n/etc/jarnis/host.key:/etc/jarnis/host.key:ro\n") {
		t.Fatalf("host-key bind mount missing from create:\n%s", args)
	}
	calls := h.calls()
	if !strings.Contains(calls, "pull "+ghcrLatest) {
		t.Fatalf("migrate must pull GHCR; calls:\n%s", calls)
	}
}

// T4: foreign images stay rejected (exact repository match, no substring).
func TestForeignImagesRejected(t *testing.T) {
	foreign := []string{
		"ghcr.io/evil/honeypot:latest",
		"evil/honeypot:latest",
		"docker.io/jarnis/honeypot-fake:latest",
		"ghcr.io/j-a-r-n-i-s/honeypot-evil:latest",
	}
	for _, image := range foreign {
		image := image
		t.Run(image, func(t *testing.T) {
			h := newStubHost(t)
			h.addContainer("c1", "jarnis-honeypot", "sha256:new", true)
			code, out := h.run(
				"IMAGE="+image,
				"STUB_IMAGE="+image,
			)
			if code == 0 {
				t.Fatalf("foreign IMAGE must be rejected; got exit 0\n%s", out)
			}
			if !strings.Contains(out, "IMAGE") {
				t.Fatalf("rejection must mention IMAGE:\n%s", out)
			}
			calls := h.calls()
			if strings.Contains(calls, "pull ") {
				t.Fatalf("rejected IMAGE must not pull; calls:\n%s\nout:\n%s", calls, out)
			}
			if _, err := os.Stat(filepath.Join(h.state, "c", "c1")); err != nil {
				t.Fatalf("container must be left untouched: %v", err)
			}
			if h.field("c1", "image") != "sha256:new" || h.field("c1", "running") != "true" {
				t.Fatalf("container mutated under rejected IMAGE")
			}
		})
	}
}
