package scripts

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// Obviously fake. Long enough for the installer's full-token check (hpt_ and
// at least 40 characters, same floor as the portal's full-token check).
const (
	installTokenA = "hpt_TEST0123456789abcdef0123456789abcdef"
	installTokenB = "hpt_TESTOTHER0123456789abcdef0123456789ab"
	// Backend issues hpi_ plus 32 lowercase hex. The script's local check is
	// the wider ^hpi_[A-Za-z0-9_-]{16,128}$, which this value satisfies.
	installCode = "hpi_0123456789abcdef0123456789abcdef"
)

const installDefaultPorts = "9022:22 9023:23 9080:8080 9443:8443 9025:25 9587:587 9465:465 9143:143 9993:993 9110:110 9995:995"

const installChangedPorts = "2222:22,2323:23,8080:8080,9443:8443,9025:25,9587:587,9465:465,9143:143,9993:993,9110:110,9995:995"

const installPort22 = "22:22,9023:23,9080:8080,9443:8443,9025:25,9587:587,9465:465,9143:143,9993:993,9110:110,9995:995"

func init() {
	if len(installTokenA) < 40 || !strings.HasPrefix(installTokenA, "hpt_") {
		panic("installTokenA fixture")
	}
	if len(installTokenB) < 40 || !strings.HasPrefix(installTokenB, "hpt_") {
		panic("installTokenB fixture")
	}
	if !regexp.MustCompile(`^hpi_[0-9a-f]{32}$`).MatchString(installCode) {
		panic("installCode fixture")
	}
}

type installHost struct {
	t        *testing.T
	state    string
	bin      string
	envFile  string
	script   string
	docker   bool
	realCurl string
}

func newInstallHost(t *testing.T) *installHost {
	t.Helper()
	return newInstallHostOpt(t, true)
}

// hostTools are the external programs the installer and the docker stub call
// by name. docker is not in this list: the stub is linked on its own, and a
// test that omits it must not see the runner's /usr/bin/docker either.
var hostTools = []string{
	"awk", "cat", "chmod", "cp", "dirname", "grep", "mkdir", "mktemp", "mv", "rm", "sed", "sleep", "sort", "tr",
}

func linkHostTools(t *testing.T, bin string) {
	t.Helper()
	for _, name := range hostTools {
		if name == "docker" {
			t.Fatal("refusing to link docker into the hermetic PATH")
		}
		src, err := exec.LookPath(name)
		if err != nil {
			t.Fatalf("host tool %s: %v", name, err)
		}
		if !filepath.IsAbs(src) {
			src, err = filepath.Abs(src)
			if err != nil {
				t.Fatal(err)
			}
		}
		if err := os.Symlink(src, filepath.Join(bin, name)); err != nil {
			t.Fatal(err)
		}
	}
}

func newInstallHostOpt(t *testing.T, withDocker bool) *installHost {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}
	dir := t.TempDir()
	realCurl, err := exec.LookPath("curl")
	if err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(realCurl) {
		realCurl, err = filepath.Abs(realCurl)
		if err != nil {
			t.Fatal(err)
		}
	}
	h := &installHost{
		t:        t,
		state:    filepath.Join(dir, "state"),
		bin:      filepath.Join(dir, "bin"),
		envFile:  filepath.Join(dir, "root", "jarnis-honeypot.env"),
		docker:   withDocker,
		realCurl: realCurl,
	}
	for _, d := range []string{h.state, h.bin, filepath.Dir(h.envFile)} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	script, err := filepath.Abs("jarnis-honeypot-install.sh")
	if err != nil {
		t.Fatal(err)
	}
	h.script = script
	linkHostTools(t, h.bin)
	if withDocker {
		stub, err := filepath.Abs("testdata/docker-install-stub.sh")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(stub, filepath.Join(h.bin, "docker")); err != nil {
			t.Fatal(err)
		}
	}
	writeExe(t, h.bin, "id", "#!/bin/sh\nprintf '%s\\n' \"${STUB_UID:-0}\"\n")
	writeExe(t, h.bin, "uname", "#!/bin/sh\ncase \"${1:-}\" in\n  -s) printf '%s\\n' \"${STUB_OS:-Linux}\" ;;\n  -m) printf '%s\\n' \"${STUB_ARCH:-x86_64}\" ;;\n  *) printf '%s\\n' \"${STUB_OS:-Linux}\" ;;\nesac\n")
	writeExe(t, h.bin, "ss", "#!/bin/sh\nIFS=', '\nfor p in ${STUB_BUSY_PORTS:-}; do\n  [ -n \"$p\" ] || continue\n  printf 'LISTEN 0 128 0.0.0.0:%s 0.0.0.0:*\\n' \"$p\"\ndone\nexit 0\n")
	curlStub, err := filepath.Abs("testdata/curl-install-stub.sh")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(curlStub, filepath.Join(h.bin, "curl")); err != nil {
		t.Fatal(err)
	}
	writeExe(t, h.bin, "stty", "#!/bin/sh\nif [ \"${STUB_STTY_FAIL:-0}\" = 1 ]; then\n  printf '%s\\n' 'stty: failed' >&2\n  exit 1\nfi\nexit 0\n")
	writeExe(t, h.bin, "systemctl", "#!/bin/sh\nprintf '%s\\n' \"systemctl $*\" >> \"${STUB_STATE:?}/host-admin.log\"\nexit 99\n")
	writeExe(t, h.bin, "sshd", "#!/bin/sh\nprintf '%s\\n' \"sshd $*\" >> \"${STUB_STATE:?}/host-admin.log\"\nexit 99\n")
	h.assertHermeticDocker()
	return h
}

func writeExe(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
}

func (h *installHost) calls() string {
	h.t.Helper()
	b, err := os.ReadFile(filepath.Join(h.state, "calls.log"))
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		h.t.Fatal(err)
	}
	return string(b)
}

func (h *installHost) resetCalls() {
	h.t.Helper()
	if err := os.Remove(filepath.Join(h.state, "calls.log")); err != nil && !os.IsNotExist(err) {
		h.t.Fatal(err)
	}
}

func (h *installHost) invocations() [][]string {
	h.t.Helper()
	var out [][]string
	var cur []string
	for _, line := range strings.Split(h.calls(), "\n") {
		if line == "---" {
			if len(cur) > 0 {
				out = append(out, cur)
			}
			cur = nil
			continue
		}
		if line == "" {
			continue
		}
		cur = append(cur, line)
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

func (h *installHost) curlLog() string {
	h.t.Helper()
	b, err := os.ReadFile(filepath.Join(h.state, "curl.log"))
	if err != nil {
		if os.IsNotExist(err) {
			return ""
		}
		h.t.Fatal(err)
	}
	return string(b)
}

func (h *installHost) assertNoLeak(token, stdout, stderr string) {
	h.t.Helper()
	h.assertSecretsHidden(stdout, stderr, token)
}

func (h *installHost) assertSecretsHidden(stdout, stderr string, secrets ...string) {
	h.t.Helper()
	calls := h.calls()
	curl := h.curlLog()
	leaked := false
	for _, secret := range secrets {
		if secret == "" {
			continue
		}
		if strings.Contains(stdout, secret) || strings.Contains(stderr, secret) || strings.Contains(calls, secret) || strings.Contains(curl, secret) {
			leaked = true
		}
	}
	blob := stdout + stderr + calls + curl
	if strings.Contains(blob, "HONEYPOT_TOKEN=") {
		leaked = true
	}
	if _, err := os.Stat(filepath.Join(h.state, "token-in-environ")); err == nil {
		leaked = true
	}
	if leaked {
		h.t.Fatalf("FAIL: code or token appeared in stdout, stderr, docker arguments, curl arguments, or the docker process environment (stdout %d bytes, stderr %d bytes, calls %d bytes, curl %d bytes)", len(stdout), len(stderr), len(calls), len(curl))
	}
}

func (h *installHost) run(shell, token, tty string, args, extra []string, setsid bool) (int, string, string) {
	h.t.Helper()
	if shell == "" {
		shell = "sh"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmdArgs := append([]string{h.script}, args...)
	cmd := exec.CommandContext(ctx, shell, cmdArgs...)
	cmd.Stdin = strings.NewReader("")
	// PATH is only the temp directory. /usr/bin and /bin are omitted so a
	// runner's docker cannot be executed. Host tools are symlinks in h.bin.
	if strings.Contains(h.bin, string(os.PathListSeparator)) {
		h.t.Fatalf("FAIL: installer PATH must be a single directory, got %s", h.bin)
	}
	h.assertHermeticDocker()
	env := []string{
		"PATH=" + h.bin,
		"STUB_STATE=" + h.state,
		"ENV_FILE=" + h.envFile,
		"CONNECT_TIMEOUT=1",
		"HOME=" + h.state,
		"TMPDIR=" + h.state,
		"STUB_REAL_CURL=" + h.realCurl,
	}
	hasLang := false
	for _, e := range extra {
		if strings.HasPrefix(e, "LANG=") || strings.HasPrefix(e, "LC_ALL=") {
			hasLang = true
		}
	}
	if !hasLang {
		env = append(env, "LANG=C")
	}
	if token != "" {
		env = append(env, "HONEYPOT_TOKEN="+token)
	}
	if tty != "" {
		path := filepath.Join(h.state, "tty")
		if err := os.WriteFile(path, []byte(tty), 0o600); err != nil {
			h.t.Fatal(err)
		}
		env = append(env, "JARNIS_TTY="+path)
	}
	env = append(env, extra...)
	cmd.Env = env
	if setsid {
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	out := stdout.String()
	errOut := stderr.String()
	secrets := []string{token}
	for _, a := range args {
		if strings.Contains(a, "hpi_") || strings.Contains(a, "hpt_") {
			secrets = append(secrets, a)
		}
	}
	h.assertSecretsHidden(out, errOut, secrets...)
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		h.t.Fatalf("installer timed out (stdout %d bytes, stderr %d bytes)", len(out), len(errOut))
	}
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		h.t.Fatal(err)
	}
	return code, out, errOut
}

// assertHermeticDocker fails when this PATH can see any docker other than
// the install stub. With the stub omitted, command -v docker must be empty,
// including when /usr/bin/docker or /usr/local/bin/docker exists on the host.
func (h *installHost) assertHermeticDocker() {
	h.t.Helper()
	cmd := exec.Command("sh", "-c", "command -v docker || true")
	cmd.Env = []string{"PATH=" + h.bin, "LC_ALL=C"}
	out, err := cmd.Output()
	if err != nil {
		h.t.Fatal(err)
	}
	got := strings.TrimSpace(string(out))
	if !h.docker {
		if got != "" {
			h.t.Fatalf("FAIL: command -v docker is %q; the hermetic PATH must not contain docker", got)
		}
		return
	}
	want := filepath.Join(h.bin, "docker")
	if got != want {
		h.t.Fatalf("FAIL: command -v docker is %q, want the install stub %s", got, want)
	}
	resolved, err := filepath.EvalSymlinks(want)
	if err != nil {
		h.t.Fatal(err)
	}
	stub, err := filepath.Abs("testdata/docker-install-stub.sh")
	if err != nil {
		h.t.Fatal(err)
	}
	stubResolved, err := filepath.EvalSymlinks(stub)
	if err != nil {
		h.t.Fatal(err)
	}
	if resolved != stubResolved {
		h.t.Fatalf("FAIL: docker on PATH resolves to %s, not the install stub (no pull, no run of a host docker)", resolved)
	}
}

func oneLine(t *testing.T, stdout, prefix string) string {
	t.Helper()
	s := strings.TrimSuffix(stdout, "\n")
	if s == "" || strings.Contains(s, "\n") || !strings.HasPrefix(s, prefix) {
		t.Fatalf("stdout=%q, want one %s line", stdout, prefix)
	}
	return s
}

func (h *installHost) runArgs(inv0 string) [][]string {
	h.t.Helper()
	var out [][]string
	for _, inv := range h.invocations() {
		if len(inv) > 0 && inv[0] == inv0 {
			out = append(out, inv)
		}
	}
	return out
}

func (h *installHost) assertHardenedRun(token string) {
	h.t.Helper()
	runs := h.runArgs("run")
	if len(runs) != 1 {
		h.t.Fatalf("docker run count=%d", len(runs))
	}
	inv := runs[0]
	need := []string{
		"--name", "jarnis-honeypot",
		"--restart", "unless-stopped",
		"--memory", "64m",
		"--cpus", "0.25",
		"--pids-limit", "64",
		"--read-only",
		"--cap-drop", "ALL",
		"--security-opt", "no-new-privileges:true",
		"--tmpfs", "/tmp:size=8m,mode=1777",
		"--label", "com.jarnis.honeypot=1",
		"-v", "jarnis-honeypot-state:/var/lib/jarnis-honeypot",
		"--env-file", h.envFile,
		"jarnis/honeypot:latest",
	}
	for i := 0; i < len(need); i++ {
		found := false
		for _, a := range inv {
			if a == need[i] {
				found = true
				break
			}
		}
		if !found {
			h.t.Fatalf("FAIL: docker run missing %q", need[i])
		}
		if i+1 < len(need) && (need[i] == "--label" || need[i] == "--env-file" || need[i] == "-v" || need[i] == "--name") {
			ok := false
			for j, a := range inv {
				if a == need[i] && j+1 < len(inv) && inv[j+1] == need[i+1] {
					ok = true
				}
			}
			if !ok {
				h.t.Fatalf("FAIL: docker run missing %s %s", need[i], need[i+1])
			}
		}
	}
	for _, a := range inv {
		if a == "-e" || strings.HasPrefix(a, "--env") && a != "--env-file" {
			h.t.Fatalf("FAIL: unexpected env argument %q", a)
		}
		if token != "" && strings.Contains(a, token) {
			h.t.Fatal("FAIL: token in docker arguments")
		}
	}
	if h.runArgs("volume") != nil {
		h.t.Fatal("docker volume was invoked")
	}
}

func (h *installHost) published() map[string]bool {
	h.t.Helper()
	got := map[string]bool{}
	for _, inv := range h.runArgs("run") {
		for i := 0; i < len(inv)-1; i++ {
			if inv[i] == "-p" {
				got[inv[i+1]] = true
			}
		}
	}
	return got
}

func assertEnvFile(t *testing.T, path, token string) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("FAIL: env file mode %o, want 600", fi.Mode().Perm())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "HONEYPOT_TOKEN="+token+"\n" {
		t.Fatal("FAIL: env file contents")
	}
}

func assertScriptGuards(t *testing.T, path string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !regexp.MustCompile(`(?m)^[ \t]*umask 077$`).Match(b) {
		t.Fatal("FAIL: umask 077 missing")
	}
	if !regexp.MustCompile(`(?m)^[ \t]*chmod 600 `).Match(b) {
		t.Fatal("FAIL: chmod 600 missing")
	}
	if regexp.MustCompile(`volume[[:space:]]+rm`).Match(b) {
		t.Fatal("script contains volume rm")
	}
	for _, bad := range []string{"ufw", "iptables", "firewall-cmd", "setenforce", "systemctl", "/etc/ssh"} {
		if strings.Contains(string(b), bad) {
			t.Fatalf("script contains %s", bad)
		}
	}
}

func (h *installHost) assertNoHostAdmin() {
	h.t.Helper()
	b, err := os.ReadFile(filepath.Join(h.state, "host-admin.log"))
	if err != nil {
		if os.IsNotExist(err) {
			return
		}
		h.t.Fatal(err)
	}
	h.t.Fatalf("FAIL: sshd or systemctl was invoked: %s", b)
}

const installVPSPorts = "22:22 23:23 80:8080 9443:8443 9025:25 9587:587 9465:465 9143:143 9993:993 9110:110 9995:995"

func (h *installHost) assertVPSPorts() {
	h.t.Helper()
	got := h.published()
	for _, p := range strings.Fields(installVPSPorts) {
		if !got[p] {
			h.t.Fatalf("FAIL: --vps did not select ports 22/23/80 (missing %s in %v)", p, got)
		}
	}
	for _, p := range []string{"9022:22", "9023:23", "9080:8080"} {
		if got[p] {
			h.t.Fatalf("FAIL: --vps stayed on the standard ports (%s in %v)", p, got)
		}
	}
}

func TestInstallDefaultPortsConfirmed(t *testing.T) {
	shells := []string{"sh"}
	if _, err := exec.LookPath("bash"); err == nil {
		shells = append(shells, "bash")
	}
	for _, shell := range shells {
		t.Run(shell, func(t *testing.T) {
			h := newInstallHost(t)
			code, stdout, stderr := h.run(shell, installTokenA, "j\n", []string{"--lang", "de"}, nil, false)
			if code != 0 {
				t.Fatalf("code=%d\nstdout=%s\nstderr=%s", code, stdout, stderr)
			}
			line := oneLine(t, stdout, "Erfolg:")
			if !strings.Contains(line, "9022") || !strings.Contains(line, "9995") {
				t.Fatalf("success line missing ports: %s", line)
			}
			if strings.Contains(stderr, "Passen diese Ports") || strings.Contains(stderr, "Are these ports correct") {
				t.Fatalf("FAIL: port question was asked without --ports or --vps: %s", stderr)
			}
			got := h.published()
			for _, p := range strings.Fields(installDefaultPorts) {
				if !got[p] {
					t.Fatalf("missing -p %s in %v", p, got)
				}
			}
			if got["22:22"] || got["2222:22"] {
				t.Fatalf("unexpected ports %v", got)
			}
			h.assertHardenedRun(installTokenA)
			assertEnvFile(t, h.envFile, installTokenA)
			assertScriptGuards(t, h.script)
			if _, err := os.Stat(filepath.Join(h.state, "v", "jarnis-honeypot-state")); err != nil {
				t.Fatal("state volume was not created")
			}
		})
	}
}

func TestInstallPortsChanged(t *testing.T) {
	h := newInstallHost(t)
	code, stdout, stderr := h.run("sh", installTokenA, "", []string{"--lang", "de", "--ports", installChangedPorts}, nil, false)
	if code != 0 {
		t.Fatalf("code=%d\nstdout=%s\nstderr=%s", code, stdout, stderr)
	}
	oneLine(t, stdout, "Erfolg:")
	got := h.published()
	if !got["2222:22"] || !got["2323:23"] || !got["8080:8080"] {
		t.Fatalf("ports %v", got)
	}
	if got["9022:22"] || got["9023:23"] {
		t.Fatalf("default host ports still published: %v", got)
	}
	if strings.Contains(stderr, "Passen diese Ports") || strings.Contains(stderr, "Are these ports correct") {
		t.Fatalf("FAIL: --ports still asked the port question: %s", stderr)
	}
}

func TestInstallBusyPortIncluding22(t *testing.T) {
	t.Run("port22", func(t *testing.T) {
		h := newInstallHost(t)
		code, stdout, _ := h.run("sh", installTokenA, "", []string{"--yes", "--lang", "de", "--ports", installPort22}, []string{"STUB_BUSY_PORTS=22"}, false)
		if code == 0 {
			t.Fatalf("busy port 22 must not succeed: %s", stdout)
		}
		line := oneLine(t, stdout, "Fehler:")
		if !strings.Contains(line, "22") || !strings.Contains(line, "sshd") {
			t.Fatalf("line=%s", line)
		}
		if h.runArgs("run") != nil || h.runArgs("pull") != nil {
			t.Fatal("container was started despite a busy port")
		}
	})
	t.Run("port9022", func(t *testing.T) {
		h := newInstallHost(t)
		code, stdout, _ := h.run("sh", installTokenA, "", []string{"--yes", "--lang", "de"}, []string{"STUB_BUSY_PORTS=9022"}, false)
		if code == 0 {
			t.Fatalf("busy port 9022 must not succeed: %s", stdout)
		}
		line := oneLine(t, stdout, "Fehler:")
		if !strings.Contains(line, "9022") {
			t.Fatalf("line=%s", line)
		}
		if strings.Contains(line, " 22") || strings.Contains(line, ": 22") {
			t.Fatalf("false positive on port 22: %s", line)
		}
		if h.runArgs("run") != nil {
			t.Fatal("container was started despite a busy port")
		}
	})
}

func TestInstallInvalidTokenFormat(t *testing.T) {
	bad := []string{"hpt_short", "hpt_TEST0123456789abcdef", "not_a_token_0123456789abcdef0123456789abcd"}
	for _, token := range bad {
		t.Run(token, func(t *testing.T) {
			h := newInstallHost(t)
			code, stdout, _ := h.run("sh", token, "", []string{"--yes", "--lang", "de"}, nil, false)
			h.assertNoLeak(token, stdout, "")
			if code == 0 {
				t.Fatalf("invalid token succeeded: %s", stdout)
			}
			line := oneLine(t, stdout, "Fehler:")
			if !strings.Contains(line, "Format") {
				t.Fatalf("line=%s", line)
			}
			if h.runArgs("run") != nil {
				t.Fatal("container started")
			}
			if _, err := os.Stat(h.envFile); !os.IsNotExist(err) {
				t.Fatal("env file written for an invalid token")
			}
		})
	}
}

func TestInstallRejectedToken(t *testing.T) {
	h := newInstallHost(t)
	code, stdout, _ := h.run("sh", installTokenA, "", []string{"--yes", "--lang", "de"}, []string{"STUB_AUTH=reject"}, false)
	if code == 0 {
		t.Fatalf("rejected token must not succeed: %s", stdout)
	}
	line := oneLine(t, stdout, "Fehler:")
	if !strings.Contains(line, "abgelehnt") {
		t.Fatalf("line=%s", line)
	}
	if _, err := os.Stat(filepath.Join(h.state, "c", "jarnis-honeypot")); !os.IsNotExist(err) {
		t.Fatal("rejected container was left in place")
	}
	if _, err := os.Stat(filepath.Join(h.state, "v", "jarnis-honeypot-state")); err != nil {
		t.Fatal("volume removed after rejection")
	}
	if h.runArgs("volume") != nil {
		t.Fatal("volume command invoked")
	}
}

func TestInstallMissingToken(t *testing.T) {
	h := newInstallHost(t)
	code, stdout, _ := h.run("sh", "", "", []string{"--yes", "--lang", "de"}, nil, false)
	if code == 0 {
		t.Fatalf("missing token succeeded: %s", stdout)
	}
	line := oneLine(t, stdout, "Fehler:")
	if !strings.Contains(line, "kein Token") && !strings.Contains(line, "Kein Token") && !strings.Contains(line, "kein Token") {
		if !strings.Contains(line, "Token") {
			t.Fatalf("line=%s", line)
		}
	}
	if h.runArgs("run") != nil || h.runArgs("pull") != nil {
		t.Fatal("docker pull/run without a token")
	}
}

func TestInstallSecondRunIdempotent(t *testing.T) {
	h := newInstallHost(t)
	code, stdout, stderr := h.run("sh", installTokenA, "", []string{"--yes", "--lang", "de"}, nil, false)
	if code != 0 {
		t.Fatalf("first run code=%d\n%s\n%s", code, stdout, stderr)
	}
	marker := filepath.Join(h.state, "v", "jarnis-honeypot-state", "marker")
	if err := os.WriteFile(marker, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(h.envFile)
	if err != nil {
		t.Fatal(err)
	}
	envBefore, err := os.ReadFile(h.envFile)
	if err != nil {
		t.Fatal(err)
	}
	h.resetCalls()
	code, stdout, stderr = h.run("sh", installTokenA, "", []string{"--yes", "--lang", "de"}, nil, false)
	if code != 0 {
		t.Fatalf("second run code=%d\n%s\n%s", code, stdout, stderr)
	}
	line := oneLine(t, stdout, "Erfolg:")
	if !strings.Contains(line, "nichts geändert") {
		t.Fatalf("line=%s", line)
	}
	for _, kind := range []string{"run", "rm", "pull", "volume"} {
		if h.runArgs(kind) != nil {
			t.Fatalf("second run invoked docker %s", kind)
		}
	}
	after, err := os.Stat(h.envFile)
	if err != nil {
		t.Fatal(err)
	}
	if !before.ModTime().Equal(after.ModTime()) {
		t.Fatal("env file was rewritten")
	}
	envAfter, err := os.ReadFile(h.envFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(envBefore, envAfter) {
		t.Fatal("env file bytes changed")
	}
	got, err := os.ReadFile(marker)
	if err != nil || string(got) != "keep" {
		t.Fatal("volume marker changed")
	}
}

func TestInstallDivergentWithoutReplace(t *testing.T) {
	t.Run("interactive", func(t *testing.T) {
		h := newInstallHost(t)
		code, stdout, _ := h.run("sh", installTokenA, "", []string{"--yes", "--lang", "de"}, nil, false)
		if code != 0 {
			t.Fatal(stdout)
		}
		h.resetCalls()
		code, stdout, stderr := h.run("sh", installTokenA, "n\n", []string{"--lang", "de", "--ports", installChangedPorts}, nil, false)
		if code == 0 {
			t.Fatalf("divergent change must not succeed: %s", stdout)
		}
		line := oneLine(t, stdout, "Fehler:")
		if !strings.Contains(line, "--replace") {
			t.Fatalf("line=%s", line)
		}
		if !strings.Contains(stderr, "nicht gelöscht") {
			t.Fatalf("stderr=%s", stderr)
		}
		if h.runArgs("run") != nil || h.runArgs("rm") != nil {
			t.Fatal("container was changed")
		}
	})
	t.Run("noninteractive", func(t *testing.T) {
		h := newInstallHost(t)
		code, stdout, _ := h.run("sh", installTokenA, "", []string{"--yes", "--lang", "de"}, nil, false)
		if code != 0 {
			t.Fatal(stdout)
		}
		h.resetCalls()
		code, stdout, stderr := h.run("sh", installTokenA, "", []string{"--yes", "--lang", "de", "--ports", installChangedPorts}, nil, false)
		if code == 0 {
			t.Fatalf("divergent --yes must not succeed: %s", stdout)
		}
		oneLine(t, stdout, "Fehler:")
		if strings.Contains(stderr, "?") {
			t.Fatalf("non-interactive run asked a question: %s", stderr)
		}
		if h.runArgs("run") != nil || h.runArgs("rm") != nil {
			t.Fatal("container was changed")
		}
	})
	t.Run("token", func(t *testing.T) {
		h := newInstallHost(t)
		code, stdout, _ := h.run("sh", installTokenA, "", []string{"--yes", "--lang", "de"}, nil, false)
		if code != 0 {
			t.Fatal(stdout)
		}
		before, err := os.ReadFile(h.envFile)
		if err != nil {
			t.Fatal(err)
		}
		h.resetCalls()
		code, stdout, _ = h.run("sh", installTokenB, "", []string{"--yes", "--lang", "de"}, nil, false)
		h.assertNoLeak(installTokenA, stdout, "")
		h.assertNoLeak(installTokenB, stdout, "")
		if code == 0 {
			t.Fatalf("token change must not succeed: %s", stdout)
		}
		oneLine(t, stdout, "Fehler:")
		after, err := os.ReadFile(h.envFile)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Fatal("env file changed")
		}
		if h.runArgs("run") != nil || h.runArgs("rm") != nil {
			t.Fatal("container was changed")
		}
	})
}

func TestInstallReplaceKeepsVolume(t *testing.T) {
	h := newInstallHost(t)
	code, stdout, _ := h.run("sh", installTokenA, "", []string{"--yes", "--lang", "de"}, nil, false)
	if code != 0 {
		t.Fatal(stdout)
	}
	marker := filepath.Join(h.state, "v", "jarnis-honeypot-state", "marker")
	if err := os.WriteFile(marker, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	h.resetCalls()
	code, stdout, _ = h.run("sh", installTokenA, "", []string{"--yes", "--lang", "de", "--replace", "--ports", installChangedPorts}, nil, false)
	if code != 0 {
		t.Fatalf("replace code=%d\n%s", code, stdout)
	}
	oneLine(t, stdout, "Erfolg:")
	if h.runArgs("rm") == nil || h.runArgs("run") == nil {
		t.Fatal("replace did not recreate")
	}
	if h.runArgs("volume") != nil {
		t.Fatal("volume command invoked")
	}
	got, err := os.ReadFile(marker)
	if err != nil || string(got) != "keep" {
		t.Fatal("volume marker lost")
	}
	if !h.published()["2222:22"] {
		t.Fatal("new ports were not published")
	}
}

func TestInstallNoTTYNoFlagsAborts(t *testing.T) {
	h := newInstallHost(t)
	code, stdout, _ := h.run("sh", "", "", nil, []string{"LANG=de_DE.UTF-8"}, true)
	if code == 0 {
		t.Fatalf("expected abort, got %s", stdout)
	}
	line := oneLine(t, stdout, "Fehler:")
	if !strings.Contains(line, "nicht-interaktiv") {
		t.Fatalf("line=%s", line)
	}
	if h.calls() != "" {
		t.Fatalf("docker was called: %s", h.calls())
	}
}

func TestInstallTokenFlagRejected(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{name: "separate", args: []string{"--yes", "--lang", "de", "--token", installTokenA}},
		{name: "equals", args: []string{"--yes", "--lang", "de", "--token=" + installTokenA}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newInstallHost(t)
			args := tc.args
			code, stdout, stderr := h.run("sh", "", "", args, nil, false)
			h.assertNoLeak(installTokenA, stdout, stderr)
			if strings.Contains(stdout, installTokenA) || strings.Contains(stderr, installTokenA) {
				t.Fatalf("FAIL: --token value appeared in output")
			}
			if code == 0 {
				t.Fatalf("FAIL: --token was accepted: %s", stdout)
			}
			line := oneLine(t, stdout, "Fehler:")
			if !strings.Contains(line, "--token-file") || !strings.Contains(line, "HONEYPOT_TOKEN") || !strings.Contains(line, "Prozessliste") {
				t.Fatalf("FAIL: --token was accepted or the error omitted the alternatives: %s", line)
			}
			if h.runArgs("pull") != nil || h.runArgs("run") != nil {
				t.Fatal("docker was called")
			}
		})
	}
}

func TestInstallTokenFile(t *testing.T) {
	h := newInstallHost(t)
	path := filepath.Join(h.state, "token.file")
	if err := os.WriteFile(path, []byte(installTokenA+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := h.run("sh", "", "", []string{"--yes", "--lang", "de", "--token-file", path}, nil, false)
	if code != 0 {
		t.Fatalf("code=%d\n%s\n%s", code, stdout, stderr)
	}
	oneLine(t, stdout, "Erfolg:")
	h.assertNoLeak(installTokenA, stdout, stderr)
	h.assertHardenedRun(installTokenA)
	assertEnvFile(t, h.envFile, installTokenA)
}

func TestInstallSttyFailureDoesNotReadToken(t *testing.T) {
	h := newInstallHost(t)
	tty := installTokenA + "\n"
	code, stdout, stderr := h.run("sh", "", tty, []string{"--lang", "de"}, []string{"STUB_STTY_FAIL=1"}, false)
	h.assertNoLeak(installTokenA, stdout, stderr)
	if code == 0 {
		t.Fatalf("FAIL: token was read visibly after stty failed: %s", stdout)
	}
	line := oneLine(t, stdout, "Fehler:")
	if !strings.Contains(line, "stty") || !strings.Contains(line, "--token-file") || !strings.Contains(line, "HONEYPOT_TOKEN") {
		t.Fatalf("FAIL: token was read visibly after stty failed: %s", line)
	}
	if strings.Contains(line, "verdeckt") && strings.Contains(stdout, installTokenA) {
		t.Fatalf("FAIL: token was read visibly after stty failed: %s", stdout)
	}
	if h.runArgs("pull") != nil || h.runArgs("run") != nil {
		t.Fatal("docker was called")
	}
	if _, err := os.Stat(h.envFile); !os.IsNotExist(err) {
		t.Fatal("env file written")
	}
}

func TestInstallVPSFlag(t *testing.T) {
	h := newInstallHost(t)
	code, stdout, stderr := h.run("sh", installTokenA, "", []string{"--yes", "--vps", "--lang", "de"}, nil, false)
	if code != 0 {
		t.Fatalf("code=%d\n%s\n%s", code, stdout, stderr)
	}
	line := oneLine(t, stdout, "Erfolg:")
	if !strings.Contains(line, "22") {
		t.Fatalf("line=%s", line)
	}
	h.assertVPSPorts()
	if !strings.Contains(stderr, "sshd_config") || !strings.Contains(stderr, "kollidiert") {
		t.Fatalf("FAIL: VPS warning missing: %s", stderr)
	}
	h.assertNoHostAdmin()
	assertScriptGuards(t, h.script)
}

func TestInstallVPSDialog(t *testing.T) {
	h := newInstallHost(t)
	code, stdout, stderr := h.run("sh", installTokenA, "v\n", []string{"--lang", "de"}, []string{"STUB_BUSY_PORTS=9022"}, false)
	if code != 0 {
		t.Fatalf("code=%d\n%s\n%s", code, stdout, stderr)
	}
	oneLine(t, stdout, "Erfolg:")
	h.assertVPSPorts()
	if strings.Contains(stderr, "Passen diese Ports") {
		t.Fatalf("FAIL: unconditional port question was asked: %s", stderr)
	}
	if !strings.Contains(stderr, "9022") || !strings.Contains(stderr, "sshd_config") || !strings.Contains(stderr, "[V]PS") {
		t.Fatalf("FAIL: busy-port VPS choice missing: %s", stderr)
	}
	h.assertNoHostAdmin()
}

func TestInstallVPSPort22Busy(t *testing.T) {
	h := newInstallHost(t)
	code, stdout, stderr := h.run("sh", installTokenA, "", []string{"--yes", "--vps", "--lang", "de"}, []string{"STUB_BUSY_PORTS=22"}, false)
	if code == 0 {
		t.Fatalf("FAIL: busy port 22 must not succeed: %s", stdout)
	}
	line := oneLine(t, stdout, "Fehler:")
	for _, part := range []string{"Port 22", "sshd", "sshd_config", "Firewall", "neue Verbindung", "nichts gestartet"} {
		if !strings.Contains(line, part) {
			t.Fatalf("FAIL: port 22 warning missing %q: %s", part, line)
		}
	}
	if h.runArgs("pull") != nil || h.runArgs("run") != nil {
		t.Fatal("container was started despite a busy port")
	}
	h.assertNoHostAdmin()
	if strings.Contains(stderr, "systemctl") {
		t.Fatalf("stderr=%s", stderr)
	}
}

func TestInstallEnglishSuccess(t *testing.T) {
	h := newInstallHost(t)
	code, stdout, _ := h.run("sh", installTokenA, "", []string{"--yes"}, nil, false)
	if code != 0 {
		t.Fatal(stdout)
	}
	line := oneLine(t, stdout, "Success:")
	if !strings.Contains(line, "Published ports") || !strings.Contains(line, "9022") {
		t.Fatalf("line=%s", line)
	}
}

func TestInstallLangFromEnvironment(t *testing.T) {
	h := newInstallHost(t)
	code, stdout, _ := h.run("sh", installTokenA, "", []string{"--yes"}, []string{"LANG=de_DE.UTF-8"}, false)
	if code != 0 {
		t.Fatal(stdout)
	}
	oneLine(t, stdout, "Erfolg:")
}

func TestInstallHelpMentionsProcessList(t *testing.T) {
	h := newInstallHost(t)
	code, stdout, stderr := h.run("sh", "", "", []string{"--help"}, nil, false)
	if code != 0 {
		t.Fatalf("code=%d\n%s", code, stdout)
	}
	if stderr != "" {
		t.Fatalf("stderr=%s", stderr)
	}
	if !strings.Contains(stdout, "process list") || !strings.Contains(stdout, "HONEYPOT_TOKEN") || !strings.Contains(stdout, "--env-file") {
		t.Fatalf("help missing warning:\n%s", stdout)
	}
	if strings.Contains(stdout, installTokenA) {
		t.Fatal("help contains a test token")
	}
	if h.calls() != "" {
		t.Fatal("help invoked docker")
	}
	code, stdout, _ = h.run("sh", "", "", []string{"--help", "--lang", "de"}, nil, false)
	if code != 0 || !strings.Contains(stdout, "Prozessliste") {
		t.Fatalf("german help code=%d\n%s", code, stdout)
	}
}

func TestInstallUnknownFlag(t *testing.T) {
	h := newInstallHost(t)
	code, stdout, _ := h.run("sh", "", "", []string{"--definitely-not"}, nil, false)
	if code == 0 {
		t.Fatal(stdout)
	}
	line := oneLine(t, stdout, "Error:")
	if !strings.Contains(line, "--help") || !strings.Contains(line, "Unknown option") {
		t.Fatalf("line=%s", line)
	}
	if h.calls() != "" {
		t.Fatal("docker was called")
	}
}

func TestInstallRequiresRoot(t *testing.T) {
	h := newInstallHost(t)
	code, stdout, _ := h.run("sh", installTokenA, "", []string{"--yes", "--lang", "de"}, []string{"STUB_UID=1"}, false)
	if code == 0 {
		t.Fatal(stdout)
	}
	line := oneLine(t, stdout, "Fehler:")
	if !strings.Contains(line, "root") || !strings.Contains(line, "sudo") {
		t.Fatalf("FAIL: root message missing sudo hint: %s", line)
	}
	code, stdout, _ = h.run("sh", installTokenA, "", []string{"--yes"}, []string{"STUB_UID=1"}, false)
	if code == 0 {
		t.Fatal(stdout)
	}
	line = oneLine(t, stdout, "Error:")
	if !strings.Contains(line, "root") || !strings.Contains(line, "sudo") {
		t.Fatalf("FAIL: english root message missing sudo hint: %s", line)
	}
	if h.calls() != "" {
		t.Fatal("docker was called")
	}
}

func TestInstallRejectsUnsupportedArch(t *testing.T) {
	h := newInstallHost(t)
	code, stdout, _ := h.run("sh", installTokenA, "", []string{"--yes", "--lang", "de"}, []string{"STUB_ARCH=armv6l"}, false)
	if code == 0 {
		t.Fatal(stdout)
	}
	line := oneLine(t, stdout, "Fehler:")
	if !strings.Contains(line, "armv6l") {
		t.Fatalf("line=%s", line)
	}
	code, stdout, _ = h.run("sh", installTokenA, "", []string{"--yes"}, []string{"STUB_OS=Darwin"}, false)
	if code == 0 {
		t.Fatal(stdout)
	}
	oneLine(t, stdout, "Error:")
}

func TestInstallDockerMissing(t *testing.T) {
	t.Run("no-docker-install noninteractive", func(t *testing.T) {
		h := newInstallHostOpt(t, false)
		code, stdout, stderr := h.run("sh", installTokenA, "", []string{"--yes", "--no-docker-install", "--lang", "de"}, nil, false)
		if code == 0 {
			t.Fatalf("FAIL: missing docker must not succeed: %s", stdout)
		}
		line := oneLine(t, stdout, "Fehler:")
		if !strings.Contains(line, "nicht-interaktiv") || !strings.Contains(line, "Docker") {
			t.Fatalf("FAIL: --no-docker-install with --yes did not keep the old abort: %s", line)
		}
		if strings.Contains(stderr, "[j/N]") || strings.Contains(stderr, "[y/N]") {
			t.Fatalf("FAIL: non-interactive --no-docker-install asked a question: %s", stderr)
		}
		if _, err := os.Stat(filepath.Join(h.state, "curl.log")); !os.IsNotExist(err) {
			t.Fatal("FAIL: --no-docker-install still ran the Docker install script")
		}
		if h.runArgs("pull") != nil || h.runArgs("run") != nil {
			t.Fatal("container was started")
		}
	})
	t.Run("no-docker-install decline", func(t *testing.T) {
		h := newInstallHostOpt(t, false)
		code, stdout, stderr := h.run("sh", installTokenA, "n\n", []string{"--no-docker-install", "--lang", "de"}, nil, false)
		if code == 0 {
			t.Fatalf("FAIL: declined docker install must not succeed: %s", stdout)
		}
		line := oneLine(t, stdout, "Fehler:")
		if !strings.Contains(line, "Docker") || !strings.Contains(line, "nicht bestätigt") {
			t.Fatalf("FAIL: --no-docker-install did not keep the decline path: %s", line)
		}
		if !strings.Contains(stderr, "get.docker.com") || !strings.Contains(stderr, "[j/N]") {
			t.Fatalf("FAIL: docker offer missing from stderr: %s", stderr)
		}
		if _, err := os.Stat(filepath.Join(h.state, "curl.log")); !os.IsNotExist(err) {
			t.Fatal("FAIL: docker install was attempted after decline")
		}
	})
	t.Run("no-docker-install accepts stub", func(t *testing.T) {
		h := newInstallHostOpt(t, false)
		code, stdout, stderr := h.run("sh", installTokenA, "j\n", []string{"--no-docker-install", "--lang", "de"}, []string{"STUB_ALLOW_DOCKER_INSTALL=1"}, false)
		if code == 0 {
			t.Fatalf("FAIL: stub install cannot produce a real docker: %s", stdout)
		}
		line := oneLine(t, stdout, "Fehler:")
		if !strings.Contains(line, "docker") && !strings.Contains(line, "Docker") {
			t.Fatalf("line=%s", line)
		}
		if !strings.Contains(stderr, "[j/N]") {
			t.Fatalf("FAIL: confirmed install skipped the question: %s", stderr)
		}
		b, err := os.ReadFile(filepath.Join(h.state, "curl.log"))
		if err != nil {
			t.Fatalf("FAIL: docker install was not attempted: %v", err)
		}
		if !strings.Contains(string(b), "https://get.docker.com") {
			t.Fatalf("curl log=%s", b)
		}
		if h.runArgs("run") != nil {
			t.Fatal("container was started")
		}
	})
}

func TestInstallNetworkFailureIsNotSuccess(t *testing.T) {
	h := newInstallHost(t)
	code, stdout, _ := h.run("sh", installTokenA, "", []string{"--yes", "--lang", "de"}, []string{"STUB_AUTH=fail"}, false)
	if code == 0 {
		t.Fatalf("unconfirmed token must not succeed: %s", stdout)
	}
	line := oneLine(t, stdout, "Fehler:")
	if strings.Contains(line, "angenommen") {
		t.Fatalf("line=%s", line)
	}
	if _, err := os.Stat(filepath.Join(h.state, "v", "jarnis-honeypot-state")); err != nil {
		t.Fatal("volume removed")
	}
}

func TestInstallForgedLogLineIsNotAcceptance(t *testing.T) {
	h := newInstallHost(t)
	code, stdout, _ := h.run("sh", installTokenA, "", []string{"--yes", "--lang", "de"}, []string{"STUB_AUTH=forged"}, false)
	if code == 0 {
		t.Fatalf("forged log line must not succeed: %s", stdout)
	}
	oneLine(t, stdout, "Fehler:")
}

func TestInstallWaitingTokenIsNotSuccess(t *testing.T) {
	h := newInstallHost(t)
	code, stdout, _ := h.run("sh", installTokenA, "", []string{"--yes", "--lang", "de"}, []string{"STUB_AUTH=waiting"}, false)
	if code == 0 {
		t.Fatalf("waiting token must not succeed: %s", stdout)
	}
	oneLine(t, stdout, "Fehler:")
	if _, err := os.Stat(filepath.Join(h.state, "c", "jarnis-honeypot")); !os.IsNotExist(err) {
		t.Fatal("waiting container was left in place")
	}
}

func TestInstallHiddenTokenPrompt(t *testing.T) {
	h := newInstallHost(t)
	tty := installTokenA + "\n"
	code, stdout, stderr := h.run("sh", "", tty, []string{"--lang", "de"}, nil, false)
	if code != 0 {
		t.Fatalf("code=%d\n%s\n%s", code, stdout, stderr)
	}
	oneLine(t, stdout, "Erfolg:")
	h.assertNoLeak(installTokenA, stdout, stderr)
	if !strings.Contains(stderr, "verdeckt") {
		t.Fatalf("stderr=%s", stderr)
	}
	if strings.Contains(stderr, "Passen diese Ports") {
		t.Fatalf("FAIL: token prompt was preceded by the port question: %s", stderr)
	}
	assertEnvFile(t, h.envFile, installTokenA)
}

func (h *installHost) assertNoContainer() {
	h.t.Helper()
	if h.runArgs("pull") != nil || h.runArgs("run") != nil {
		h.t.Fatal("FAIL: container was started")
	}
}

func mintLoopbackCert(t *testing.T) ([]byte, tls.Certificate) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "jarnis-install-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(2 * time.Hour),
		IsCA:                  true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(2 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return caPEM, tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}
}

type redeemCapture struct {
	mu        sync.Mutex
	hit       int
	body      []byte
	method    string
	ctype     string
	hasAction bool
}

func newRedeemServer(t *testing.T, mode string) (string, string, *redeemCapture) {
	t.Helper()
	cap := &redeemCapture{}
	caPEM, cert := mintLoopbackCert(t)
	caPath := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caPath, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/honeypots/install-code.php" {
			http.NotFound(w, r)
			return
		}
		body, _ := io.ReadAll(io.LimitReader(r.Body, 8192))
		var raw map[string]json.RawMessage
		_ = json.Unmarshal(body, &raw)
		_, hasAction := raw["action"]
		cap.mu.Lock()
		cap.hit++
		cap.body = append([]byte(nil), body...)
		cap.method = r.Method
		cap.ctype = r.Header.Get("Content-Type")
		cap.hasAction = hasAction
		cap.mu.Unlock()
		if mode == "hang" {
			<-r.Context().Done()
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch mode {
		case "200":
			fmt.Fprintf(w, `{"apiToken":"%s"}`, installTokenA)
		case "200-id":
			fmt.Fprintf(w, `{"honeypotId":42,"apiToken":"%s"}`, installTokenA)
		case "200-id-after":
			fmt.Fprintf(w, `{"apiToken":"%s","honeypotId":7}`, installTokenA)
		case "404":
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `{"error":"invalid_code"}`)
		case "409":
			w.WriteHeader(http.StatusConflict)
			_, _ = io.WriteString(w, `{"error":"already_connected"}`)
		case "429":
			w.WriteHeader(http.StatusTooManyRequests)
			_, _ = io.WriteString(w, `{"error":"rate_limited"}`)
		case "500":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"error":"nope"}`)
		case "badjson":
			_, _ = io.WriteString(w, `{"apiToken":`)
		case "notoken":
			_, _ = io.WriteString(w, `{"honeypotId":1}`)
		case "badtoken":
			_, _ = io.WriteString(w, `{"apiToken":"hpt_short"}`)
		default:
			t.Errorf("unknown redeem mode %s", mode)
			http.Error(w, "mode", http.StatusInternalServerError)
		}
	}))
	srv.EnableHTTP2 = false
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	rawURL := srv.URL + "/api/honeypots/install-code.php"
	if !strings.HasPrefix(rawURL, "https://127.0.0.1:") {
		t.Fatalf("unexpected test server url %s", rawURL)
	}
	return rawURL, caPath, cap
}

func redeemEnv(rawURL, ca string, extra ...string) []string {
	env := []string{
		"JARNIS_INSTALL_CODE_URL=" + rawURL,
		"JARNIS_INSTALL_CODE_CA=" + ca,
	}
	return append(env, extra...)
}

func assertRedeemRequest(t *testing.T, cap *redeemCapture, code string) {
	t.Helper()
	cap.mu.Lock()
	defer cap.mu.Unlock()
	if cap.hit != 1 {
		t.Fatalf("FAIL: redeem hits=%d, want 1", cap.hit)
	}
	if cap.method != http.MethodPost {
		t.Fatalf("FAIL: method %s", cap.method)
	}
	if !strings.HasPrefix(cap.ctype, "application/json") {
		t.Fatalf("FAIL: content-type %q", cap.ctype)
	}
	if cap.hasAction || strings.Contains(string(cap.body), "action") {
		t.Fatal("FAIL: action field was sent")
	}
	var got struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(cap.body), &got); err != nil {
		t.Fatal("FAIL: redeem body was not the expected JSON object")
	}
	if got.Code != code {
		t.Fatal("FAIL: redeemed code did not match the value passed to --install-code")
	}
}

func assertCurlStdin(t *testing.T, h *installHost, code string) {
	t.Helper()
	log := h.curlLog()
	if !strings.Contains(log, "--data-binary") || !strings.Contains(log, "@-") {
		t.Fatalf("FAIL: install code was not passed to curl on stdin (--data-binary @-): log %d bytes", len(log))
	}
	if code != "" && strings.Contains(log, code) {
		t.Fatal("FAIL: install code appeared as a curl argument")
	}
	if strings.Contains(log, installTokenA) {
		t.Fatal("FAIL: token appeared as a curl argument")
	}
	if strings.Contains(log, "jarnis.io") {
		t.Fatal("FAIL: test contacted jarnis.io")
	}
}

func TestInstallNoFlagsNoPortQuestionUsesDefaults(t *testing.T) {
	t.Run("tty", func(t *testing.T) {
		h := newInstallHost(t)
		code, stdout, stderr := h.run("sh", installTokenA, "j\n", []string{"--lang", "de"}, nil, false)
		if code != 0 {
			t.Fatalf("code=%d\n%s\n%s", code, stdout, stderr)
		}
		line := oneLine(t, stdout, "Erfolg:")
		if !strings.Contains(line, "9022") || !strings.Contains(line, "9995") {
			t.Fatalf("line=%s", line)
		}
		if strings.Contains(stderr, "Passen diese Ports") || strings.Contains(stderr, "Are these ports correct") {
			t.Fatalf("FAIL: port question was asked: %s", stderr)
		}
		got := h.published()
		for _, p := range strings.Fields(installDefaultPorts) {
			if !got[p] {
				t.Fatalf("FAIL: missing default port %s in %v", p, got)
			}
		}
	})
	t.Run("no-tty", func(t *testing.T) {
		h := newInstallHost(t)
		code, stdout, stderr := h.run("sh", installTokenA, "", nil, []string{"LANG=de_DE.UTF-8"}, true)
		if code != 0 {
			t.Fatalf("FAIL: token without flags should install default ports: code=%d\n%s\n%s", code, stdout, stderr)
		}
		oneLine(t, stdout, "Erfolg:")
		if strings.Contains(stderr, "Passen diese Ports") || strings.Contains(stderr, "?") {
			t.Fatalf("FAIL: no-tty run asked a question: %s", stderr)
		}
		got := h.published()
		for _, p := range strings.Fields(installDefaultPorts) {
			if !got[p] {
				t.Fatalf("FAIL: missing default port %s", p)
			}
		}
	})
}

func TestInstallBusyDefaultsAsksForNewList(t *testing.T) {
	h := newInstallHost(t)
	tty := "n\n" + strings.ReplaceAll(installChangedPorts, ",", " ") + "\n"
	code, stdout, stderr := h.run("sh", installTokenA, tty, []string{"--lang", "de"}, []string{"STUB_BUSY_PORTS=9022"}, false)
	if code != 0 {
		t.Fatalf("code=%d\n%s\n%s", code, stdout, stderr)
	}
	oneLine(t, stdout, "Erfolg:")
	if strings.Contains(stderr, "Passen diese Ports") {
		t.Fatalf("FAIL: unconditional port question was asked: %s", stderr)
	}
	if !strings.Contains(stderr, "9022") || !strings.Contains(stderr, "[n]eue") {
		t.Fatalf("FAIL: busy ports were not offered for a new list: %s", stderr)
	}
	got := h.published()
	if !got["2222:22"] || got["9022:22"] {
		t.Fatalf("ports %v", got)
	}
}

func TestInstallBusyDefaultsAbortsWithoutTTY(t *testing.T) {
	t.Run("de", func(t *testing.T) {
		h := newInstallHost(t)
		code, stdout, stderr := h.run("sh", installTokenA, "", nil, []string{"LANG=de_DE.UTF-8", "STUB_BUSY_PORTS=9022"}, true)
		if code == 0 {
			t.Fatalf("FAIL: busy defaults succeeded: %s", stdout)
		}
		line := oneLine(t, stdout, "Fehler:")
		if !strings.Contains(line, "9022") || !strings.Contains(line, "belegt") {
			t.Fatalf("FAIL: busy list missing: %s", line)
		}
		if strings.Contains(stderr, "[n]eue") || strings.Contains(stderr, "Passen diese Ports") || strings.Contains(stderr, "?") {
			t.Fatalf("FAIL: no-tty run asked a question: %s", stderr)
		}
		h.assertNoContainer()
	})
	t.Run("en", func(t *testing.T) {
		h := newInstallHost(t)
		code, stdout, stderr := h.run("sh", installTokenA, "", []string{"--lang", "en"}, []string{"STUB_BUSY_PORTS=9022"}, true)
		if code == 0 {
			t.Fatalf("FAIL: busy defaults succeeded: %s", stdout)
		}
		line := oneLine(t, stdout, "Error:")
		if !strings.Contains(line, "9022") || !strings.Contains(line, "in use") {
			t.Fatalf("FAIL: busy list missing: %s", line)
		}
		if strings.Contains(stderr, "[n]ew") || strings.Contains(stderr, "?") {
			t.Fatalf("FAIL: no-tty run asked a question: %s", stderr)
		}
		h.assertNoContainer()
	})
}

func TestInstallBusyDefaultsBadAnswer(t *testing.T) {
	h := newInstallHost(t)
	code, stdout, _ := h.run("sh", installTokenA, "x\n", []string{"--lang", "de"}, []string{"STUB_BUSY_PORTS=9022"}, false)
	if code == 0 {
		t.Fatalf("FAIL: bad answer succeeded: %s", stdout)
	}
	line := oneLine(t, stdout, "Fehler:")
	if !strings.Contains(line, "nicht erkannt") {
		t.Fatalf("line=%s", line)
	}
	h.assertNoContainer()
}

func dockerInstallLinkEnv(h *installHost) []string {
	h.t.Helper()
	stub, err := filepath.Abs("testdata/docker-install-stub.sh")
	if err != nil {
		h.t.Fatal(err)
	}
	return []string{
		"STUB_ALLOW_DOCKER_INSTALL=1",
		"STUB_DOCKER_BIN=" + stub,
		"STUB_DOCKER_LINK=" + filepath.Join(h.bin, "docker"),
	}
}

func TestInstallDockerAutoInstallWithoutPrompt(t *testing.T) {
	cases := []struct {
		name     string
		args     []string
		notice   string
		question string
		success  string
	}{
		{name: "de", args: []string{"--lang", "de"}, notice: "wird jetzt ausgeführt", question: "[j/N]", success: "Erfolg:"},
		{name: "en", args: nil, notice: "Running the official install script", question: "[y/N]", success: "Success:"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newInstallHostOpt(t, false)
			env := append(dockerInstallLinkEnv(h), "STUB_DOCKER_INSTALL_OK=1")
			code, stdout, stderr := h.run("sh", installTokenA, "n\n", tc.args, env, false)
			if code != 0 {
				t.Fatalf("FAIL: docker install without a flag asked or aborted: code=%d\n%s\n%s", code, stdout, stderr)
			}
			oneLine(t, stdout, tc.success)
			if strings.Contains(stderr, tc.question) {
				t.Fatalf("FAIL: docker install asked a question: %s", stderr)
			}
			if !strings.Contains(stderr, "get.docker.com") || !strings.Contains(stderr, tc.notice) {
				t.Fatalf("FAIL: one-line docker install notice missing: %s", stderr)
			}
			if strings.Count(strings.TrimSuffix(stderr, "\n"), "\n") != 0 {
				t.Fatalf("FAIL: docker notice was not a single line: %s", stderr)
			}
			log := h.curlLog()
			if !strings.Contains(log, "https://get.docker.com") {
				t.Fatalf("FAIL: official docker script was not used: %s", log)
			}
			h.assertHardenedRun(installTokenA)
		})
	}
}

func TestInstallDockerAutoInstallFailure(t *testing.T) {
	t.Run("script fails", func(t *testing.T) {
		h := newInstallHostOpt(t, false)
		env := append(dockerInstallLinkEnv(h), "STUB_DOCKER_INSTALL_FAIL=1")
		code, stdout, stderr := h.run("sh", installTokenA, "n\n", []string{"--lang", "de"}, env, false)
		if code == 0 {
			t.Fatalf("FAIL: failed docker install succeeded: %s", stdout)
		}
		line := oneLine(t, stdout, "Fehler:")
		if !strings.Contains(line, "nicht installiert") && !strings.Contains(line, "konnte nicht installiert") {
			t.Fatalf("FAIL: docker failure message missing: %s", line)
		}
		if strings.Contains(stderr, "[j/N]") {
			t.Fatalf("FAIL: failure path asked a question: %s", stderr)
		}
		h.assertNoContainer()
	})
	t.Run("still missing", func(t *testing.T) {
		h := newInstallHostOpt(t, false)
		code, stdout, stderr := h.run("sh", installTokenA, "", []string{"--yes", "--lang", "de"}, []string{"STUB_ALLOW_DOCKER_INSTALL=1"}, false)
		if code == 0 {
			t.Fatalf("FAIL: missing docker after install succeeded: %s", stdout)
		}
		line := oneLine(t, stdout, "Fehler:")
		if !strings.Contains(line, "weiterhin nicht verfügbar") {
			t.Fatalf("FAIL: still-missing message: %s", line)
		}
		if strings.Contains(stderr, "[j/N]") {
			t.Fatalf("FAIL: still-missing path asked a question: %s", stderr)
		}
		if !strings.Contains(h.curlLog(), "https://get.docker.com") {
			t.Fatal("FAIL: docker install was not attempted")
		}
		h.assertNoContainer()
	})
}

func TestInstallHelpMentionsInstallCodeAndNoDockerInstall(t *testing.T) {
	h := newInstallHost(t)
	code, stdout, stderr := h.run("sh", "", "", []string{"--help", "--lang", "de"}, nil, false)
	if code != 0 || stderr != "" {
		t.Fatalf("code=%d stderr=%s", code, stderr)
	}
	for _, part := range []string{"--install-code", "--no-docker-install", "Standardeingabe", "Prozessliste", "Nein verbraucht den Code nicht"} {
		if !strings.Contains(stdout, part) {
			t.Fatalf("FAIL: german help missing %s", part)
		}
	}
	code, stdout, stderr = h.run("sh", "", "", []string{"--help"}, nil, false)
	if code != 0 || stderr != "" {
		t.Fatalf("code=%d stderr=%s", code, stderr)
	}
	for _, part := range []string{"--install-code", "--no-docker-install", "standard input", "process list", "Declining does not use"} {
		if !strings.Contains(stdout, part) {
			t.Fatalf("FAIL: english help missing %s", part)
		}
	}
	if h.calls() != "" || h.curlLog() != "" {
		t.Fatal("help invoked docker or curl")
	}
}

func TestInstallCodeRedeemSuccess(t *testing.T) {
	modes := []string{"200", "200-id", "200-id-after"}
	for _, mode := range modes {
		t.Run(mode, func(t *testing.T) {
			h := newInstallHost(t)
			rawURL, ca, cap := newRedeemServer(t, mode)
			code, stdout, stderr := h.run("sh", "", "", []string{"--lang", "de", "--install-code", installCode}, redeemEnv(rawURL, ca), false)
			h.assertSecretsHidden(stdout, stderr, installCode, installTokenA)
			if code != 0 {
				t.Fatalf("code=%d\n%s\n%s", code, stdout, stderr)
			}
			oneLine(t, stdout, "Erfolg:")
			assertRedeemRequest(t, cap, installCode)
			assertCurlStdin(t, h, installCode)
			h.assertHardenedRun(installTokenA)
			assertEnvFile(t, h.envFile, installTokenA)
			if strings.Contains(stdout, "42") || strings.Contains(stderr, "42") {
				t.Fatalf("FAIL: honeypotId was printed: %s %s", stdout, stderr)
			}
		})
	}
	t.Run("english", func(t *testing.T) {
		h := newInstallHost(t)
		rawURL, ca, cap := newRedeemServer(t, "200")
		code, stdout, stderr := h.run("sh", "", "", []string{"--install-code", installCode}, redeemEnv(rawURL, ca), false)
		if code != 0 {
			t.Fatalf("code=%d\n%s\n%s", code, stdout, stderr)
		}
		oneLine(t, stdout, "Success:")
		assertRedeemRequest(t, cap, installCode)
		h.assertSecretsHidden(stdout, stderr, installCode, installTokenA)
	})
}

func TestInstallCodeWidePatternStillRedeemed(t *testing.T) {
	h := newInstallHost(t)
	wide := "hpi_abcdefghijklmnop"
	rawURL, ca, cap := newRedeemServer(t, "200")
	code, stdout, stderr := h.run("sh", "", "", []string{"--yes", "--lang", "de", "--install-code", wide}, redeemEnv(rawURL, ca), false)
	h.assertSecretsHidden(stdout, stderr, wide, installTokenA)
	if code != 0 {
		t.Fatalf("code=%d\n%s\n%s", code, stdout, stderr)
	}
	assertRedeemRequest(t, cap, wide)
	assertCurlStdin(t, h, wide)
}

func TestInstallCodeRejectedLocally(t *testing.T) {
	bad := []string{"hpi_short", "hpi_0123456789abcde!", "HPI_0123456789abcdef0123456789abcdef", "hpi_0123456789abcde"}
	for _, sample := range bad {
		t.Run(sample, func(t *testing.T) {
			h := newInstallHost(t)
			code, stdout, stderr := h.run("sh", "", "", []string{"--yes", "--lang", "de", "--install-code", sample}, nil, false)
			h.assertSecretsHidden(stdout, stderr, sample)
			if code == 0 {
				t.Fatalf("FAIL: bad install code succeeded: %s", stdout)
			}
			line := oneLine(t, stdout, "Fehler:")
			if !strings.Contains(line, "Format") {
				t.Fatalf("FAIL: format error missing: %s", line)
			}
			if h.curlLog() != "" {
				t.Fatal("FAIL: invalid install code still opened a connection")
			}
			h.assertNoContainer()
		})
	}
	t.Run("english", func(t *testing.T) {
		h := newInstallHost(t)
		code, stdout, _ := h.run("sh", "", "", []string{"--yes", "--install-code", "hpi_short"}, nil, false)
		if code == 0 {
			t.Fatal(stdout)
		}
		line := oneLine(t, stdout, "Error:")
		if !strings.Contains(line, "format") {
			t.Fatalf("line=%s", line)
		}
		if h.curlLog() != "" {
			t.Fatal("FAIL: invalid install code still opened a connection")
		}
	})
}

func TestInstallCodeRedeemErrors(t *testing.T) {
	cases := []struct {
		mode string
		de   string
		en   string
		max  string
	}{
		{mode: "404", de: "ungültig, abgelaufen oder bereits benutzt", en: "invalid, expired, or already used"},
		{mode: "409", de: "bereits verbunden", en: "already connected"},
		{mode: "429", de: "Zu viele", en: "Too many"},
		{mode: "500", de: "nicht eingelöst", en: "could not be redeemed"},
		{mode: "badjson", de: "nicht eingelöst", en: "could not be redeemed"},
		{mode: "notoken", de: "nicht eingelöst", en: "could not be redeemed"},
		{mode: "badtoken", de: "nicht eingelöst", en: "could not be redeemed"},
		{mode: "hang", de: "nicht eingelöst", en: "could not be redeemed", max: "2"},
	}
	for _, tc := range cases {
		t.Run(tc.mode, func(t *testing.T) {
			for _, lang := range []struct {
				args   []string
				prefix string
				needle string
			}{
				{args: []string{"--lang", "de"}, prefix: "Fehler:", needle: tc.de},
				{args: nil, prefix: "Error:", needle: tc.en},
			} {
				t.Run(lang.prefix, func(t *testing.T) {
					h := newInstallHost(t)
					rawURL, ca, cap := newRedeemServer(t, tc.mode)
					extra := redeemEnv(rawURL, ca)
					if tc.max != "" {
						extra = append(extra, "JARNIS_INSTALL_CODE_MAX_TIME="+tc.max)
					}
					args := append(append([]string{}, lang.args...), "--install-code", installCode)
					code, stdout, stderr := h.run("sh", "", "", args, extra, false)
					h.assertSecretsHidden(stdout, stderr, installCode, installTokenA)
					if code == 0 {
						t.Fatalf("FAIL: %s succeeded: %s", tc.mode, stdout)
					}
					line := oneLine(t, stdout, lang.prefix)
					if !strings.Contains(line, lang.needle) {
						t.Fatalf("FAIL: message %q missing from %s", lang.needle, line)
					}
					if h.curlLog() == "" || cap.hit == 0 {
						t.Fatal("FAIL: exchange was not attempted")
					}
					assertCurlStdin(t, h, installCode)
					h.assertNoContainer()
					if _, err := os.Stat(h.envFile); !os.IsNotExist(err) {
						t.Fatal("FAIL: env file written after a failed redeem")
					}
				})
			}
		})
	}
	t.Run("network", func(t *testing.T) {
		h := newInstallHost(t)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := ln.Addr().(*net.TCPAddr).Port
		if err := ln.Close(); err != nil {
			t.Fatal(err)
		}
		ca := filepath.Join(t.TempDir(), "ca.pem")
		if err := os.WriteFile(ca, []byte("not-a-certificate\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		rawURL := fmt.Sprintf("https://127.0.0.1:%d/api/honeypots/install-code.php", port)
		code, stdout, stderr := h.run("sh", "", "", []string{"--lang", "de", "--install-code", installCode}, redeemEnv(rawURL, ca, "JARNIS_INSTALL_CODE_MAX_TIME=2"), false)
		h.assertSecretsHidden(stdout, stderr, installCode, installTokenA)
		if code == 0 {
			t.Fatalf("FAIL: network error succeeded: %s", stdout)
		}
		line := oneLine(t, stdout, "Fehler:")
		if !strings.Contains(line, "nicht eingelöst") {
			t.Fatalf("FAIL: network message missing: %s", line)
		}
		if !strings.Contains(h.curlLog(), "127.0.0.1") {
			t.Fatal("FAIL: curl was not invoked for the network error")
		}
		assertCurlStdin(t, h, installCode)
		h.assertNoContainer()
	})
}

func TestInstallCodeConflictsWithToken(t *testing.T) {
	h := newInstallHost(t)
	rawURL, ca, cap := newRedeemServer(t, "200")
	code, stdout, stderr := h.run("sh", installTokenA, "", []string{"--yes", "--lang", "de", "--install-code", installCode}, redeemEnv(rawURL, ca), false)
	h.assertSecretsHidden(stdout, stderr, installCode, installTokenA)
	if code == 0 {
		t.Fatalf("FAIL: install code combined with HONEYPOT_TOKEN succeeded: %s", stdout)
	}
	line := oneLine(t, stdout, "Fehler:")
	if !strings.Contains(line, "--install-code") || !strings.Contains(line, "HONEYPOT_TOKEN") || !strings.Contains(line, "schließen sich aus") {
		t.Fatalf("FAIL: conflict message: %s", line)
	}
	if cap.hit != 0 || h.curlLog() != "" {
		t.Fatal("FAIL: conflict still redeemed the code")
	}
	h.assertNoContainer()

	h = newInstallHost(t)
	path := filepath.Join(h.state, "token.file")
	if err := os.WriteFile(path, []byte(installTokenA+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rawURL, ca, cap = newRedeemServer(t, "200")
	code, stdout, stderr = h.run("sh", "", "", []string{"--yes", "--install-code", installCode, "--token-file", path}, redeemEnv(rawURL, ca), false)
	h.assertSecretsHidden(stdout, stderr, installCode, installTokenA)
	if code == 0 {
		t.Fatalf("FAIL: install code combined with --token-file succeeded: %s", stdout)
	}
	line = oneLine(t, stdout, "Error:")
	if !strings.Contains(line, "mutually exclusive") {
		t.Fatalf("FAIL: english conflict message: %s", line)
	}
	if cap.hit != 0 {
		t.Fatal("FAIL: conflict still redeemed the code")
	}
	h.assertNoContainer()
}

func TestInstallCodeURLOverrideIsLoopbackOnly(t *testing.T) {
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, []byte("not-a-certificate\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bad := []string{
		"http://127.0.0.1/api/honeypots/install-code.php",
		"https://example.com/api/honeypots/install-code.php",
		"https://jarnis.io/api/honeypots/install-code.php",
		"https://127.0.0.1.example/api/honeypots/install-code.php",
		"https://user@127.0.0.1/api/honeypots/install-code.php",
		"https://127.0.0.1:9/other.php",
	}
	for _, rawURL := range bad {
		t.Run(rawURL, func(t *testing.T) {
			h := newInstallHost(t)
			code, stdout, stderr := h.run("sh", "", "", []string{"--yes", "--lang", "de", "--install-code", installCode}, []string{
				"JARNIS_INSTALL_CODE_URL=" + rawURL,
				"JARNIS_INSTALL_CODE_CA=" + ca,
			}, false)
			h.assertSecretsHidden(stdout, stderr, installCode)
			if code == 0 {
				t.Fatalf("FAIL: override %s was accepted", rawURL)
			}
			line := oneLine(t, stdout, "Fehler:")
			if !strings.Contains(line, "nicht zulässig") {
				t.Fatalf("FAIL: override rejection missing: %s", line)
			}
			if h.curlLog() != "" {
				t.Fatalf("FAIL: disallowed URL was requested (%d bytes of curl log)", len(h.curlLog()))
			}
			h.assertNoContainer()
		})
	}
	t.Run("missing-ca", func(t *testing.T) {
		h := newInstallHost(t)
		code, stdout, _ := h.run("sh", "", "", []string{"--yes", "--lang", "en", "--install-code", installCode}, []string{
			"JARNIS_INSTALL_CODE_URL=https://127.0.0.1:9/api/honeypots/install-code.php",
		}, false)
		if code == 0 {
			t.Fatal(stdout)
		}
		line := oneLine(t, stdout, "Error:")
		if !strings.Contains(line, "not allowed") {
			t.Fatalf("line=%s", line)
		}
		if h.curlLog() != "" {
			t.Fatal("FAIL: loopback URL without a CA file was requested")
		}
	})
}

func TestInstallCodeRedeemWaitsForReplaceAnswer(t *testing.T) {
	installFirst := func(t *testing.T) *installHost {
		t.Helper()
		h := newInstallHost(t)
		code, stdout, stderr := h.run("sh", installTokenA, "", []string{"--yes", "--lang", "de"}, nil, false)
		if code != 0 {
			t.Fatalf("first install code=%d\n%s\n%s", code, stdout, stderr)
		}
		h.resetCalls()
		return h
	}
	t.Run("decline", func(t *testing.T) {
		h := installFirst(t)
		rawURL, ca, cap := newRedeemServer(t, "200")
		before, err := os.ReadFile(h.envFile)
		if err != nil {
			t.Fatal(err)
		}
		code, stdout, stderr := h.run("sh", "", "n\n", []string{"--lang", "de", "--ports", installChangedPorts, "--install-code", installCode}, redeemEnv(rawURL, ca), false)
		h.assertSecretsHidden(stdout, stderr, installCode, installTokenA)
		if code == 0 {
			t.Fatalf("FAIL: declined replace succeeded: %s", stdout)
		}
		line := oneLine(t, stdout, "Fehler:")
		if !strings.Contains(line, "--replace") {
			t.Fatalf("line=%s", line)
		}
		if cap.hit != 0 || h.curlLog() != "" {
			t.Fatal("FAIL: install code was redeemed before the replace answer")
		}
		h.assertNoContainer()
		after, err := os.ReadFile(h.envFile)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Fatal("env file changed")
		}
	})
	t.Run("yes-without-replace", func(t *testing.T) {
		h := installFirst(t)
		rawURL, ca, cap := newRedeemServer(t, "200")
		code, stdout, stderr := h.run("sh", "", "", []string{"--yes", "--lang", "de", "--ports", installChangedPorts, "--install-code", installCode}, redeemEnv(rawURL, ca), false)
		h.assertSecretsHidden(stdout, stderr, installCode, installTokenA)
		if code == 0 {
			t.Fatalf("FAIL: --yes replaced without --replace: %s", stdout)
		}
		line := oneLine(t, stdout, "Fehler:")
		if !strings.Contains(line, "--replace") {
			t.Fatalf("line=%s", line)
		}
		if strings.Contains(stderr, "?") {
			t.Fatalf("non-interactive run asked a question: %s", stderr)
		}
		if cap.hit != 0 || h.curlLog() != "" {
			t.Fatal("FAIL: install code was redeemed without a replace confirmation")
		}
		h.assertNoContainer()
	})
	t.Run("confirm", func(t *testing.T) {
		h := installFirst(t)
		rawURL, ca, cap := newRedeemServer(t, "200")
		code, stdout, stderr := h.run("sh", "", "j\n", []string{"--lang", "de", "--ports", installChangedPorts, "--install-code", installCode}, redeemEnv(rawURL, ca), false)
		h.assertSecretsHidden(stdout, stderr, installCode, installTokenA)
		if code != 0 {
			t.Fatalf("code=%d\n%s\n%s", code, stdout, stderr)
		}
		oneLine(t, stdout, "Erfolg:")
		assertRedeemRequest(t, cap, installCode)
		if h.runArgs("rm") == nil || h.runArgs("run") == nil {
			t.Fatal("confirmed replace did not recreate")
		}
		if !h.published()["2222:22"] {
			t.Fatal("new ports were not published")
		}
		assertEnvFile(t, h.envFile, installTokenA)
	})
	t.Run("same-ports", func(t *testing.T) {
		t.Run("decline", func(t *testing.T) {
			h := installFirst(t)
			rawURL, ca, cap := newRedeemServer(t, "200")
			before, err := os.ReadFile(h.envFile)
			if err != nil {
				t.Fatal(err)
			}
			code, stdout, stderr := h.run("sh", "", "n\n", []string{"--lang", "de", "--install-code", installCode}, redeemEnv(rawURL, ca), false)
			h.assertSecretsHidden(stdout, stderr, installCode, installTokenA)
			if cap.hit != 0 || h.curlLog() != "" {
				t.Fatal("FAIL: install code was redeemed when the replace was declined")
			}
			if code == 0 {
				t.Fatalf("FAIL: same-port decline reported success: %s", stdout)
			}
			line := oneLine(t, stdout, "Fehler:")
			if !strings.Contains(line, "nichts geändert") || !strings.Contains(line, "--replace") {
				t.Fatalf("FAIL: decline message missing: %s", line)
			}
			if strings.Contains(line, "Code ist verbraucht") {
				t.Fatal("FAIL: declined replace claimed the code was used")
			}
			if h.runArgs("run") != nil || h.runArgs("rm") != nil || h.runArgs("pull") != nil {
				t.Fatal("FAIL: declined replace changed the container")
			}
			after, err := os.ReadFile(h.envFile)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) {
				t.Fatal("env file changed")
			}
		})
		t.Run("confirm", func(t *testing.T) {
			h := installFirst(t)
			rawURL, ca, cap := newRedeemServer(t, "200")
			code, stdout, stderr := h.run("sh", "", "j\n", []string{"--lang", "de", "--install-code", installCode}, redeemEnv(rawURL, ca), false)
			h.assertSecretsHidden(stdout, stderr, installCode, installTokenA)
			if strings.Contains(stdout, "nichts geändert") {
				t.Fatal("FAIL: redeemed install reported nothing changed")
			}
			if code != 0 {
				t.Fatalf("code=%d\n%s\n%s", code, stdout, stderr)
			}
			line := oneLine(t, stdout, "Erfolg:")
			if strings.Contains(line, "nichts geändert") {
				t.Fatal("FAIL: redeemed install reported nothing changed")
			}
			assertRedeemRequest(t, cap, installCode)
			if h.runArgs("rm") == nil || h.runArgs("run") == nil {
				t.Fatal("FAIL: same-port yes left the old container")
			}
			assertEnvFile(t, h.envFile, installTokenA)
		})
	})
}

func TestInstallCodePullFailureAfterRedeem(t *testing.T) {
	for _, lang := range []string{"de", "en"} {
		t.Run(lang, func(t *testing.T) {
			h := newInstallHost(t)
			rawURL, ca, cap := newRedeemServer(t, "200")
			code, stdout, stderr := h.run("sh", "", "", []string{"--yes", "--lang", lang, "--install-code", installCode}, redeemEnv(rawURL, ca, "STUB_PULL_FAIL=1"), false)
			h.assertSecretsHidden(stdout, stderr, installCode, installTokenA)
			if code == 0 {
				t.Fatalf("FAIL: pull failure exited 0: %s", stdout)
			}
			prefix := "Fehler:"
			used := "Code ist verbraucht, bitte im Portal einen neuen Code holen."
			unchanged := "nichts geändert"
			if lang == "en" {
				prefix = "Error:"
				used = "The code has been used. Get a new code in the portal."
				unchanged = "nothing was changed"
			}
			line := oneLine(t, stdout, prefix)
			if !strings.Contains(line, used) {
				t.Fatalf("FAIL: pull failure after redeem did not say the code is used: %s", line)
			}
			if strings.Contains(strings.ToLower(line), unchanged) {
				t.Fatalf("FAIL: pull failure after redeem reported nothing changed: %s", line)
			}
			assertRedeemRequest(t, cap, installCode)
			if h.runArgs("pull") == nil {
				t.Fatal("FAIL: pull was not attempted")
			}
			if h.runArgs("run") != nil {
				t.Fatal("FAIL: container was started after a pull failure")
			}
		})
	}
}

func TestInstallCodeRunFailureAfterRedeem(t *testing.T) {
	for _, lang := range []string{"de", "en"} {
		t.Run(lang, func(t *testing.T) {
			h := newInstallHost(t)
			rawURL, ca, cap := newRedeemServer(t, "200")
			code, stdout, stderr := h.run("sh", "", "", []string{"--yes", "--lang", lang, "--install-code", installCode}, redeemEnv(rawURL, ca, "STUB_RUN_FAIL=1"), false)
			h.assertSecretsHidden(stdout, stderr, installCode, installTokenA)
			prefix := "Fehler:"
			used := "Code ist verbraucht, bitte im Portal einen neuen Code holen."
			unchanged := "nichts geändert"
			if lang == "en" {
				prefix = "Error:"
				used = "The code has been used. Get a new code in the portal."
				unchanged = "nothing was changed"
			}
			if strings.Contains(strings.ToLower(stdout), unchanged) {
				t.Fatalf("FAIL: run failure after redeem reported nothing changed: %s", stdout)
			}
			if code == 0 {
				t.Fatalf("FAIL: run failure exited 0: %s", stdout)
			}
			line := oneLine(t, stdout, prefix)
			if !strings.Contains(line, used) {
				t.Fatalf("FAIL: run failure after redeem did not say the code is used: %s", line)
			}
			assertRedeemRequest(t, cap, installCode)
			if h.runArgs("run") == nil {
				t.Fatal("FAIL: docker run was not attempted")
			}
		})
	}
}

func TestInstallCodeScriptPinsHTTPS(t *testing.T) {
	b, err := os.ReadFile("jarnis-honeypot-install.sh")
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	if !strings.Contains(text, "https://jarnis.io/api/honeypots/install-code.php") {
		t.Fatal("FAIL: production install-code URL missing")
	}
	if strings.Contains(text, "--insecure") || strings.Contains(text, "curl -k") || strings.Contains(text, "set -x") || strings.Contains(text, "set -o xtrace") {
		t.Fatal("FAIL: installer disables TLS verification or enables xtrace")
	}
}

func TestInstallCodePicksPorts(t *testing.T) {
	cases := []struct {
		name string
		busy string
		want []string
	}{
		{"free", "", []string{"22:22", "23:23", "80:8080", "9443:8443"}},
		{"sshd", "22", []string{"9022:22", "23:23", "80:8080", "9443:8443"}},
		{"all-busy", "22,23,80", []string{"9022:22", "9023:23", "9080:8080", "9443:8443"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newInstallHost(t)
			rawURL, ca, reqs := newRedeemServer(t, "200")
			env := append(redeemEnv(rawURL, ca), "STUB_BUSY_PORTS="+tc.busy)
			code, stdout, stderr := h.run("sh", "", "", []string{"--lang", "en", installCode}, env, false)
			h.assertSecretsHidden(stdout, stderr, installCode, installTokenA)
			if code != 0 {
				t.Fatalf("code=%d\n%s\n%s", code, stdout, stderr)
			}
			assertRedeemRequest(t, reqs, installCode)
			runs := h.runArgs("run")
			if len(runs) != 1 {
				t.Fatalf("FAIL: %d docker run calls, want 1", len(runs))
			}
			args := " " + strings.Join(runs[0], " ") + " "
			for _, p := range tc.want {
				if !strings.Contains(args, " -p "+p+" ") {
					t.Fatalf("FAIL: port %s missing: %s", p, args)
				}
			}
			if n := strings.Count(args, " -p "); n != 11 {
				t.Fatalf("FAIL: %d ports published, want 11", n)
			}
		})
	}
}

func TestInstallCodeKeepsExistingPorts(t *testing.T) {
	h := newInstallHost(t)
	code, stdout, stderr := h.run("sh", installTokenA, "", []string{"--yes"}, nil, false)
	if code != 0 {
		t.Fatalf("first install: code=%d\n%s\n%s", code, stdout, stderr)
	}
	rawURL, ca, _ := newRedeemServer(t, "200")
	code, stdout, stderr = h.run("sh", "", "", []string{"--yes", "--replace", installCode}, redeemEnv(rawURL, ca), false)
	if code != 0 {
		t.Fatalf("code=%d\n%s\n%s", code, stdout, stderr)
	}
	line := oneLine(t, stdout, "Success:")
	if !strings.Contains(line, "9022") || !strings.Contains(line, "9080") {
		t.Fatalf("FAIL: existing ports were not kept: %s", line)
	}
}
