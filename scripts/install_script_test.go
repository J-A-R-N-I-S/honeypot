package scripts

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"
)

// Obviously fake. Long enough for the installer's full-token check (hpt_ and
// at least 40 characters, same floor as the portal's full-token check).
const (
	installTokenA = "hpt_TEST0123456789abcdef0123456789abcdef"
	installTokenB = "hpt_TESTOTHER0123456789abcdef0123456789ab"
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
}

type installHost struct {
	t       *testing.T
	state   string
	bin     string
	envFile string
	script  string
	docker  bool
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
	h := &installHost{
		t:       t,
		state:   filepath.Join(dir, "state"),
		bin:     filepath.Join(dir, "bin"),
		envFile: filepath.Join(dir, "root", "jarnis-honeypot.env"),
		docker:  withDocker,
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
	writeExe(t, h.bin, "curl", "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"${STUB_STATE:?}/curl.log\"\nif [ \"${STUB_ALLOW_DOCKER_INSTALL:-0}\" != 1 ]; then\n  printf '%s\\n' 'curl: blocked in test' >&2\n  exit 1\nfi\nout=\nwhile [ $# -gt 0 ]; do\n  case \"$1\" in\n    -o) out=$2; shift 2 ;;\n    *) shift ;;\n  esac\ndone\nif [ -z \"$out\" ]; then exit 1; fi\nprintf '%s\\n' '#!/bin/sh' 'exit 0' > \"$out\"\nexit 0\n")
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

func (h *installHost) assertNoLeak(token, stdout, stderr string) {
	h.t.Helper()
	calls := h.calls()
	leaked := false
	if token != "" && (strings.Contains(stdout, token) || strings.Contains(stderr, token) || strings.Contains(calls, token)) {
		leaked = true
	}
	if strings.Contains(stdout, "HONEYPOT_TOKEN=") || strings.Contains(stderr, "HONEYPOT_TOKEN=") || strings.Contains(calls, "HONEYPOT_TOKEN=") {
		leaked = true
	}
	if _, err := os.Stat(filepath.Join(h.state, "token-in-environ")); err == nil {
		leaked = true
	}
	if leaked {
		h.t.Fatalf("FAIL: token appeared in stdout, stderr, docker arguments, or the docker process environment (stdout %d bytes, stderr %d bytes, calls %d bytes)", len(stdout), len(stderr), len(calls))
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
	h.assertNoLeak(token, out, errOut)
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
			if !strings.Contains(stderr, "Passen diese Ports") {
				t.Fatalf("stderr=%s", stderr)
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
	tty := "n\n" + strings.ReplaceAll(installChangedPorts, ",", " ") + "\n"
	code, stdout, stderr := h.run("sh", installTokenA, tty, []string{"--lang", "de"}, nil, false)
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
	if !strings.Contains(stderr, "elf Zuordnungen") && !strings.Contains(stderr, "Passen diese Ports") {
		t.Fatalf("stderr=%s", stderr)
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
	tty := "j\n" + installTokenA + "\n"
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
	code, stdout, stderr := h.run("sh", installTokenA, "v\n", []string{"--lang", "de"}, nil, false)
	if code != 0 {
		t.Fatalf("code=%d\n%s\n%s", code, stdout, stderr)
	}
	oneLine(t, stdout, "Erfolg:")
	h.assertVPSPorts()
	if !strings.Contains(stderr, "sshd_config") || !strings.Contains(stderr, "[V]PS") {
		t.Fatalf("FAIL: VPS dialog warning missing: %s", stderr)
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
	if !strings.Contains(line, "root") {
		t.Fatalf("line=%s", line)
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
	t.Run("noninteractive", func(t *testing.T) {
		h := newInstallHostOpt(t, false)
		code, stdout, _ := h.run("sh", installTokenA, "", []string{"--yes", "--lang", "de"}, nil, false)
		if code == 0 {
			t.Fatalf("FAIL: missing docker must not succeed: %s", stdout)
		}
		line := oneLine(t, stdout, "Fehler:")
		if !strings.Contains(line, "nicht-interaktiv") || !strings.Contains(line, "Docker") {
			t.Fatalf("FAIL: missing docker was not rejected before any pull or run: %s", line)
		}
		if _, err := os.Stat(filepath.Join(h.state, "curl.log")); !os.IsNotExist(err) {
			t.Fatal("docker install was attempted")
		}
	})
	t.Run("decline", func(t *testing.T) {
		h := newInstallHostOpt(t, false)
		code, stdout, stderr := h.run("sh", installTokenA, "n\n", []string{"--lang", "de"}, nil, false)
		if code == 0 {
			t.Fatalf("FAIL: declined docker install must not succeed: %s", stdout)
		}
		line := oneLine(t, stdout, "Fehler:")
		if !strings.Contains(line, "Docker") {
			t.Fatalf("FAIL: missing docker was not rejected before any pull or run: %s", line)
		}
		if !strings.Contains(stderr, "get.docker.com") {
			t.Fatalf("FAIL: docker offer missing from stderr: %s", stderr)
		}
		if _, err := os.Stat(filepath.Join(h.state, "curl.log")); !os.IsNotExist(err) {
			t.Fatal("docker install was attempted after decline")
		}
	})
	t.Run("accepts stub", func(t *testing.T) {
		h := newInstallHostOpt(t, false)
		code, stdout, _ := h.run("sh", installTokenA, "j\n", []string{"--lang", "de"}, []string{"STUB_ALLOW_DOCKER_INSTALL=1"}, false)
		if code == 0 {
			t.Fatalf("FAIL: stub install cannot produce a real docker: %s", stdout)
		}
		oneLine(t, stdout, "Fehler:")
		b, err := os.ReadFile(filepath.Join(h.state, "curl.log"))
		if err != nil {
			t.Fatalf("FAIL: docker install was not attempted: %v", err)
		}
		if !strings.Contains(string(b), "https://get.docker.com") {
			t.Fatalf("curl log=%s", b)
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
	tty := "j\n" + installTokenA + "\n"
	code, stdout, stderr := h.run("sh", "", tty, []string{"--lang", "de"}, nil, false)
	if code != 0 {
		t.Fatalf("code=%d\n%s\n%s", code, stdout, stderr)
	}
	oneLine(t, stdout, "Erfolg:")
	h.assertNoLeak(installTokenA, stdout, stderr)
	if !strings.Contains(stderr, "verdeckt") {
		t.Fatalf("stderr=%s", stderr)
	}
	assertEnvFile(t, h.envFile, installTokenA)
}
