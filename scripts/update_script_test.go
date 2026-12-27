// Package scripts holds tests for the host-side shell scripts.
package scripts

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type stubHost struct {
	t     *testing.T
	state string
	bin   string
	shell string // interpreter for the updater; "" = sh
}

func newStubHost(t *testing.T) *stubHost {
	t.Helper()
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}
	dir := t.TempDir()
	h := &stubHost{t: t, state: filepath.Join(dir, "state"), bin: filepath.Join(dir, "bin")}
	for _, d := range []string{filepath.Join(h.state, "c"), h.bin} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	stub, err := filepath.Abs("testdata/docker-stub.sh")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(stub, filepath.Join(h.bin, "docker")); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *stubHost) addContainer(id, name, image string, running bool) {
	h.t.Helper()
	h.addContainerLabels(id, name, image, running, "com.jarnis.honeypot=1")
}

func (h *stubHost) addContainerLabels(id, name, image string, running bool, labels string) {
	h.t.Helper()
	d := filepath.Join(h.state, "c", id)
	if err := os.MkdirAll(d, 0o755); err != nil {
		h.t.Fatal(err)
	}
	r := "false"
	if running {
		r = "true"
	}
	for f, v := range map[string]string{"name": name, "image": image, "running": r, "labels": labels} {
		if err := os.WriteFile(filepath.Join(d, f), []byte(v+"\n"), 0o644); err != nil {
			h.t.Fatal(err)
		}
	}
}

func (h *stubHost) field(id, f string) string {
	h.t.Helper()
	b, err := os.ReadFile(filepath.Join(h.state, "c", id, f))
	if err != nil {
		h.t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// run executes the updater against the stub; returns exit code and output.
func (h *stubHost) run(extraEnv ...string) (int, string) {
	h.t.Helper()
	shell := h.shell
	if shell == "" {
		shell = "sh"
	}
	cmd := exec.Command(shell, "jarnis-honeypot-update.sh")
	cmd.Env = append([]string{
		"PATH=" + h.bin + string(os.PathListSeparator) + os.Getenv("PATH"),
		"STUB_STATE=" + h.state,
		"STUB_IMAGE=ghcr.io/j-a-r-n-i-s/honeypot:latest",
		"STUB_NEW_ID=sha256:new",
		"LOCK_FILE=" + filepath.Join(h.state, "lock"),
		"TMPDIR=" + h.state,
		"HEALTH_WAIT=3",
	}, extraEnv...)
	out, err := cmd.CombinedOutput()
	code := 0
	if ee, ok := err.(*exec.ExitError); ok {
		code = ee.ExitCode()
	} else if err != nil {
		h.t.Fatal(err)
	}
	return code, string(out)
}

// Review follow-up: a half-done `docker create` leaves a container under the
// target name. Rollback removes it (it carries this attempt's unique
// com.jarnis.update-run label), so the old sensor gets its name back and runs.
func TestRollbackRemovesHalfCreatedContainer(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("old1", "jarnis-honeypot", "sha256:old", true)
	h.addContainerLabels("other", "unrelated", "sha256:x", true, "")

	code, out := h.run("STUB_CREATE_FAIL_LEAVE=1")
	if code == 0 {
		t.Fatalf("failed recreate must exit non-zero\n%s", out)
	}
	if h.field("old1", "name") != "jarnis-honeypot" || h.field("old1", "running") != "true" {
		t.Fatalf("old sensor not restored\n%s", out)
	}
	if !strings.Contains(out, "removed half-created container") || !strings.Contains(out, "previous container jarnis-honeypot restored") {
		t.Fatalf("missing log\n%s", out)
	}
	ents, _ := os.ReadDir(filepath.Join(h.state, "c"))
	if len(ents) != 2 {
		t.Fatalf("containers left: %v", ents)
	}
	if h.field("other", "running") != "true" {
		t.Fatal("unrelated container touched")
	}
}

// Issue #17: if renaming the old sensor back fails anyway, it must still be
// restarted (by ID) and the run must fail.
func TestRollbackStartsOldContainerWhenRenameBackFails(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("old1", "jarnis-honeypot", "sha256:old", true)

	code, out := h.run("STUB_CREATE_FAIL=1", "STUB_RENAME_FAIL_TO=jarnis-honeypot")
	if code == 0 {
		t.Fatalf("failed restore must exit non-zero\n%s", out)
	}
	if h.field("old1", "running") != "true" {
		t.Fatalf("old sensor left stopped\n%s", out)
	}
	if !strings.Contains(out, "NOT fully restored") || !strings.Contains(out, "restarted by ID") {
		t.Fatalf("log must say the restore is incomplete\n%s", out)
	}
}

// Issue #17: a stopped container with the current image under the name must
// not pass as "up to date" with exit 0 — unless ALLOW_STOPPED=1.
func TestStoppedUpToDateContainerFailsUnlessAllowed(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("c1", "jarnis-honeypot", "sha256:new", false)
	code, out := h.run()
	if code == 0 || !strings.Contains(out, "NOT running") || strings.Contains(out, "up to date jarnis-honeypot") {
		t.Fatalf("code=%d\n%s", code, out)
	}
	code, out = h.run("ALLOW_STOPPED=1")
	if code != 0 || !strings.Contains(out, "ALLOW_STOPPED=1") {
		t.Fatalf("ALLOW_STOPPED=1: code=%d\n%s", code, out)
	}
	if h.field("c1", "running") != "false" {
		t.Fatal("stopped sensor must not be started by the updater")
	}
}

func TestSuccessfulRecreateCarriesNoStaleRunLabel(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("old1", "jarnis-honeypot", "sha256:old", true)
	code, out := h.run()
	if code != 0 || !strings.Contains(out, "recreated jarnis-honeypot") {
		t.Fatalf("code=%d\n%s", code, out)
	}
	ents, _ := os.ReadDir(filepath.Join(h.state, "c"))
	if len(ents) != 1 || ents[0].Name() == "old1" {
		t.Fatalf("containers: %v", ents)
	}
	labels := h.field(ents[0].Name(), "labels")
	if strings.Count(labels, "com.jarnis.update-run=") != 1 {
		t.Fatalf("labels %q", labels)
	}
}

func TestUpToDateRunningContainerExitsZero(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("c1", "jarnis-honeypot", "sha256:new", true)
	code, out := h.run()
	if code != 0 || !strings.Contains(out, "up to date jarnis-honeypot") {
		t.Fatalf("code=%d\n%s", code, out)
	}
}

func TestRollbackRestoresNameAndStartsOnCleanFailure(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("old1", "jarnis-honeypot", "sha256:old", true)
	code, out := h.run("STUB_CREATE_FAIL=1")
	if code == 0 {
		t.Fatalf("failed recreate must exit non-zero\n%s", out)
	}
	if h.field("old1", "name") != "jarnis-honeypot" || h.field("old1", "running") != "true" {
		t.Fatalf("old sensor not restored: name=%s running=%s\n%s", h.field("old1", "name"), h.field("old1", "running"), out)
	}
	if !strings.Contains(out, "previous container jarnis-honeypot restored") {
		t.Fatalf("missing restore log\n%s", out)
	}
}

// P19: a stopped sensor on an old image is recreated onto the new image but
// left stopped (never started, no health gate); the old container is removed
// and the run passes. The next run applies the ALLOW_STOPPED check.
func TestStoppedOutdatedContainerIsRecreatedButLeftStopped(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("old1", "jarnis-honeypot", "sha256:old", false)
	code, out := h.run()
	if code != 0 || !strings.Contains(out, "recreated jarnis-honeypot (sha256:new) — left stopped, as it was") {
		t.Fatalf("code=%d\n%s", code, out)
	}
	ents, _ := os.ReadDir(filepath.Join(h.state, "c"))
	if len(ents) != 1 || ents[0].Name() == "old1" {
		t.Fatalf("containers: %v", ents)
	}
	id := ents[0].Name()
	if h.field(id, "name") != "jarnis-honeypot" || h.field(id, "image") != "sha256:new" || h.field(id, "running") != "false" {
		t.Fatalf("new container: name=%s image=%s running=%s", h.field(id, "name"), h.field(id, "image"), h.field(id, "running"))
	}
	calls, _ := os.ReadFile(filepath.Join(h.state, "calls.log"))
	if strings.Contains("\n"+string(calls), "\nstart ") {
		t.Fatalf("updater must not start a stopped sensor; calls:\n%s", calls)
	}
	code, out = h.run()
	if code == 0 || !strings.Contains(out, "NOT running") {
		t.Fatalf("second run without ALLOW_STOPPED: code=%d\n%s", code, out)
	}
	code, out = h.run("ALLOW_STOPPED=1")
	if code != 0 || !strings.Contains(out, "ALLOW_STOPPED=1") {
		t.Fatalf("second run with ALLOW_STOPPED=1: code=%d\n%s", code, out)
	}
}

// P19: rollback of a stopped sensor gives it its name back and leaves it
// stopped.
func TestRollbackLeavesStoppedContainerStopped(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("old1", "jarnis-honeypot", "sha256:old", false)
	code, out := h.run("STUB_CREATE_FAIL=1")
	if code == 0 || !strings.Contains(out, "previous container jarnis-honeypot restored") {
		t.Fatalf("code=%d\n%s", code, out)
	}
	if h.field("old1", "name") != "jarnis-honeypot" || h.field("old1", "running") != "false" {
		t.Fatalf("old sensor: name=%s running=%s\n%s", h.field("old1", "name"), h.field("old1", "running"), out)
	}
}

func (h *stubHost) setFile(id, name, content string) {
	h.t.Helper()
	if err := os.WriteFile(filepath.Join(h.state, "c", id, name), []byte(content), 0o644); err != nil {
		h.t.Fatal(err)
	}
}

func (h *stubHost) containerIDs() []string {
	h.t.Helper()
	ents, err := os.ReadDir(filepath.Join(h.state, "c"))
	if err != nil {
		h.t.Fatal(err)
	}
	ids := make([]string, 0, len(ents))
	for _, e := range ents {
		if e.IsDir() {
			ids = append(ids, e.Name())
		}
	}
	return ids
}

// Issue #22: a paused sensor (Running=true, Paused=true) is recreated onto
// the new image and left stopped, the same as a sensor that was stopped.
func TestPausedSensorIsRecreatedButNotStarted(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("old1", "jarnis-honeypot", "sha256:old", true)
	h.setFile("old1", "paused", "true\n")

	code, out := h.run()
	if code != 0 || !strings.Contains(out, "left stopped") || !strings.Contains(out, "paused") {
		t.Fatalf("code=%d\n%s", code, out)
	}
	ids := h.containerIDs()
	if len(ids) != 1 || ids[0] == "old1" {
		t.Fatalf("containers: %v\n%s", ids, out)
	}
	id := ids[0]
	if h.field(id, "name") != "jarnis-honeypot" || h.field(id, "image") != "sha256:new" || h.field(id, "running") != "false" {
		t.Fatalf("new container: name=%s image=%s running=%s", h.field(id, "name"), h.field(id, "image"), h.field(id, "running"))
	}
	if strings.Contains("\n"+h.calls(), "\nstart ") {
		t.Fatalf("updater started a paused sensor; calls:\n%s", h.calls())
	}
}

// Issue #22: the up-to-date check must not treat a paused sensor as running.
func TestPausedUpToDateSensorFailsUnlessAllowed(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("c1", "jarnis-honeypot", "sha256:new", true)
	h.setFile("c1", "paused", "true\n")

	code, out := h.run()
	if code == 0 || !strings.Contains(out, "NOT running") || !strings.Contains(out, "paused") || strings.Contains(out, "up to date jarnis-honeypot") {
		t.Fatalf("code=%d\n%s", code, out)
	}
	if h.field("c1", "running") != "true" {
		t.Fatal("up-to-date check must not stop or start a paused sensor")
	}
	code, out = h.run("ALLOW_STOPPED=1")
	if code != 0 || !strings.Contains(out, "ALLOW_STOPPED=1") || !strings.Contains(out, "paused") {
		t.Fatalf("ALLOW_STOPPED=1: code=%d\n%s", code, out)
	}
}

// Issue #22: rolling back a paused sensor must not start it.
func TestPausedRollbackDoesNotStartSensor(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("old1", "jarnis-honeypot", "sha256:old", true)
	h.setFile("old1", "paused", "true\n")

	code, out := h.run("STUB_CREATE_FAIL=1")
	if code == 0 || !strings.Contains(out, "previous container jarnis-honeypot restored") {
		t.Fatalf("code=%d\n%s", code, out)
	}
	if h.field("old1", "name") != "jarnis-honeypot" || h.field("old1", "running") != "false" {
		t.Fatalf("paused sensor after rollback: name=%s running=%s\n%s", h.field("old1", "name"), h.field("old1", "running"), out)
	}
	if strings.Contains("\n"+h.calls(), "\nstart ") {
		t.Fatalf("rollback started a paused sensor; calls:\n%s", h.calls())
	}
}

// Issue #22: a stopped sensor with no state mount keeps the previous
// container when the host-key copy fails. The previous container stays
// under <name>.jarnis-prev.<pid> and the run exits non-zero.
func TestStoppedKeyCopyFailureKeepsPreviousContainer(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("old1", "jarnis-honeypot", "sha256:old", false)
	h.setFile("old1", "mounts", "")

	code, out := h.run()
	if code == 0 || !strings.Contains(out, "host key") || !strings.Contains(out, "not removed") {
		t.Fatalf("code=%d\n%s", code, out)
	}
	if _, err := os.Stat(filepath.Join(h.state, "c", "old1")); err != nil {
		t.Fatalf("previous container was removed\n%s", out)
	}
	name := h.field("old1", "name")
	if !strings.HasPrefix(name, "jarnis-honeypot.jarnis-prev.") {
		t.Fatalf("previous container name %q\n%s", name, out)
	}
	for _, line := range strings.Split(h.calls(), "\n") {
		if strings.HasPrefix(line, "rm ") {
			t.Fatalf("docker rm of the previous container: %q\n%s", line, out)
		}
	}
}

func assertCommitSignalKeptNewContainer(t *testing.T, h *stubHost, code int, out string, wantRunning string) {
	t.Helper()
	if code == 0 || !strings.Contains(out, "interrupted") || strings.Contains(out, "restoring") {
		t.Fatalf("code=%d\n%s", code, out)
	}
	var prev, fresh string
	for _, id := range h.containerIDs() {
		switch {
		case strings.Contains(h.field(id, "name"), ".jarnis-prev."):
			prev = id
		case h.field(id, "image") == "sha256:new":
			fresh = id
		}
	}
	if prev == "" || fresh == "" {
		t.Fatalf("prev=%q fresh=%q containers=%v\n%s", prev, fresh, h.containerIDs(), out)
	}
	if h.field(fresh, "name") != "jarnis-honeypot" || h.field(fresh, "running") != wantRunning {
		t.Fatalf("new container name=%s running=%s", h.field(fresh, "name"), h.field(fresh, "running"))
	}
	if h.field(prev, "image") == "sha256:new" {
		t.Fatal("previous container was replaced")
	}
}

// Issue #22: a signal between clearing RB_OLD/RB_NEW/RB_TOKEN and clearing
// RB_NAME must not roll the new container back. Running path.
func TestSignalDuringRunningCommitDoesNotRollBack(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("old1", "jarnis-honeypot", "sha256:old", true)
	code, out := h.run("STUB_SIGNAL_AT=commit")
	assertCommitSignalKeptNewContainer(t, h, code, out, "true")
}

// Issue #22: same commit-order gap on the stopped path.
func TestSignalDuringStoppedCommitDoesNotRollBack(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("old1", "jarnis-honeypot", "sha256:old", false)
	code, out := h.run("STUB_SIGNAL_AT=commit")
	assertCommitSignalKeptNewContainer(t, h, code, out, "false")
	if strings.Contains("\n"+h.calls(), "\nstart ") {
		t.Fatalf("stopped commit must not start the sensor; calls:\n%s", h.calls())
	}
}

// Issue #22: rollback() clears the rollback ids before RB_NAME. A signal
// in that gap must not enter rollback a second time.
func TestSignalDuringRollbackDoesNotReenter(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("old1", "jarnis-honeypot", "sha256:old", true)
	code, out := h.run("STUB_CREATE_FAIL=1", "STUB_SIGNAL_AT=commit")
	if code == 0 || !strings.Contains(out, "interrupted") || strings.Contains(out, "restoring") {
		t.Fatalf("code=%d\n%s", code, out)
	}
	if h.field("old1", "name") != "jarnis-honeypot" || h.field("old1", "running") != "true" {
		t.Fatalf("old sensor: name=%s running=%s\n%s", h.field("old1", "name"), h.field("old1", "running"), out)
	}
}

// Issue #22: the Safe replace paragraph distinguishes a running sensor
// (HEALTH_WAIT) from a stopped one (no health gate).
func TestReadmeSafeReplaceDistinguishesStoppedSensors(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	const marker = "**Safe replace**:"
	i := strings.Index(string(b), marker)
	if i < 0 {
		t.Fatal("Safe replace bullet missing")
	}
	rest := string(b)[i:]
	bullet := rest
	if j := strings.Index(rest, "\n- "); j > 0 {
		bullet = rest[:j]
	}
	if !strings.Contains(bullet, "HEALTH_WAIT") || !strings.Contains(bullet, "stopped") || !strings.Contains(strings.ToLower(bullet), "no health gate") {
		t.Fatalf("Safe replace bullet must distinguish running and stopped sensors:\n%s", bullet)
	}
}

func (h *stubHost) prepareNoStateMount(id, name, image string, running bool) {
	h.t.Helper()
	h.addContainer(id, name, image, running)
	h.setFile(id, "mounts", "")
}

// Issue #22: rollback removes a state volume only when this run created it
// and it is still empty and unused.
func TestRollbackRemovesNewEmptyStateVolume(t *testing.T) {
	h := newStubHost(t)
	h.prepareNoStateMount("old1", "jarnis-honeypot", "sha256:old", true)
	vol := filepath.Join(h.state, "v", "jarnis-honeypot-state")

	code, out := h.run("STUB_START_FAIL=1")
	if code == 0 || !strings.Contains(out, "removed empty state volume") {
		t.Fatalf("code=%d\n%s", code, out)
	}
	if h.field("old1", "name") != "jarnis-honeypot" || h.field("old1", "running") != "true" {
		t.Fatalf("old sensor not restored\n%s", out)
	}
	if _, err := os.Stat(vol); !os.IsNotExist(err) {
		t.Fatalf("empty volume created by this run still present: %v\n%s", err, out)
	}
}

// Issue #22: a state volume that already existed is never removed.
func TestRollbackKeepsPreexistingStateVolume(t *testing.T) {
	h := newStubHost(t)
	h.prepareNoStateMount("old1", "jarnis-honeypot", "sha256:old", true)
	vol := filepath.Join(h.state, "v", "jarnis-honeypot-state")
	if err := os.MkdirAll(vol, 0o755); err != nil {
		t.Fatal(err)
	}

	code, out := h.run("STUB_START_FAIL=1")
	if code == 0 || !strings.Contains(out, "existed before this run") {
		t.Fatalf("code=%d\n%s", code, out)
	}
	if _, err := os.Stat(vol); err != nil {
		t.Fatalf("pre-existing volume was removed: %v\n%s", err, out)
	}
	for _, line := range strings.Split(h.calls(), "\n") {
		if strings.HasPrefix(line, "volume rm ") {
			t.Fatalf("docker volume rm on a pre-existing volume: %q\n%s", line, out)
		}
	}
}

// Issue #22: a state volume this run created is kept when it is not empty.
func TestRollbackKeepsNonEmptyStateVolume(t *testing.T) {
	h := newStubHost(t)
	h.prepareNoStateMount("old1", "jarnis-honeypot", "sha256:old", true)
	vol := filepath.Join(h.state, "v", "jarnis-honeypot-state")

	code, out := h.run("STUB_START_FAIL=1", "STUB_VOLUME_NONEMPTY=1")
	if code == 0 || !strings.Contains(out, "not empty") {
		t.Fatalf("code=%d\n%s", code, out)
	}
	if _, err := os.Stat(filepath.Join(vol, "ssh_host_ecdsa")); err != nil {
		t.Fatalf("non-empty volume was removed: %v\n%s", err, out)
	}
	for _, line := range strings.Split(h.calls(), "\n") {
		if strings.HasPrefix(line, "volume rm ") {
			t.Fatalf("docker volume rm on a non-empty volume: %q\n%s", line, out)
		}
	}
}

// Issue #22: rollback must not remove the original container when `docker ps`
// returns a short id and RB_OLD is the full id.
func TestRollbackComparesFullContainerIDs(t *testing.T) {
	h := newStubHost(t)
	const fullID = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	h.addContainer(fullID, "jarnis-honeypot", "sha256:old", true)

	code, out := h.run("STUB_CREATE_FAIL_LEAVE=1", "STUB_PS_FILTER_SHORT=1", "STUB_MIRROR_RUN_LABEL=1")
	if code == 0 || !strings.Contains(out, "removed half-created container") || !strings.Contains(out, "previous container jarnis-honeypot restored") {
		t.Fatalf("code=%d\n%s", code, out)
	}
	if _, err := os.Stat(filepath.Join(h.state, "c", fullID)); err != nil {
		t.Fatalf("original container was removed\n%s", out)
	}
	if h.field(fullID, "name") != "jarnis-honeypot" || h.field(fullID, "running") != "true" {
		t.Fatalf("original container: name=%s running=%s\n%s", h.field(fullID, "name"), h.field(fullID, "running"), out)
	}
}

func (h *stubHost) soleCreateArgs() string {
	h.t.Helper()
	ids := h.containerIDs()
	if len(ids) != 1 {
		h.t.Fatalf("want 1 container, got %v", ids)
	}
	b, err := os.ReadFile(filepath.Join(h.state, "c", ids[0], "create_args"))
	if err != nil {
		h.t.Fatal(err)
	}
	return string(b)
}

func assertNoDockerMutation(t *testing.T, calls string) {
	t.Helper()
	for _, line := range strings.Split(calls, "\n") {
		for _, cmd := range []string{"stop ", "create ", "rename ", "rm ", "start "} {
			if strings.HasPrefix(line, cmd) {
				t.Fatalf("docker %s while the container should have been left untouched:\n%s", cmd, calls)
			}
		}
	}
}

// Issue #45: an old binding 9022->9022 and a new image that only exposes
// 22/tcp must not be recreated as 9022->9022 (nothing in the image listens
// there). The pairing is unique, so the host port stays and the container
// port becomes the exposed port.
func TestHighContainerPortIsRewrittenToExposedPort(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("old1", "jarnis-honeypot", "sha256:old", true)
	h.setFile("old1", "ports", "|9022|9022/tcp\n")

	code, out := h.run("STUB_EXPOSED_PORTS=22/tcp")
	if code != 0 || !strings.Contains(out, "recreated jarnis-honeypot") {
		t.Fatalf("code=%d\n%s", code, out)
	}
	args := h.soleCreateArgs()
	if !strings.Contains(args, "-p\n9022:22/tcp\n") || strings.Contains(args, "9022/tcp") {
		t.Fatalf("dead mapping: host 9022 must reach exposed 22/tcp, not container port 9022\ncreate args:\n%s\nupdater:\n%s", args, out)
	}
	if strings.Contains(out, "keeping the container") {
		t.Fatalf("unique mapping must rewrite, not abort\n%s", out)
	}
	if !strings.Contains(out, "9022/tcp -> 22/tcp") || !strings.Contains(out, "host=9022") {
		t.Fatalf("rewrite log missing\n%s", out)
	}
	id := h.containerIDs()[0]
	if id == "old1" || h.field(id, "image") != "sha256:new" || h.field(id, "running") != "true" || h.field(id, "name") != "jarnis-honeypot" {
		t.Fatalf("new container id=%s image=%s running=%s name=%s", id, h.field(id, "image"), h.field(id, "running"), h.field(id, "name"))
	}
}

// Issue #45: identical container ports are copied as they are today.
func TestMatchingExposedPortsRecreateUnchanged(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("old1", "jarnis-honeypot", "sha256:old", true)
	h.setFile("old1", "ports", "|9022|22/tcp\n|9023|23/tcp\n|9080|8080/tcp\n")

	code, out := h.run("STUB_EXPOSED_PORTS=22/tcp,23/tcp,8080/tcp")
	if code != 0 || !strings.Contains(out, "recreated jarnis-honeypot") {
		t.Fatalf("code=%d\n%s", code, out)
	}
	if strings.Contains(out, "rewritten port binding") || strings.Contains(out, "keeping the container") {
		t.Fatalf("matching ports must recreate without a rewrite or abort\n%s", out)
	}
	args := h.soleCreateArgs()
	for _, spec := range []string{"-p\n9022:22/tcp\n", "-p\n9023:23/tcp\n", "-p\n9080:8080/tcp\n"} {
		if !strings.Contains(args, spec) {
			t.Fatalf("missing %q in create args:\n%s", spec, args)
		}
	}
	if strings.Contains(args, "|") {
		t.Fatalf("raw binding leaked into docker create:\n%s", args)
	}
}

// December 2026: the image moved from 8080/8443 to 80/443. A sensor with all
// eleven ports has two stale ports, which the unique pairing cannot solve.
func TestOldWebPortsMoveToRealPorts(t *testing.T) {
	const exposed = "STUB_EXPOSED_PORTS=22/tcp,23/tcp,80/tcp,443/tcp,25/tcp,587/tcp"
	cases := []struct {
		name  string
		ports string
		want  []string
	}{
		{"both", "|9022|22/tcp\n|9080|8080/tcp\n|9443|8443/tcp\n|9025|25/tcp\n", []string{"9022:22/tcp", "9080:80/tcp", "9443:443/tcp", "9025:25/tcp"}},
		{"http-only", "|22|22/tcp\n|23|23/tcp\n|80|8080/tcp\n", []string{"22:22/tcp", "23:23/tcp", "80:80/tcp"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newStubHost(t)
			h.addContainer("old1", "jarnis-honeypot", "sha256:old", true)
			h.setFile("old1", "ports", tc.ports)
			code, out := h.run(exposed)
			if code != 0 || !strings.Contains(out, "recreated jarnis-honeypot") || !strings.Contains(out, "8080/tcp -> 80/tcp") {
				t.Fatalf("code=%d\n%s", code, out)
			}
			args := h.soleCreateArgs()
			for _, spec := range tc.want {
				if !strings.Contains(args, "-p\n"+spec+"\n") {
					t.Fatalf("missing %q in create args:\n%s", spec, args)
				}
			}
			if strings.Contains(args, ":8080/tcp") || strings.Contains(args, ":8443/tcp") {
				t.Fatalf("old container port kept:\n%s", args)
			}
		})
	}
}

// Issue #45: 9022/9023/9080 versus 22/23/8080 has no unique pairing.
// The old container stays; nothing is stopped or created.
func TestAmbiguousExposedPortsKeepOldContainer(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("old1", "jarnis-honeypot", "sha256:old", true)
	h.setFile("old1", "ports", "|9022|9022/tcp\n|9023|9023/tcp\n|9080|9080/tcp\n")

	code, out := h.run("STUB_EXPOSED_PORTS=22/tcp,23/tcp,8080/tcp")
	if code == 0 || !strings.Contains(out, "no unique mapping") || !strings.Contains(out, "keeping the container") {
		t.Fatalf("code=%d\n%s", code, out)
	}
	if !strings.Contains(out, "9022/tcp") || !strings.Contains(out, "22/tcp") {
		t.Fatalf("log must name both port lists\n%s", out)
	}
	if h.field("old1", "name") != "jarnis-honeypot" || h.field("old1", "running") != "true" || h.field("old1", "image") != "sha256:old" {
		t.Fatalf("old sensor was touched: name=%s running=%s image=%s", h.field("old1", "name"), h.field("old1", "running"), h.field("old1", "image"))
	}
	assertNoDockerMutation(t, h.calls())
}

// Issue #45: a host address on the rewritten binding stays in front of the
// unchanged host port.
func TestPortRewriteKeepsHostAddress(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("old1", "jarnis-honeypot", "sha256:old", true)
	h.setFile("old1", "ports", "127.0.0.1|9022|9022/tcp\n")

	code, out := h.run("STUB_EXPOSED_PORTS=22/tcp")
	if code != 0 || !strings.Contains(out, "9022/tcp -> 22/tcp") || !strings.Contains(out, "host=127.0.0.1:9022") {
		t.Fatalf("code=%d\n%s", code, out)
	}
	args := h.soleCreateArgs()
	if !strings.Contains(args, "-p\n127.0.0.1:9022:22/tcp\n") || strings.Contains(args, "9022/tcp") {
		t.Fatalf("create args:\n%s", args)
	}
}

// Issue #45: one binding already names an exposed port; the other stale
// port is the only one left, so it is rewritten and its neighbor stays.
func TestOneStalePortRewrittenBesideMatchingBinding(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("old1", "jarnis-honeypot", "sha256:old", true)
	h.setFile("old1", "ports", "|9022|22/tcp\n|9023|9023/tcp\n")

	code, out := h.run("STUB_EXPOSED_PORTS=22/tcp,23/tcp")
	if code != 0 || !strings.Contains(out, "9023/tcp -> 23/tcp") || !strings.Contains(out, "host=9023") {
		t.Fatalf("code=%d\n%s", code, out)
	}
	if strings.Contains(out, "9022/tcp ->") {
		t.Fatalf("matching binding was rewritten\n%s", out)
	}
	args := h.soleCreateArgs()
	if !strings.Contains(args, "-p\n9022:22/tcp\n") || !strings.Contains(args, "-p\n9023:23/tcp\n") || strings.Contains(args, "9023/tcp") {
		t.Fatalf("create args:\n%s", args)
	}
}

// Issue #45: tcp must not be rewritten onto the only exposed udp port.
func TestExposedPortProtocolMismatchKeepsContainer(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("old1", "jarnis-honeypot", "sha256:old", true)
	h.setFile("old1", "ports", "|9022|9022/tcp\n")

	code, out := h.run("STUB_EXPOSED_PORTS=22/udp")
	if code == 0 || !strings.Contains(out, "no unique mapping") || !strings.Contains(out, "keeping the container") {
		t.Fatalf("code=%d\n%s", code, out)
	}
	if h.field("old1", "name") != "jarnis-honeypot" || h.field("old1", "running") != "true" {
		t.Fatalf("old sensor: name=%s running=%s", h.field("old1", "name"), h.field("old1", "running"))
	}
	assertNoDockerMutation(t, h.calls())
}

// Issue #45: several host ports published to the same stale container port
// all move to the single unused exposed port. The host ports stay.
func TestDuplicateHostPortsFollowTheSingleExposedPort(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("old1", "jarnis-honeypot", "sha256:old", true)
	h.setFile("old1", "ports", "127.0.0.1|9022|9022/tcp\n|9122|9022/tcp\n")

	code, out := h.run("STUB_EXPOSED_PORTS=22/tcp")
	if code != 0 {
		t.Fatalf("code=%d\n%s", code, out)
	}
	args := h.soleCreateArgs()
	if !strings.Contains(args, "-p\n127.0.0.1:9022:22/tcp\n") || !strings.Contains(args, "-p\n9122:22/tcp\n") || strings.Contains(args, "9022/tcp") {
		t.Fatalf("create args:\n%s\nupdater:\n%s", args, out)
	}
}

// Canary digest / token values for image-env tests (never real host secrets).
const (
	stubRepoDigestHex = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	stubRepoDigest    = "sha256:" + stubRepoDigestHex
	stubRepoDigestRef = "ghcr.io/j-a-r-n-i-s/honeypot@" + stubRepoDigest
	imageEnvToken     = "hpt_CANARY_TOKEN_image_env_0123456789abcdef"
	imageEnvCode      = "hpi_CANARY_CODE_image_env_0123456789abcdef"
)

func (h *stubHost) soleEnvFile() string {
	h.t.Helper()
	ids := h.containerIDs()
	if len(ids) != 1 {
		h.t.Fatalf("want 1 container, got %v", ids)
	}
	b, err := os.ReadFile(filepath.Join(h.state, "c", ids[0], "env"))
	if err != nil {
		h.t.Fatal(err)
	}
	return string(b)
}

// TestUpdateRecreateSetsImageEnv (T4): recreate passes -e JARNIS_IMAGE_REF and
// -e JARNIS_IMAGE_DIGEST from IMAGE / RepoDigest.
func TestUpdateRecreateSetsImageEnv(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("old1", "jarnis-honeypot", "sha256:old", true)

	image := "ghcr.io/j-a-r-n-i-s/honeypot:latest"
	code, out := h.run(
		"STUB_IMAGE="+image,
		"IMAGE="+image,
		"STUB_REPO_DIGEST="+stubRepoDigestRef,
		"LOG_FILE="+filepath.Join(h.state, "update.log"),
	)
	if code != 0 || !strings.Contains(out, "recreated jarnis-honeypot") {
		t.Fatalf("code=%d\n%s", code, out)
	}
	args := "\n" + h.soleCreateArgs() + "\n"
	wantRef := "\n-e\nJARNIS_IMAGE_REF=" + image + "\n"
	wantDig := "\n-e\nJARNIS_IMAGE_DIGEST=" + stubRepoDigest + "\n"
	if !strings.Contains(args, wantRef) {
		t.Fatalf("missing %q in create args:%s", strings.TrimSpace(wantRef), args)
	}
	if !strings.Contains(args, wantDig) {
		t.Fatalf("missing %q in create args:%s", strings.TrimSpace(wantDig), args)
	}
}

// TestUpdateRecreateKeepsOtherEnvAndHidesSecrets (T5): other env preserved,
// old JARNIS_IMAGE_* replaced (not duplicated), token/code never in output.
func TestUpdateRecreateKeepsOtherEnvAndHidesSecrets(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("old1", "jarnis-honeypot", "sha256:old", true)

	oldDigest := "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	envPath := filepath.Join(h.state, "old.env")
	envBody := "HONEYPOT_TOKEN=" + imageEnvToken + "\n" +
		"HONEYPOT_CODE=" + imageEnvCode + "\n" +
		"EXTRA_KEEP=canary-extra\n" +
		"JARNIS_IMAGE_REF=old.example/honeypot:v0\n" +
		"JARNIS_IMAGE_DIGEST=" + oldDigest + "\n"
	if err := os.WriteFile(envPath, []byte(envBody), 0o600); err != nil {
		t.Fatal(err)
	}

	image := "ghcr.io/j-a-r-n-i-s/honeypot:latest"
	logFile := filepath.Join(h.state, "update.log")
	code, out := h.run(
		"NAME=jarnis-honeypot",
		"ENV_FILE="+envPath,
		"STUB_IMAGE="+image,
		"IMAGE="+image,
		"STUB_REPO_DIGEST="+stubRepoDigestRef,
		"LOG_FILE="+logFile,
	)
	if code != 0 || !strings.Contains(out, "recreated jarnis-honeypot") {
		t.Fatalf("code=%d\n%s", code, out)
	}

	env := h.soleEnvFile()
	if !strings.Contains(env, "HONEYPOT_TOKEN="+imageEnvToken) {
		t.Fatalf("token missing from env-file:\n%s", env)
	}
	if !strings.Contains(env, "HONEYPOT_CODE="+imageEnvCode) {
		t.Fatalf("code missing from env-file:\n%s", env)
	}
	if !strings.Contains(env, "EXTRA_KEEP=canary-extra") {
		t.Fatalf("EXTRA_KEEP missing from env-file:\n%s", env)
	}
	if strings.Contains(env, "old.example/honeypot:v0") || strings.Contains(env, oldDigest) {
		t.Fatalf("old JARNIS_IMAGE_* left in env-file:\n%s", env)
	}
	if strings.Count(env, "JARNIS_IMAGE_REF=") > 1 || strings.Count(env, "JARNIS_IMAGE_DIGEST=") > 1 {
		t.Fatalf("duplicate JARNIS_IMAGE_* in env-file:\n%s", env)
	}

	args := "\n" + h.soleCreateArgs() + "\n"
	if !strings.Contains(args, "\n-e\nJARNIS_IMAGE_REF="+image+"\n") {
		t.Fatalf("missing new IMAGE ref -e in create args:%s", args)
	}
	if !strings.Contains(args, "\n-e\nJARNIS_IMAGE_DIGEST="+stubRepoDigest+"\n") {
		t.Fatalf("missing new digest -e in create args:%s", args)
	}
	if strings.Count(args, "JARNIS_IMAGE_REF=") != 1 || strings.Count(args, "JARNIS_IMAGE_DIGEST=") != 1 {
		t.Fatalf("duplicate image env in create args:%s", args)
	}

	logBytes, _ := os.ReadFile(logFile)
	blob := out + string(logBytes)
	for _, secret := range []string{imageEnvToken, imageEnvCode, "hpt_CANARY_TOKEN_image_env", "hpi_CANARY_CODE_image_env"} {
		if strings.Contains(blob, secret) {
			t.Fatalf("secret %q leaked in output/log", secret)
		}
	}
}

// TestUpdateRecreateKeepsHardeningFlags (T6): recreate keeps hardening flags.
func TestUpdateRecreateKeepsHardeningFlags(t *testing.T) {
	h := newStubHost(t)
	h.addContainer("old1", "jarnis-honeypot", "sha256:old", true)
	code, out := h.run()
	if code != 0 || !strings.Contains(out, "recreated jarnis-honeypot") {
		t.Fatalf("code=%d\n%s", code, out)
	}
	args := "\n" + h.soleCreateArgs() + "\n"
	for _, flag := range []string{
		"--restart\nunless-stopped",
		"--memory\n64m",
		"--cpus\n0.25",
		"--pids-limit\n64",
		"--read-only",
		"--cap-drop\nALL",
		"--security-opt\nno-new-privileges:true",
		"--tmpfs\n/tmp:size=8m,mode=1777",
		"-v\njarnis-honeypot-state:/var/lib/jarnis-honeypot",
		"-p\n2222:22/tcp",
	} {
		if !strings.Contains(args, "\n"+flag+"\n") {
			t.Fatalf("missing hardening/carry flag %q in create args:%s\nupdater:\n%s", flag, args, out)
		}
	}
}
