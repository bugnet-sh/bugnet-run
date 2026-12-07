package runner_test

import (
	"bytes"
	"errors"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bugnet-sh/bugnet-run/frame"
)

// runExit runs path with args and returns its exit code, its frames and its stderr
func runExit(t *testing.T, path string, args ...string) (int, []frame.Frame, string) {
	t.Helper()
	cmd := exec.Command(path, args...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	code := 0
	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatal(err)
		}
		code = exit.ExitCode()
	}
	var frames []frame.Frame
	dec := frame.NewDecoder(bytes.NewReader(stdout.Bytes()))
	for {
		f, err := dec.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("stdout %q: %v", stdout.Bytes(), err)
		}
		frames = append(frames, f)
	}
	return code, frames, stderr.String()
}

func TestInitRunsOnlyAsPID1(t *testing.T) {
	code, frames, stderr := runExit(t, binPath, "init")
	if code != 2 || len(frames) != 1 || frames[0].Reason != frame.ReasonBadArgs {
		t.Fatalf("init off PID 1 exited %d with %+v", code, frames)
	}
	if !strings.Contains(stderr, "PID 1") {
		t.Fatalf("stderr %q does not say why", stderr)
	}
	if code, _, _ := runExit(t, binPath, "init", "--root", "/"); code != 2 {
		t.Fatalf("init with a flag exited %d, want 2", code)
	}
}

// The kernel passes init the words of its command line it does not know, which init ignores
func TestBugnetInitNameRunsInit(t *testing.T) {
	link := filepath.Join(t.TempDir(), "bugnet-init")
	if err := os.Symlink(binPath, link); err != nil {
		t.Fatal(err)
	}
	code, frames, stderr := runExit(t, link, "splash", "single")
	if code != 2 || len(frames) != 1 || frames[0].Reason != frame.ReasonBadArgs {
		t.Fatalf("bugnet-init off PID 1 exited %d with %+v", code, frames)
	}
	if !strings.Contains(stderr, "init runs only as PID 1") {
		t.Fatalf("bugnet-init did not run init: stderr %q", stderr)
	}
	if code, _, _ := runExit(t, binPath, "ping"); code != 0 {
		t.Fatalf("bugnet-run under its own name answered ping with %d", code)
	}
}

// Docker's seccomp refuses AF_VSOCK, so the agent fails at once and init must start it again
func TestContainerBugnetInitAsPID1(t *testing.T) {
	needDocker(t)
	bin := linuxBuild(t)
	tree := t.TempDir()
	lib := filepath.Join(tree, "usr/local/lib/bugnet")
	for _, dir := range []string{lib, filepath.Join(tree, "usr/sbin")} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	b, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(lib, "bugnet-run"), b, 0o755); err != nil {
		t.Fatal(err)
	}
	// Debian 12 links /sbin to usr/sbin, as the self image does
	if err := os.Symlink("/usr/local/lib/bugnet/bugnet-run",
		filepath.Join(tree, "usr/sbin/bugnet-init")); err != nil {
		t.Fatal(err)
	}
	// Init must raise the hard limit too, beyond what the container starts with
	id := docker(t, "create", "--cap-add", "SYS_ADMIN", "--cap-add", "SYS_RESOURCE",
		"--security-opt", "apparmor=unconfined", "--ulimit", "nofile=1024:4096", "debian:12",
		"/sbin/bugnet-init")
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() })
	docker(t, "cp", tree+"/.", id+":/")
	docker(t, "start", id)

	var logs string
	waitFor(t, 5*time.Second, func() bool {
		out, _ := exec.Command("docker", "logs", id).CombinedOutput()
		logs = string(out)
		return strings.Count(logs, "bugnet-init: agent pid ") >= 2
	})
	if strings.Contains(logs, "unknown subcommand") || !strings.Contains(logs, "bugnet-run: ") {
		t.Fatalf("the agent did not run as bugnet-run agent:\n%s", logs)
	}
	eq(t, inContainer(t, id, `tr '\0' ' ' < /proc/1/cmdline`), "/sbin/bugnet-init")
	eq(t, inContainer(t, id, "cat /proc/1/oom_score_adj"), "-1000")
	eq(t, inContainer(t, id, "awk '/^Max open files/ {print $4, $5}' /proc/1/limits"),
		"1048576 1048576")
	eq(t, inContainer(t, id, "hostname"), "bugnet")
	eq(t, inContainer(t, id, "stat -f -c %T /run"), "tmpfs")
	eq(t, inContainer(t, id, "stat -c %a /run/lock"), "1777")
	// /tmp stays on the root filesystem, the container's own here
	if fs := inContainer(t, id, "stat -f -c %T /tmp"); fs == "tmpfs" {
		t.Fatalf("init mounted %s on /tmp", fs)
	}
	inContainer(t, id, "test ! -e /run/systemd/system")
	eq(t, docker(t, "inspect", "-f", "{{.State.Running}}", id), "true")
}
