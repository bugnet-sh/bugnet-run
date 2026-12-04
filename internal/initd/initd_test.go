package initd_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/bugnet-sh/bugnet-run/internal/initd"
	"github.com/bugnet-sh/bugnet-run/internal/sandbox"
)

func TestMountPlan(t *testing.T) {
	plan := initd.GuestPlan()
	want := []struct{ target, fstype string }{
		{"/proc", "proc"}, {"/sys", "sysfs"}, {"/dev", "devtmpfs"}, {"/dev/pts", "devpts"},
		{"/dev/shm", "tmpfs"}, {"/run", "tmpfs"}, {"/tmp", "tmpfs"},
		{"/sys/fs/cgroup", "cgroup2"},
	}
	var got []string
	for _, m := range plan.Mounts {
		got = append(got, m.FSType+" on "+m.Target)
	}
	if len(plan.Mounts) != len(want) {
		t.Fatalf("the plan mounts %q, want %d mounts", got, len(want))
	}
	for i, w := range want {
		m := plan.Mounts[i]
		if m.Target != w.target || m.FSType != w.fstype {
			t.Fatalf("mount %d is %s on %s, want %s on %s (plan %q)", i, m.FSType, m.Target,
				w.fstype, w.target, got)
		}
		if !m.NoSuid {
			t.Errorf("%s allows setuid", m.Target)
		}
	}
	// Builds and tests run programs they write under /tmp and in shared memory
	for _, m := range plan.Mounts {
		if (m.Target == "/tmp" || m.Target == "/dev/shm") && m.NoExec {
			t.Errorf("%s is noexec", m.Target)
		}
	}
	if !slices.Equal(plan.Links, []string{"lo"}) {
		t.Fatalf("the plan brings up %q, want lo", plan.Links)
	}
}

func TestDevLinks(t *testing.T) {
	want := map[string]string{
		"/dev/fd": "/proc/self/fd", "/dev/stdin": "/proc/self/fd/0",
		"/dev/stdout": "/proc/self/fd/1", "/dev/stderr": "/proc/self/fd/2",
	}
	got := map[string]string{}
	for _, s := range initd.GuestPlan().Symlinks {
		got[s.Path] = s.Target
	}
	if len(got) != len(want) {
		t.Fatalf("links %v, want %v", got, want)
	}
	for path, target := range want {
		if got[path] != target {
			t.Fatalf("%s points at %q, want %q", path, got[path], target)
		}
	}
}

func TestGuestStartsTheRunnersAgent(t *testing.T) {
	opt := initd.Guest()
	if !slices.Equal(opt.Agent, []string{sandbox.RunnerPath, "agent"}) {
		t.Fatalf("the guest's agent is %q", opt.Agent)
	}
	if opt.Root != "" || opt.Log != nil {
		t.Fatalf("the guest maps under %q with log %v", opt.Root, opt.Log)
	}
	hasPath := func(kv string) bool { return strings.HasPrefix(kv, "PATH=/") }
	if !slices.ContainsFunc(opt.Env, hasPath) {
		t.Fatalf("the agent's environment %q has no PATH", opt.Env)
	}
}

func TestRespawnBackoff(t *testing.T) {
	starts := filepath.Join(t.TempDir(), "starts")
	run(t, initd.Options{Agent: agent("echo x >> '" + starts + "'"), Log: os.Stderr})
	var seen []time.Time
	for end := time.Now().Add(2500 * time.Millisecond); time.Now().Before(end); {
		for n := lineCount(starts); len(seen) < n; {
			seen = append(seen, time.Now())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if len(seen) != 3 {
		t.Fatalf("an agent that exits at once started %d times in 2.5 s, want 3", len(seen))
	}
	for i := 1; i < len(seen); i++ {
		gap := seen[i].Sub(seen[i-1])
		if gap < 900*time.Millisecond || gap > 1400*time.Millisecond {
			t.Fatalf("start %d came %v after the one before, want about 1 s", i, gap)
		}
	}
}

func TestStopEndsTheAgent(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	r := run(t, initd.Options{Agent: agent("echo $$ > '" + pidFile + "'; exec sleep 60"),
		Log: os.Stderr})
	pid := waitPid(t, pidFile, 5*time.Second)
	began := time.Now()
	if code := r.stop(); code != 0 {
		t.Fatalf("init returned %d", code)
	}
	if d := time.Since(began); d > 3*time.Second {
		t.Fatalf("stopping took %v", d)
	}
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Fatalf("agent %d is still there after init returned: %v", pid, err)
	}
}

// Without its catch, each of these ends a Go process, and PID 1 ending panics the kernel
func TestSurvivesSignals(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "pid")
	r := run(t, initd.Options{Agent: agent("echo $$ > '" + pidFile + "'; exec sleep 60"),
		Log: os.Stderr})
	pid := waitPid(t, pidFile, 5*time.Second)
	for _, sig := range []syscall.Signal{syscall.SIGHUP, syscall.SIGINT, syscall.SIGQUIT,
		syscall.SIGTERM, syscall.SIGUSR1, syscall.SIGUSR2, syscall.SIGPIPE} {
		if err := syscall.Kill(os.Getpid(), sig); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(200 * time.Millisecond)
	select {
	case code := <-r.done:
		t.Fatalf("init returned %d on a signal", code)
	default:
	}
	if err := syscall.Kill(pid, 0); err != nil {
		t.Fatalf("the agent went on a signal to init: %v", err)
	}
	if got := waitPid(t, pidFile, time.Second); got != pid {
		t.Fatalf("the agent restarted as %d, want %d still running", got, pid)
	}
}

/* Helpers */

// agent is a shell agent running script
func agent(script string) []string {
	return []string{"/bin/sh", "-c", script}
}

type running struct {
	done chan int
	stop func() int
}

// run starts init with opt until the returned stop or the test's end
func run(t *testing.T, opt initd.Options) *running {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{done: make(chan int, 1)}
	go func() { r.done <- initd.Run(ctx, opt) }()
	var once sync.Once
	code := -1
	r.stop = func() int {
		once.Do(func() {
			cancel()
			select {
			case code = <-r.done:
			case <-time.After(10 * time.Second):
				t.Error("init did not return within 10 s of the cancel")
			}
		})
		return code
	}
	t.Cleanup(func() { r.stop() })
	return r
}

// waitPid waits for path to hold a pid and returns the last one written
func waitPid(t *testing.T, path string, d time.Duration) int {
	t.Helper()
	for end := time.Now().Add(d); ; {
		b, err := os.ReadFile(path)
		lines := strings.Fields(string(b))
		if err == nil && len(lines) > 0 {
			if pid, err := strconv.Atoi(lines[len(lines)-1]); err == nil && pid > 1 {
				return pid
			}
		}
		if time.Now().After(end) {
			t.Fatalf("no pid in %s within %v", path, d)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func lineCount(path string) int {
	b, _ := os.ReadFile(path)
	return bytes.Count(b, []byte("\n"))
}
