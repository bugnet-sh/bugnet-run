package initd

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bugnet-sh/bugnet-run/internal/sandbox"
)

// containerImage holds the test binary, which is static and needs nothing from the image
const containerImage = "debian:12"

// insideEnv marks a run of this package's test binary inside a container, where it is PID 1
const insideEnv = "BUGNET_INITD_IN_CONTAINER"

func inside() bool { return os.Getenv(insideEnv) == "1" }

// runInside runs one test of this package as PID 1 of a fresh container started with flags
func runInside(t *testing.T, test string, flags ...string) {
	t.Helper()
	if os.Getenv("BUGNET_TEST_DOCKER") != "1" {
		t.Skip("container tests run with BUGNET_TEST_DOCKER=1")
	}
	arch := dockerOut(t, "version", "--format", "{{.Server.Arch}}")
	bin := filepath.Join(t.TempDir(), "initd.test")
	build := exec.Command("go", "test", "-c", "-o", bin, ".")
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build for linux/%s: %v\n%s", arch, err, out)
	}
	args := append([]string{"create", "-e", insideEnv + "=1"}, flags...)
	args = append(args, containerImage, "/initd.test", "-test.run", "^"+test+"$", "-test.v",
		"-test.count", "1")
	id := dockerOut(t, args...)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() })
	dockerOut(t, "cp", bin, id+":/initd.test")
	out, err := exec.Command("docker", "start", "-a", id).CombinedOutput()
	t.Logf("inside the container:\n%s", out)
	if err != nil || !bytes.Contains(out, []byte("--- PASS: "+test)) {
		t.Fatalf("%s did not pass inside the container: %v", test, err)
	}
}

func dockerOut(t *testing.T, args ...string) string {
	t.Helper()
	out, err := exec.Command("docker", args...).Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			t.Fatalf("docker %s: %v\n%s", strings.Join(args, " "), err, exit.Stderr)
		}
		t.Fatalf("docker %s: %v", strings.Join(args, " "), err)
	}
	return strings.TrimSpace(string(out))
}

// A shell that forks a child and exits leaves that child to PID 1, which must reap it
func TestContainerReapsOrphans(t *testing.T) {
	if !inside() {
		runInside(t, "TestContainerReapsOrphans")
		return
	}
	pidIs1(t)
	orphanFile := filepath.Join(t.TempDir(), "orphan")
	script := "(sh -c 'echo $$ > " + orphanFile + "; sleep 0.5' &); exec sleep 600"
	start(t, Options{Agent: []string{"/bin/sh", "-c", script}, Log: os.Stderr})
	pid := readPid(t, orphanFile, 5*time.Second)
	adopted := false
	var zombie time.Time
	for end := time.Now().Add(5 * time.Second); ; {
		ppid, state, ok := procStat(pid)
		if !ok {
			break
		}
		adopted = adopted || ppid == 1
		if state == "Z" && zombie.IsZero() {
			zombie = time.Now()
		}
		if !zombie.IsZero() && time.Since(zombie) > time.Second {
			t.Fatalf("orphan %d is still a zombie %v after it exited", pid, time.Since(zombie))
		}
		if time.Now().After(end) {
			t.Fatalf("orphan %d still runs in state %s", pid, state)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !adopted {
		t.Fatalf("orphan %d never had PID 1 as its parent", pid)
	}
	if z := zombies(t); len(z) > 0 {
		t.Fatalf("zombies left: %v", z)
	}
}

// The agent is killed outright, as an OOM kill or a crash would end it
func TestContainerRespawnsAgent(t *testing.T) {
	if !inside() {
		runInside(t, "TestContainerRespawnsAgent", "--cap-add", "SYS_RESOURCE")
		return
	}
	pidIs1(t)
	pids := filepath.Join(t.TempDir(), "pids")
	r := start(t, Options{Agent: []string{"/bin/sh", "-c", "echo $$ >> " + pids +
		"; exec sleep 600"}, Log: os.Stderr})
	first := readPid(t, pids, 5*time.Second)
	firstSeen := time.Now()
	checkAgent(t, first)
	// Past the backoff, so the respawn waits for nothing but init
	time.Sleep(time.Until(firstSeen.Add(1100 * time.Millisecond)))
	killed := time.Now()
	if err := syscall.Kill(first, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	second := 0
	for second == 0 || second == first {
		if time.Since(killed) > time.Second {
			t.Fatalf("no new agent within 1 s of the kill")
		}
		second = readPid(t, pids, time.Second)
		time.Sleep(2 * time.Millisecond)
	}
	t.Logf("agent %d replaced agent %d %v after the kill", second, first, time.Since(killed))
	checkAgent(t, second)
	if _, _, ok := procStat(first); ok {
		t.Fatalf("the killed agent %d was not reaped", first)
	}
	if code := r.stop(); code != 0 {
		t.Fatalf("init returned %d", code)
	}
	if _, _, ok := procStat(second); ok {
		t.Fatalf("agent %d outlived init's return", second)
	}
}

// A unit directory left in the image is hidden by the fresh /run, so services start with setsid
func TestContainerNoSystemdServices(t *testing.T) {
	if !inside() {
		runInside(t, "TestContainerNoSystemdServices", "--privileged")
		return
	}
	root := mountRoot(t)
	if err := os.MkdirAll(filepath.Join(root, sandbox.SystemdDir), 0o755); err != nil {
		t.Fatal(err)
	}
	r, err := sandbox.NewRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	if got := (sandbox.Supervisor{Root: r}).Init(); got != sandbox.InitSystemd {
		t.Fatalf("before init the stale unit directory reads as %s", got)
	}
	ready := filepath.Join(t.TempDir(), "ready")
	start(t, Options{Root: root, Plan: testPlan(t), Log: os.Stderr,
		Agent: []string{"/bin/sh", "-c", "echo $$ > " + ready + "; exec sleep 600"}})
	readPid(t, ready, 5*time.Second)
	if got := (sandbox.Supervisor{Root: r}).Init(); got != sandbox.InitSetsid {
		t.Fatalf("in the guest services start under %s, want %s", got, sandbox.InitSetsid)
	}
}

func TestContainerMounts(t *testing.T) {
	if !inside() {
		runInside(t, "TestContainerMounts", "--privileged")
		return
	}
	root := mountRoot(t)
	plan := testPlan(t)
	ready := filepath.Join(t.TempDir(), "ready")
	r := start(t, Options{Root: root, Plan: plan, Log: os.Stderr,
		Agent: []string{"/bin/sh", "-c", "echo $$ > " + ready + "; exec sleep 600"}})
	readPid(t, ready, 5*time.Second)
	if code := r.stop(); code != 0 {
		t.Fatalf("init returned %d", code)
	}
	mounts := mountInfo(t)
	for _, m := range plan.Mounts {
		target := filepath.Join(root, m.Target)
		got, ok := mounts[target]
		if !ok {
			t.Errorf("nothing is mounted on %s", m.Target)
			continue
		}
		if got.fstype != m.FSType {
			t.Errorf("%s is %s, want %s", m.Target, got.fstype, m.FSType)
		}
		for opt, want := range map[string]bool{"nosuid": m.NoSuid, "nodev": m.NoDev,
			"noexec": m.NoExec} {
			if got.opts[opt] != want {
				t.Errorf("%s has %s %v, want %v (options %v)", m.Target, opt, got.opts[opt], want,
					got.opts)
			}
		}
	}
	for path, mode := range map[string]os.FileMode{"/tmp": 0o777 | os.ModeSticky,
		"/dev/shm": 0o777 | os.ModeSticky, "/run": 0o755} {
		info, err := os.Stat(filepath.Join(root, path))
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode() &^ os.ModeDir; got != mode {
			t.Errorf("%s has mode %v, want %v", path, got, mode)
		}
	}
	for _, s := range plan.Symlinks {
		if got, err := os.Readlink(filepath.Join(root, s.Path)); err != nil || got != s.Target {
			t.Errorf("%s links to %q (%v), want %q", s.Path, got, err, s.Target)
		}
	}
	// A second run finds every target mounted and stacks nothing
	again := Options{Root: root, Plan: plan, Log: os.Stderr}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if code := Run(ctx, again); code != 0 {
		t.Fatalf("the second run returned %d", code)
	}
	for target, n := range mountCounts(t, root) {
		if n != 1 {
			t.Errorf("%s is mounted %d times", target, n)
		}
	}
}

// A new network namespace starts with lo down, as a booted kernel may leave it
func TestContainerLinkUp(t *testing.T) {
	if !inside() {
		runInside(t, "TestContainerLinkUp", "--privileged")
		return
	}
	type result struct {
		before, after, again uint16
		err                  error
	}
	done := make(chan result, 1)
	go func() {
		// Never unlocked, so the thread in the new namespace ends with this goroutine
		runtime.LockOSThread()
		var r result
		if r.err = newNetNS(); r.err != nil {
			done <- r
			return
		}
		r.before, r.err = linkFlags("lo")
		if r.err == nil {
			r.err = linkUp("lo")
		}
		if r.err == nil {
			r.after, r.err = linkFlags("lo")
		}
		if r.err == nil {
			r.err = linkUp("lo")
		}
		if r.err == nil {
			r.again, r.err = linkFlags("lo")
		}
		done <- r
	}()
	r := <-done
	if r.err != nil {
		t.Fatal(r.err)
	}
	const up = 0x1
	if r.before&up != 0 {
		t.Fatalf("lo was up in a new namespace, flags %#x", r.before)
	}
	if r.after&up == 0 || r.again != r.after {
		t.Fatalf("lo flags %#x after linkUp and %#x after a second, want IFF_UP", r.after,
			r.again)
	}
	if _, err := linkFlags("bugnet-none0"); err == nil {
		t.Fatal("an interface that does not exist has flags")
	}
}

/* Helpers */

type running struct {
	done chan int
	stop func() int
}

// start runs init with opt until the returned stop or the test's end
func start(t *testing.T, opt Options) *running {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	r := &running{done: make(chan int, 1)}
	go func() { r.done <- Run(ctx, opt) }()
	stopped, code := false, -1
	r.stop = func() int {
		if stopped {
			return code
		}
		stopped = true
		cancel()
		select {
		case code = <-r.done:
		case <-time.After(10 * time.Second):
			t.Error("init did not return within 10 s of the cancel")
		}
		return code
	}
	t.Cleanup(func() { r.stop() })
	return r
}

func pidIs1(t *testing.T) {
	t.Helper()
	if os.Getpid() != 1 {
		t.Fatalf("the test runs as pid %d, want PID 1 of its container", os.Getpid())
	}
}

// mountRoot is a directory to mount under, never removed since the container goes with its mounts
func mountRoot(t *testing.T) string {
	t.Helper()
	root, err := os.MkdirTemp("", "root")
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// testPlan is the guest's plan with a tmpfs for /dev, since devtmpfs is the Docker host's own
func testPlan(t *testing.T) Plan {
	t.Helper()
	plan := GuestPlan()
	plan.Mounts = append([]Mount(nil), plan.Mounts...)
	for i, m := range plan.Mounts {
		if m.FSType == "devtmpfs" {
			plan.Mounts[i].FSType = "tmpfs"
			return plan
		}
	}
	t.Fatal("the guest's plan mounts no devtmpfs")
	return plan
}

// checkAgent wants pid to run protected from the OOM killer with no signal ignored or blocked
func checkAgent(t *testing.T, pid int) {
	t.Helper()
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/oom_score_adj")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(b)); got != "-1000" {
		t.Fatalf("agent %d runs at oom_score_adj %s, want -1000", pid, got)
	}
	status, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/status")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(string(status), "\n") {
		k, v, _ := strings.Cut(line, ":")
		if (k == "SigIgn" || k == "SigBlk") && strings.Trim(strings.TrimSpace(v), "0") != "" {
			t.Fatalf("agent %d starts with %s %s", pid, k, strings.TrimSpace(v))
		}
	}
}

// readPid waits for path to hold a pid and returns the last one written
func readPid(t *testing.T, path string, d time.Duration) int {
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
		time.Sleep(2 * time.Millisecond)
	}
}

// procStat returns the parent and state of pid, false once pid is gone
func procStat(pid int) (int, string, bool) {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, "", false
	}
	// The command name in parentheses may hold spaces, so fields count from its end
	i := bytes.LastIndexByte(b, ')')
	if i < 0 {
		return 0, "", false
	}
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 2 {
		return 0, "", false
	}
	ppid, _ := strconv.Atoi(f[1])
	return ppid, f[0], true
}

// zombies lists every process in the container that has exited and was never reaped
func zombies(t *testing.T) []int {
	t.Helper()
	entries, err := os.ReadDir("/proc")
	if err != nil {
		t.Fatal(err)
	}
	var z []int
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		if _, state, ok := procStat(pid); ok && state == "Z" {
			z = append(z, pid)
		}
	}
	return z
}

type mounted struct {
	fstype string
	opts   map[string]bool
}

// mountInfo maps each mount point to its last mount, the one a path resolves through
func mountInfo(t *testing.T) map[string]mounted {
	t.Helper()
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]mounted{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		left, right, ok := strings.Cut(line, " - ")
		l, r := strings.Fields(left), strings.Fields(right)
		if !ok || len(l) < 6 || len(r) < 1 {
			t.Fatalf("mountinfo line %q", line)
		}
		opts := map[string]bool{}
		for _, o := range strings.Split(l[5], ",") {
			opts[o] = true
		}
		m[l[4]] = mounted{fstype: r[0], opts: opts}
	}
	return m
}

// mountCounts counts the mounts on each mount point under root
func mountCounts(t *testing.T, root string) map[string]int {
	t.Helper()
	b, err := os.ReadFile("/proc/self/mountinfo")
	if err != nil {
		t.Fatal(err)
	}
	n := map[string]int{}
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if f := strings.Fields(line); len(f) > 4 && strings.HasPrefix(f[4], root+"/") {
			n[f[4]]++
		}
	}
	return n
}
