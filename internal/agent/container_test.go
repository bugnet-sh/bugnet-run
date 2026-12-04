package agent_test

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bugnet-sh/bugnet-run/agentwire"
	"github.com/bugnet-sh/bugnet-run/internal/agent"
)

// containerImage holds the test binary, which is static and needs nothing from the image
const containerImage = "debian:12"

// insideEnv marks a run of this package's test binary inside a container
const insideEnv = "BUGNET_AGENT_IN_CONTAINER"

func inside() bool { return os.Getenv(insideEnv) == "1" }

// runInside runs one test of this package as root in a fresh container started with flags
func runInside(t *testing.T, test string, flags ...string) {
	t.Helper()
	if os.Getenv("BUGNET_TEST_DOCKER") != "1" {
		t.Skip("container tests run with BUGNET_TEST_DOCKER=1")
	}
	arch := dockerOut(t, "version", "--format", "{{.Server.Arch}}")
	bin := filepath.Join(t.TempDir(), "agent.test")
	build := exec.Command("go", "test", "-c", "-o", bin, ".")
	build.Env = append(os.Environ(), "GOOS=linux", "GOARCH="+arch, "CGO_ENABLED=0")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build for linux/%s: %v\n%s", arch, err, out)
	}
	args := append([]string{"create", "-e", insideEnv + "=1"}, flags...)
	args = append(args, containerImage, "/agent.test", "-test.run", "^"+test+"$", "-test.v",
		"-test.count", "1")
	id := dockerOut(t, args...)
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", id).Run() })
	dockerOut(t, "cp", bin, id+":/agent.test")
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

func TestContainerNoSpace(t *testing.T) {
	if !inside() {
		runInside(t, "TestContainerNoSpace", "--tmpfs", "/mnt/small:size=1m")
		return
	}
	dir := "/mnt/small"
	writeFile(t, filepath.Join(dir, "f"), []byte("old"), 0o644)
	body := randomBytes(t, 2<<20)
	c := serve(t, agent.Options{Root: dir})
	sent := make(chan error, 1)
	go func() {
		err := sendQuietly(c, agentwire.Request{Call: agentwire.CallOpenWrite, Path: "/f",
			Size: int64(len(body)), Mode: 0o644, SHA256: sum(body)}, body)
		if cerr := c.(interface{ CloseWrite() error }).CloseWrite(); err == nil {
			err = cerr
		}
		sent <- err
	}()
	e := collect(t, c).end(t)
	// The agent drains what follows a refusal, so the host gets every frame out
	if err := <-sent; err != nil {
		t.Fatalf("sending the write: %v", err)
	}
	wantCode(t, e, agentwire.CodeNoSpace)
	if got := readFile(t, filepath.Join(dir, "f")); got != "old" {
		t.Fatalf("a full disk left %q", got)
	}
	noTemp(t, dir, "f")
}

// A no-op clock_settime would pass this test, TestContainerIdentityNeedsTheClock would not
func TestContainerIdentity(t *testing.T) {
	if !inside() {
		runInside(t, "TestContainerIdentity", "--privileged")
		return
	}
	for round := range 2 {
		id, boot := randomID(t), randomUUID(t)
		clock := time.Now()
		e := call(t, agent.Options{}, agentwire.Request{
			Call: agentwire.CallIdentity, ClockUnixNano: clock.UnixNano(),
			Entropy: randomBytes(t, 32), MachineID: id, BootID: boot,
		}).end(t)
		if e.Code != "" {
			t.Fatalf("round %d: end %+v", round, e)
		}
		if d := time.Since(time.Unix(0, clock.UnixNano())); d < -time.Second || d > time.Second {
			t.Fatalf("round %d: the clock is %v from the time sent", round, d)
		}
		if got := readFile(t, "/etc/machine-id"); got != id+"\n" {
			t.Fatalf("round %d: machine-id %q, want %q", round, got, id)
		}
		if got := readFile(t, "/proc/sys/kernel/random/boot_id"); got != boot+"\n" {
			t.Fatalf("round %d: boot_id %q, want %q", round, got, boot)
		}
	}
	mounts := readFile(t, "/proc/self/mountinfo")
	if n := strings.Count(mounts, "/proc/sys/kernel/random/boot_id "); n != 1 {
		t.Fatalf("%d mounts over boot_id, want 1\n%s", n, mounts)
	}
}

func TestContainerIdentityNeedsTheClock(t *testing.T) {
	if !inside() {
		runInside(t, "TestContainerIdentityNeedsTheClock")
		return
	}
	before, _ := os.ReadFile("/etc/machine-id")
	e := call(t, agent.Options{}, agentwire.Request{
		Call: agentwire.CallIdentity, ClockUnixNano: time.Now().UnixNano(),
		Entropy: randomBytes(t, 32), MachineID: randomID(t), BootID: randomUUID(t),
	}).end(t)
	wantCode(t, e, agentwire.CodeInternal)
	after, _ := os.ReadFile("/etc/machine-id")
	if !bytes.Equal(before, after) {
		t.Fatal("identity went on after the clock failed")
	}
}

func TestContainerExecChildLeavesOOMProtection(t *testing.T) {
	if !inside() {
		runInside(t, "TestContainerExecChildLeavesOOMProtection", "--cap-add", "SYS_RESOURCE")
		return
	}
	const own = "/proc/self/oom_score_adj"
	if err := os.WriteFile(own, []byte("-1000"), 0); err != nil {
		t.Fatal(err)
	}
	r := call(t, agent.Options{}, agentwire.Request{Call: agentwire.CallExec,
		Argv: []string{"cat", own}})
	if got := strings.TrimSpace(string(r.out)); got != "0" {
		t.Fatalf("the command runs at oom_score_adj %q, want 0", got)
	}
	if got := strings.TrimSpace(readFile(t, own)); got != "-1000" {
		t.Fatalf("the agent runs at %q after the start, want -1000", got)
	}
}

func TestContainerListenVsock(t *testing.T) {
	if !inside() {
		runInside(t, "TestContainerListenVsock", "--privileged")
		return
	}
	const port = 52052
	l, err := agent.ListenVsock(port)
	if errors.Is(err, syscall.EAFNOSUPPORT) {
		t.Skip("this kernel has no vsock")
	}
	if err != nil {
		t.Fatal(err)
	}
	if got, want := l.Addr().String(), fmt.Sprintf("4294967295:%d", port); got != want {
		t.Fatalf("address %q, want %q", got, want)
	}
	if _, err := agent.ListenVsock(port); !errors.Is(err, syscall.EADDRINUSE) {
		t.Fatalf("a second listener on the port gave %v, want EADDRINUSE", err)
	}
	accepted := make(chan error, 1)
	go func() {
		c, err := l.Accept()
		if c != nil {
			_ = c.Close()
		}
		accepted <- err
	}()
	time.Sleep(100 * time.Millisecond)
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-accepted:
		if err == nil {
			t.Fatal("Accept returned a connection nobody made")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Accept kept waiting after Close")
	}
	again, err := agent.ListenVsock(port)
	if err != nil {
		t.Fatalf("the port stayed taken after Close: %v", err)
	}
	_ = again.Close()
}

// sendQuietly writes a request, its bytes in 256 KiB frames and a commit, stopping at an error
func sendQuietly(c io.Writer, req agentwire.Request, body []byte) error {
	put := func(k agentwire.Kind, p []byte) error {
		return agentwire.WriteFrame(c, agentwire.Frame{Kind: k, Payload: p})
	}
	b, err := json.Marshal(req)
	if err != nil {
		return err
	}
	if err := put(agentwire.KindReq, b); err != nil {
		return err
	}
	for len(body) > 0 {
		n := min(len(body), 256<<10)
		if err := put(agentwire.KindData, body[:n]); err != nil {
			return err
		}
		body = body[n:]
	}
	return put(agentwire.KindEnd, []byte("{}"))
}

func randomID(t *testing.T) string { return hex.EncodeToString(randomBytes(t, 16)) }

func randomUUID(t *testing.T) string {
	t.Helper()
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}
