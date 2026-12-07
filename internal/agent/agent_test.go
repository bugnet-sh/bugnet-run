package agent_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/bugnet-sh/bugnet-run/agentwire"
	"github.com/bugnet-sh/bugnet-run/internal/agent"
)

/* Harness */

// socketPair returns the two ends of a connected Unix stream socket pair
func socketPair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	fds, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	conns := make([]net.Conn, 2)
	for i, fd := range fds {
		f := os.NewFile(uintptr(fd), "pair")
		c, err := net.FileConn(f)
		_ = f.Close()
		if err != nil {
			t.Fatal(err)
		}
		conns[i] = c
	}
	return conns[0], conns[1]
}

// serve runs Handle on one end of a socket pair and returns the other end
func serve(t *testing.T, opt agent.Options) net.Conn {
	t.Helper()
	a, b := socketPair(t)
	done := make(chan struct{})
	go func() {
		agent.Handle(context.Background(), a, opt)
		close(done)
	}()
	_ = b.SetDeadline(time.Now().Add(30 * time.Second))
	t.Cleanup(func() {
		_ = b.Close()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("Handle did not return after the host closed")
		}
	})
	return b
}

func rooted(t *testing.T) (agent.Options, string) {
	t.Helper()
	root := t.TempDir()
	return agent.Options{Root: root}, root
}

func send(t *testing.T, c net.Conn, k agentwire.Kind, p []byte) {
	t.Helper()
	if err := agentwire.WriteFrame(c, agentwire.Frame{Kind: k, Payload: p}); err != nil {
		t.Fatal(err)
	}
}

func request(t *testing.T, c net.Conn, req agentwire.Request) {
	t.Helper()
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	send(t, c, agentwire.KindReq, b)
}

func sendData(t *testing.T, c net.Conn, chunks ...[]byte) {
	t.Helper()
	for _, p := range chunks {
		send(t, c, agentwire.KindData, p)
	}
}

// commit sends the host's end frame that commits an open_write
func commit(t *testing.T, c net.Conn) {
	t.Helper()
	send(t, c, agentwire.KindEnd, []byte("{}"))
}

// closeWrite ends the host's side of the stream, as a helper does once it stops sending
func closeWrite(t *testing.T, c net.Conn) {
	t.Helper()
	if err := c.(interface{ CloseWrite() error }).CloseWrite(); err != nil {
		t.Fatal(err)
	}
}

// reply is everything the agent sent on one connection
type reply struct {
	frames []agentwire.Frame
	out    []byte
	data   []byte
	ends   []agentwire.End
}

// end returns the last end frame, failing the test unless there is exactly one
func (r reply) end(t *testing.T) agentwire.End {
	t.Helper()
	if len(r.ends) != 1 {
		t.Fatalf("got %d end frames, want 1", len(r.ends))
	}
	if last := r.frames[len(r.frames)-1]; last.Kind != agentwire.KindEnd {
		t.Fatalf("the last frame is %q, not an end", last.Kind)
	}
	return r.ends[0]
}

// collect reads frames as the host's helper would, under the wire's default limits, until EOF
func collect(t *testing.T, c net.Conn) reply {
	t.Helper()
	var r reply
	rd := agentwire.NewReader(c, agentwire.DefaultLimits())
	for {
		f, err := rd.Next()
		if errors.Is(err, io.EOF) {
			return r
		}
		if err != nil {
			t.Fatalf("after %d frames: %v", len(r.frames), err)
		}
		r.frames = append(r.frames, f)
		switch f.Kind {
		case agentwire.KindOut:
			r.out = append(r.out, f.Payload...)
		case agentwire.KindData:
			r.data = append(r.data, f.Payload...)
		case agentwire.KindEnd:
			var e agentwire.End
			if err := agentwire.DecodeJSON(f, agentwire.DefaultLimits(), &e); err != nil {
				t.Fatalf("end %q: %v", f.Payload, err)
			}
			r.ends = append(r.ends, e)
		default:
			t.Fatalf("the agent sent a %q frame", f.Kind)
		}
	}
}

// call sends req and returns the whole reply
func call(t *testing.T, opt agent.Options, req agentwire.Request) reply {
	t.Helper()
	c := serve(t, opt)
	request(t, c, req)
	return collect(t, c)
}

func wantCode(t *testing.T, e agentwire.End, code string) {
	t.Helper()
	if e.Code != code {
		t.Fatalf("code %q, want %q (end %+v)", e.Code, code, e)
	}
}

func writeFile(t *testing.T, name string, data []byte, perm fs.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, data, perm); err != nil {
		t.Fatal(err)
	}
}

func readFile(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// noTemp fails when dir holds a file other than the names given
func noTemp(t *testing.T, dir string, keep ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if !contains(keep, e.Name()) {
			t.Errorf("%s holds %q", dir, e.Name())
		}
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

/* Ping and requests */

func TestPing(t *testing.T) {
	opt, _ := rooted(t)
	r := call(t, opt, agentwire.Request{Call: agentwire.CallPing})
	if e := r.end(t); e.Code != "" || e.Exit != nil || e.EOF || e.Entry != nil || e.Path != "" {
		t.Fatalf("ping answered %+v", e)
	}
	if len(r.frames) != 1 {
		t.Fatalf("ping answered %d frames", len(r.frames))
	}
}

func TestRefusesBadRequests(t *testing.T) {
	opt, _ := rooted(t)
	cases := map[string][]byte{
		"unknown call":   []byte(`{"call":"reboot"}`),
		"unknown member": []byte(`{"call":"ping","token":"x"}`),
		"not an object":  []byte(`["ping"]`),
		"invalid UTF-8":  []byte("{\"call\":\"ping\",\"path\":\"\xff\"}"),
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			c := serve(t, opt)
			send(t, c, agentwire.KindReq, body)
			wantCode(t, collect(t, c).end(t), agentwire.CodeInvalid)
		})
	}
	t.Run("data before the request", func(t *testing.T) {
		c := serve(t, opt)
		sendData(t, c, []byte("x"))
		wantCode(t, collect(t, c).end(t), agentwire.CodeInvalid)
	})
	t.Run("bad identity", func(t *testing.T) {
		good := agentwire.Request{
			Call: agentwire.CallIdentity, ClockUnixNano: time.Now().UnixNano(),
			Entropy:   bytes.Repeat([]byte{7}, 32),
			MachineID: strings.Repeat("ab", 16), BootID: "0f1e2d3c-4b5a-4968-8778-a695b4c3d2e1",
		}
		bad := []func(*agentwire.Request){
			func(r *agentwire.Request) { r.ClockUnixNano = 0 },
			func(r *agentwire.Request) { r.Entropy = r.Entropy[:31] },
			func(r *agentwire.Request) { r.MachineID = strings.Repeat("AB", 16) },
			func(r *agentwire.Request) { r.MachineID = strings.Repeat("0", 32) },
			func(r *agentwire.Request) { r.BootID = "0f1e2d3c4b5a49688778a695b4c3d2e1" },
			func(r *agentwire.Request) { r.BootID = "0f1e2d3c-4b5a-4968-8778-a695b4c3d2e1\n" },
		}
		for i, change := range bad {
			req := good
			change(&req)
			if e := call(t, opt, req).end(t); e.Code != agentwire.CodeInvalid {
				t.Errorf("case %d: code %q, want invalid", i, e.Code)
			}
		}
	})
}

func TestSilentConnectionEnds(t *testing.T) {
	opt, _ := rooted(t)
	opt.Now = func() time.Time { return time.Now().Add(-time.Hour) }
	a, b := socketPair(t)
	defer func() { _ = b.Close() }()
	done := make(chan struct{})
	go func() {
		agent.Handle(context.Background(), a, opt)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("a connection that sends no request was kept open")
	}
}

/* Exec */

func TestExecStreamsAndExits(t *testing.T) {
	opt, _ := rooted(t)
	r := call(t, opt, agentwire.Request{
		Call: agentwire.CallExec,
		Argv: []string{"sh", "-c", "printf a; printf err >&2; sleep 0.2; printf b; exit 5"},
	})
	e := r.end(t)
	if e.Code != "" || e.Exit == nil || *e.Exit != 5 {
		t.Fatalf("end %+v, want exit 5", e)
	}
	var outs []string
	for _, f := range r.frames[:len(r.frames)-1] {
		if f.Kind != agentwire.KindOut {
			t.Fatalf("a %q frame before the end", f.Kind)
		}
		outs = append(outs, string(f.Payload))
	}
	if strings.Join(outs, "|") != "a|b" {
		t.Fatalf("out frames %q, want a then b", outs)
	}
}

func TestExecCancelKillsGroup(t *testing.T) {
	opt, _ := rooted(t)
	c := serve(t, opt)
	request(t, c, agentwire.Request{
		Call: agentwire.CallExec, Argv: []string{"sh", "-c", "echo $$; sleep 100 & sleep 100"},
	})
	f, err := agentwire.NewReader(c, agentwire.DefaultLimits()).Next()
	if err != nil || f.Kind != agentwire.KindOut {
		t.Fatalf("first frame %q, %v", f.Kind, err)
	}
	pgid, err := strconv.Atoi(strings.TrimSpace(string(f.Payload)))
	if err != nil {
		t.Fatalf("pid %q: %v", f.Payload, err)
	}
	if err := syscall.Kill(-pgid, 0); err != nil {
		t.Fatalf("group %d is not running: %v", pgid, err)
	}
	_ = c.Close()
	deadline := time.Now().Add(2 * time.Second)
	for syscall.Kill(-pgid, 0) == nil {
		if time.Now().After(deadline) {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			t.Fatalf("group %d still runs 2 s after the connection closed", pgid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestExecStartFailures(t *testing.T) {
	opt, root := rooted(t)
	cases := map[string]agentwire.Request{
		"no argv":       {Call: agentwire.CallExec},
		"empty program": {Call: agentwire.CallExec, Argv: []string{""}},
		"no program":    {Call: agentwire.CallExec, Argv: []string{"bugnet-no-such-program"}},
		"no cwd":        {Call: agentwire.CallExec, Argv: []string{"true"}, Cwd: "/nowhere"},
		"bad env": {Call: agentwire.CallExec, Argv: []string{"true"},
			Env: map[string]string{"A=B": "c"}},
		"no exec bit": {Call: agentwire.CallExec,
			Argv: []string{filepath.Join(root, "plain")}},
	}
	writeFile(t, filepath.Join(root, "plain"), []byte("#!/bin/sh\n"), 0o644)
	for name, req := range cases {
		t.Run(name, func(t *testing.T) {
			wantCode(t, call(t, opt, req).end(t), agentwire.CodeInvalid)
		})
	}
}

func TestExecEnvAndCwd(t *testing.T) {
	opt, root := rooted(t)
	work := filepath.Join(root, "root", "work")
	if err := os.MkdirAll(work, 0o755); err != nil {
		t.Fatal(err)
	}
	r := call(t, opt, agentwire.Request{
		Call: agentwire.CallExec, Cwd: "work", Env: map[string]string{"FOO": "bar baz"},
		Argv: []string{"sh", "-c", `printf '%s|%s|' "$FOO" "$HOME"; pwd -P`},
	})
	if e := r.end(t); e.Exit == nil || *e.Exit != 0 {
		t.Fatalf("end %+v", e)
	}
	resolved, err := filepath.EvalSymlinks(work)
	if err != nil {
		t.Fatal(err)
	}
	if want := "bar baz|/root|" + resolved + "\n"; string(r.out) != want {
		t.Fatalf("out %q, want %q", r.out, want)
	}

	r = call(t, opt, agentwire.Request{Call: agentwire.CallExec, Argv: []string{"pwd", "-P"}})
	home, _ := filepath.EvalSymlinks(filepath.Join(root, "root"))
	if got := strings.TrimSpace(string(r.out)); got != home {
		t.Fatalf("default cwd %q, want home %q", got, home)
	}
}

func TestExecSignalExit(t *testing.T) {
	opt, _ := rooted(t)
	r := call(t, opt, agentwire.Request{Call: agentwire.CallExec,
		Argv: []string{"sh", "-c", "kill -9 $$"}})
	if e := r.end(t); e.Exit == nil || *e.Exit != 128+9 {
		t.Fatalf("end %+v, want exit 137", e)
	}
}

func TestExecBinaryStdoutExact(t *testing.T) {
	opt, root := rooted(t)
	want := randomBytes(t, 3<<20+17)
	name := filepath.Join(root, "blob")
	writeFile(t, name, want, 0o644)
	r := call(t, opt, agentwire.Request{Call: agentwire.CallExec, Argv: []string{"cat", name}})
	if e := r.end(t); e.Exit == nil || *e.Exit != 0 {
		t.Fatalf("end %+v", e)
	}
	if !bytes.Equal(r.out, want) {
		t.Fatalf("got %d bytes with sum %s, want %d with %s", len(r.out), sum(r.out),
			len(want), sum(want))
	}
}

func TestExecOutputSurvivesASlowHost(t *testing.T) {
	opt, root := rooted(t)
	want := randomBytes(t, 3<<20+17)
	name := filepath.Join(root, "blob")
	writeFile(t, name, want, 0o644)
	c := serve(t, opt)
	request(t, c, agentwire.Request{Call: agentwire.CallExec, Argv: []string{"cat", name}})
	var r reply
	rd := agentwire.NewReader(c, agentwire.DefaultLimits())
	for {
		f, err := rd.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		r.frames = append(r.frames, f)
		if f.Kind == agentwire.KindOut {
			r.out = append(r.out, f.Payload...)
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !bytes.Equal(r.out, want) {
		t.Fatalf("a slow host got %d bytes, want %d", len(r.out), len(want))
	}
}

func TestExecManySmallWritesStayUnderFrameCap(t *testing.T) {
	opt, _ := rooted(t)
	const lines = 20000
	r := call(t, opt, agentwire.Request{Call: agentwire.CallExec, Argv: []string{"sh", "-c",
		fmt.Sprintf("i=0; while [ $i -lt %d ]; do echo $i; i=$((i+1)); done", lines)}})
	if e := r.end(t); e.Exit == nil || *e.Exit != 0 {
		t.Fatalf("end %+v", e)
	}
	var want strings.Builder
	for i := range lines {
		fmt.Fprintf(&want, "%d\n", i)
	}
	if string(r.out) != want.String() {
		t.Fatalf("got %d bytes of output, want %d", len(r.out), want.Len())
	}
	if len(r.frames) > lines/4 {
		t.Fatalf("%d frames for %d writes, the output was not gathered", len(r.frames), lines)
	}
}

func TestExecEndsWhenABackgroundChildKeepsStdout(t *testing.T) {
	opt, _ := rooted(t)
	start := time.Now()
	r := call(t, opt, agentwire.Request{Call: agentwire.CallExec,
		Argv: []string{"sh", "-c", "sleep 30 & echo $!; exit 3"}})
	child, _ := strconv.Atoi(strings.TrimSpace(string(r.out)))
	if child > 0 {
		defer func() { _ = syscall.Kill(child, syscall.SIGKILL) }()
	}
	if e := r.end(t); e.Exit == nil || *e.Exit != 3 {
		t.Fatalf("end %+v", e)
	}
	if child <= 0 {
		t.Fatalf("out %q", r.out)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("the call took %v while a child held stdout", d)
	}
}

// procState is the state letter of a process in /proc, empty once the process is gone
func procState(t *testing.T, pid int) string {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if errors.Is(err, fs.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(b), ") ")
	if !ok || rest == "" {
		t.Fatalf("stat %q", b)
	}
	return rest[:1]
}

// An exited leader stays a zombie until the call ends, so a cancel never kills a reused group
func TestExecKeepsTheLeaderUnreapedUntilTheGroupIsKilled(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("only Linux keeps an exited leader unreaped")
	}
	opt, _ := rooted(t)
	c := serve(t, opt)
	request(t, c, agentwire.Request{Call: agentwire.CallExec, Argv: []string{"sh", "-c",
		"echo $$; while :; do sleep 0.02; echo x; done & exit 0"}})
	rd := agentwire.NewReader(c, agentwire.DefaultLimits())
	var out []byte
	for !bytes.Contains(out, []byte("\n")) {
		f, err := rd.Next()
		if err != nil || f.Kind != agentwire.KindOut {
			t.Fatalf("frame %q, %v before the pid", f.Kind, err)
		}
		out = append(out, f.Payload...)
	}
	line, _, _ := bytes.Cut(out, []byte("\n"))
	pid, err := strconv.Atoi(string(line))
	if err != nil {
		t.Fatalf("pid %q: %v", line, err)
	}
	// Only a failed test kills the group itself, since a group gone may lend its number out
	gone := false
	defer func() {
		if !gone {
			_ = syscall.Kill(-pid, syscall.SIGKILL)
		}
	}()
	deadline := time.Now().Add(2 * time.Second)
	for procState(t, pid) != "Z" {
		if time.Now().After(deadline) {
			t.Fatalf("the exited leader %d reads state %q, want a zombie", pid, procState(t, pid))
		}
		time.Sleep(10 * time.Millisecond)
	}

	_ = c.Close()
	deadline = time.Now().Add(2 * time.Second)
	for syscall.Kill(-pid, 0) == nil || procState(t, pid) != "" {
		if time.Now().After(deadline) {
			t.Fatalf("group %d still there 2 s after the cancel, leader %q", pid,
				procState(t, pid))
		}
		time.Sleep(10 * time.Millisecond)
	}
	gone = true
}

/* Stat and realpath */

func TestStatDoesNotFollowFinalSymlink(t *testing.T) {
	opt, root := rooted(t)
	writeFile(t, filepath.Join(root, "f"), []byte("12345"), 0o640)
	if err := os.Symlink("f", filepath.Join(root, "l")); err != nil {
		t.Fatal(err)
	}
	e := call(t, opt, agentwire.Request{Call: agentwire.CallStat, Path: "/l"}).end(t)
	if e.Code != "" || e.Entry == nil {
		t.Fatalf("end %+v", e)
	}
	mode := fs.FileMode(e.Entry.Mode)
	if e.Entry.Regular || mode&fs.ModeSymlink == 0 || e.Entry.Path != "/l" {
		t.Fatalf("entry %+v, mode %v, want the link itself", *e.Entry, mode)
	}

	e = call(t, opt, agentwire.Request{Call: agentwire.CallStat, Path: "/f/"}).end(t)
	info, _ := os.Lstat(filepath.Join(root, "f"))
	want := agentwire.Entry{Path: "/f", Size: 5, Regular: true, Mode: uint32(info.Mode()),
		ModUnixNano: info.ModTime().UnixNano()}
	if e.Entry == nil || *e.Entry != want {
		t.Fatalf("entry %+v, want %+v", e.Entry, want)
	}

	e = call(t, opt, agentwire.Request{Call: agentwire.CallStat, Path: "/missing"}).end(t)
	wantCode(t, e, agentwire.CodeNotFound)
	e = call(t, opt, agentwire.Request{Call: agentwire.CallStat, Path: "/f/below"}).end(t)
	wantCode(t, e, agentwire.CodeNotFound)
}

func TestRealpath(t *testing.T) {
	opt, root := rooted(t)
	for _, d := range []string{"a/b", "root"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	links := map[string]string{"abs": "/a/b", "rel": "a/b/../b", "loop": "loop", "up": "../.."}
	for name, target := range links {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Fatal(err)
		}
	}
	cases := map[string]string{
		"/abs/c":         "/a/b/c",
		"/rel/x/y":       "/a/b/x/y",
		"/a/./b//../b":   "/a/b",
		"/missing/../a":  "/a",
		"/up/a":          "/a",
		"work":           "/root/work",
		"/abs/../../abs": "/a/b",
		"/abs/../x":      "/a/x",
	}
	for in, want := range cases {
		e := call(t, opt, agentwire.Request{Call: agentwire.CallRealpath, Path: in}).end(t)
		if e.Code != "" || e.Path != want {
			t.Errorf("realpath %q gave %+v, want %q", in, e, want)
		}
	}
	e := call(t, opt, agentwire.Request{Call: agentwire.CallRealpath, Path: "/loop/x"}).end(t)
	wantCode(t, e, agentwire.CodeInvalid)
}

/* Writes */

func TestWriteVisibleOnlyOnCommit(t *testing.T) {
	opt, root := rooted(t)
	target := filepath.Join(root, "dir", "f")
	writeFile(t, target, []byte("old"), 0o600)
	body := []byte("0123456789")

	c := serve(t, opt)
	request(t, c, agentwire.Request{Call: agentwire.CallOpenWrite, Path: "/dir/f", Size: 10,
		Mode: 0o755, SHA256: sum([]byte("something else"))})
	sendData(t, c, body[:4], body[4:])
	commit(t, c)
	wantCode(t, collect(t, c).end(t), agentwire.CodeInvalid)
	if got := readFile(t, target); got != "old" {
		t.Fatalf("a wrong sum left %q", got)
	}
	noTemp(t, filepath.Dir(target), "f")

	c = serve(t, opt)
	request(t, c, agentwire.Request{Call: agentwire.CallOpenWrite, Path: "/dir/f", Size: 10,
		Mode: 0o755, SHA256: sum(body)})
	sendData(t, c, body[:3], nil, body[3:])
	time.Sleep(50 * time.Millisecond)
	if got := readFile(t, target); got != "old" {
		t.Fatalf("before the commit the file reads %q", got)
	}
	commit(t, c)
	e := collect(t, c).end(t)
	if e.Code != "" || e.Entry == nil || e.Entry.Size != 10 || e.Entry.Path != "/dir/f" {
		t.Fatalf("end %+v", e)
	}
	if got := readFile(t, target); got != string(body) {
		t.Fatalf("after the commit the file reads %q", got)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode() != 0o755 || fs.FileMode(e.Entry.Mode) != 0o755 {
		t.Fatalf("mode %v, entry mode %v, want exactly 0755", info.Mode(),
			fs.FileMode(e.Entry.Mode))
	}
	noTemp(t, filepath.Dir(target), "f")
}

func TestOpenWriteWithoutSumAndEmpty(t *testing.T) {
	opt, root := rooted(t)
	c := serve(t, opt)
	request(t, c, agentwire.Request{Call: agentwire.CallOpenWrite, Path: "/e", Mode: 0o600})
	commit(t, c)
	if e := collect(t, c).end(t); e.Code != "" || e.Entry == nil || e.Entry.Size != 0 {
		t.Fatalf("end %+v", e)
	}
	if info, err := os.Stat(filepath.Join(root, "e")); err != nil || info.Mode() != 0o600 {
		t.Fatalf("stat %v, %v", info, err)
	}
}

func TestOpenWriteAbortsOnClose(t *testing.T) {
	opt, root := rooted(t)
	target := filepath.Join(root, "f")
	writeFile(t, target, []byte("old"), 0o644)
	a, b := socketPair(t)
	done := make(chan struct{})
	go func() {
		agent.Handle(context.Background(), a, opt)
		close(done)
	}()
	request(t, b, agentwire.Request{Call: agentwire.CallOpenWrite, Path: "/f", Size: 10,
		Mode: 0o644})
	sendData(t, b, []byte("01234"))
	_ = b.Close()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Handle kept a closed write open")
	}
	if got := readFile(t, target); got != "old" {
		t.Fatalf("an aborted write left %q", got)
	}
	noTemp(t, root, "f")
}

func TestOpenWriteRefusesWrongLength(t *testing.T) {
	opt, root := rooted(t)
	target := filepath.Join(root, "f")
	writeFile(t, target, []byte("old"), 0o644)

	c := serve(t, opt)
	request(t, c, agentwire.Request{Call: agentwire.CallOpenWrite, Path: "/f", Size: 3})
	sendData(t, c, []byte("abcd"))
	closeWrite(t, c)
	wantCode(t, collect(t, c).end(t), agentwire.CodeInvalid)

	c = serve(t, opt)
	request(t, c, agentwire.Request{Call: agentwire.CallOpenWrite, Path: "/f", Size: 3})
	sendData(t, c, []byte("ab"))
	commit(t, c)
	wantCode(t, collect(t, c).end(t), agentwire.CodeInvalid)

	c = serve(t, opt)
	request(t, c, agentwire.Request{Call: agentwire.CallOpenWrite, Path: "/f", Size: 3})
	sendData(t, c, []byte("abc"), []byte("d"))
	closeWrite(t, c)
	wantCode(t, collect(t, c).end(t), agentwire.CodeInvalid)

	for _, mode := range []uint32{0o1777, uint32(fs.ModeSetuid | 0o755)} {
		c = serve(t, opt)
		request(t, c, agentwire.Request{Call: agentwire.CallOpenWrite, Path: "/f", Mode: mode})
		closeWrite(t, c)
		wantCode(t, collect(t, c).end(t), agentwire.CodeInvalid)
	}
	if got := readFile(t, target); got != "old" {
		t.Fatalf("refused writes left %q", got)
	}
	noTemp(t, root, "f")
}

func TestWriteMakesParents(t *testing.T) {
	opt, root := rooted(t)
	c := serve(t, opt)
	request(t, c, agentwire.Request{Call: agentwire.CallWrite, Path: "/a/b/c", Size: 5,
		Mode: 0o640})
	sendData(t, c, []byte("hel"), []byte("lo"))
	if e := collect(t, c).end(t); e.Code != "" {
		t.Fatalf("end %+v", e)
	}
	if got := readFile(t, filepath.Join(root, "a", "b", "c")); got != "hello" {
		t.Fatalf("file reads %q", got)
	}
	if info, err := os.Stat(filepath.Join(root, "a", "b")); err != nil || !info.IsDir() {
		t.Fatalf("parent %v, %v", info, err)
	}
	if info, _ := os.Stat(filepath.Join(root, "a", "b", "c")); info.Mode() != 0o640 {
		t.Fatalf("mode %v", info.Mode())
	}

	c = serve(t, opt)
	request(t, c, agentwire.Request{Call: agentwire.CallWrite, Path: "x/y", Mode: 0o600})
	if e := collect(t, c).end(t); e.Code != "" {
		t.Fatalf("end %+v", e)
	}
	if info, err := os.Stat(filepath.Join(root, "root", "x", "y")); err != nil || info.Size() != 0 {
		t.Fatalf("a relative path under home %v, %v", info, err)
	}

	writeFile(t, filepath.Join(root, "file"), []byte("x"), 0o644)
	c = serve(t, opt)
	request(t, c, agentwire.Request{Call: agentwire.CallWrite, Path: "/file/below", Size: 1})
	sendData(t, c, []byte("z"))
	closeWrite(t, c)
	wantCode(t, collect(t, c).end(t), agentwire.CodeInvalid)

	c = serve(t, opt)
	request(t, c, agentwire.Request{Call: agentwire.CallWrite, Path: "/", Size: 1})
	closeWrite(t, c)
	wantCode(t, collect(t, c).end(t), agentwire.CodeInvalid)
}

/* Reads */

func TestReadOffsetsAndEOF(t *testing.T) {
	opt, root := rooted(t)
	writeFile(t, filepath.Join(root, "n"), []byte("0123456789"), 0o644)
	cases := []struct {
		offset, length int64
		want           string
		eof            bool
	}{
		{3, 4, "3456", false},
		{8, 4, "89", true},
		{6, 4, "6789", true},
		{0, 0, "", false},
		{10, 4, "", true},
		{12, 4, "", true},
	}
	for _, tc := range cases {
		r := call(t, opt, agentwire.Request{Call: agentwire.CallRead, Path: "/n",
			Offset: tc.offset, Length: tc.length})
		e := r.end(t)
		if e.Code != "" || string(r.data) != tc.want || e.EOF != tc.eof {
			t.Errorf("read %d at %d gave %q eof %v (end %+v), want %q eof %v", tc.length,
				tc.offset, r.data, e.EOF, e, tc.want, tc.eof)
		}
	}
	for _, req := range []agentwire.Request{
		{Call: agentwire.CallRead, Path: "/n", Offset: -1, Length: 1},
		{Call: agentwire.CallRead, Path: "/n", Length: -1},
		{Call: agentwire.CallRead, Path: "/", Length: 1},
	} {
		wantCode(t, call(t, opt, req).end(t), agentwire.CodeInvalid)
	}
	wantCode(t, call(t, opt, agentwire.Request{Call: agentwire.CallRead, Path: "/gone",
		Length: 1}).end(t), agentwire.CodeNotFound)
}

func TestReadIsExactInFrames(t *testing.T) {
	opt, root := rooted(t)
	want := randomBytes(t, 3<<20+5)
	writeFile(t, filepath.Join(root, "blob"), want, 0o644)
	r := call(t, opt, agentwire.Request{Call: agentwire.CallRead, Path: "/blob",
		Length: int64(len(want)) + 100})
	if e := r.end(t); e.Code != "" || !e.EOF {
		t.Fatalf("end %+v", e)
	}
	if !bytes.Equal(r.data, want) {
		t.Fatalf("got %d bytes with sum %s, want %d with %s", len(r.data), sum(r.data),
			len(want), sum(want))
	}
	if len(r.frames) != 5 {
		t.Fatalf("%d frames, want 4 data frames of at most 1 MiB and an end", len(r.frames))
	}
}

func TestOpenReadEndsAtOpenSize(t *testing.T) {
	opt, root := rooted(t)
	name := filepath.Join(root, "grow")
	want := randomBytes(t, 3<<20)
	writeFile(t, name, want, 0o644)

	c := serve(t, opt)
	request(t, c, agentwire.Request{Call: agentwire.CallOpenRead, Path: "/grow", Offset: 7})
	rd := agentwire.NewReader(c, agentwire.DefaultLimits())
	f, err := rd.Next()
	if err != nil || f.Kind != agentwire.KindEnd {
		t.Fatalf("first frame %q, %v, want the entry", f.Kind, err)
	}
	var first agentwire.End
	if err := agentwire.DecodeJSON(f, agentwire.DefaultLimits(), &first); err != nil {
		t.Fatal(err)
	}
	if first.Code != "" || first.Entry == nil || first.Entry.Size != int64(len(want)) ||
		!first.Entry.Regular || first.Entry.Path != "/grow" {
		t.Fatalf("first end %+v", first)
	}
	g, err := os.OpenFile(name, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.Write(bytes.Repeat([]byte{'z'}, 2<<20)); err != nil {
		t.Fatal(err)
	}
	_ = g.Close()
	r := collect(t, c)
	if !bytes.Equal(r.data, want[7:]) {
		t.Fatalf("got %d bytes, want the %d after offset 7 at open", len(r.data), len(want)-7)
	}
	if e := r.end(t); e.Code != "" || !e.EOF {
		t.Fatalf("closing end %+v", e)
	}
}

func TestOpenReadRefusals(t *testing.T) {
	opt, root := rooted(t)
	writeFile(t, filepath.Join(root, "f"), []byte("abc"), 0o644)
	if err := os.Symlink("f", filepath.Join(root, "l")); err != nil {
		t.Fatal(err)
	}
	for _, req := range []agentwire.Request{
		{Call: agentwire.CallOpenRead, Path: "/l"},
		{Call: agentwire.CallOpenRead, Path: "/"},
		{Call: agentwire.CallOpenRead, Path: "/f", Offset: 4},
		{Call: agentwire.CallOpenRead, Path: "/f", Offset: -1},
	} {
		wantCode(t, call(t, opt, req).end(t), agentwire.CodeInvalid)
	}
	wantCode(t, call(t, opt, agentwire.Request{Call: agentwire.CallOpenRead,
		Path: "/gone"}).end(t), agentwire.CodeNotFound)

	r := call(t, opt, agentwire.Request{Call: agentwire.CallOpenRead, Path: "/f", Offset: 3})
	if len(r.ends) != 2 || len(r.data) != 0 || !r.ends[1].EOF || r.ends[0].Entry == nil {
		t.Fatalf("an open at the end gave %+v", r.ends)
	}
}

func TestReadRefusesAFIFOWithoutWaiting(t *testing.T) {
	opt, root := rooted(t)
	if err := syscall.Mkfifo(filepath.Join(root, "pipe"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, call := range []string{agentwire.CallRead, agentwire.CallOpenRead} {
		e := callWithin(t, opt, agentwire.Request{Call: call, Path: "/pipe", Length: 1})
		wantCode(t, e, agentwire.CodeInvalid)
	}
}

// callWithin is call for one end, failing when the answer takes over 2 s
func callWithin(t *testing.T, opt agent.Options, req agentwire.Request) agentwire.End {
	t.Helper()
	c := serve(t, opt)
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	request(t, c, req)
	return collect(t, c).end(t)
}

/* Lists */

func TestListDepthAndLimit(t *testing.T) {
	opt, root := rooted(t)
	for _, f := range []string{"d/a", "d/b/c", "d/b/e/f"} {
		writeFile(t, filepath.Join(root, f), []byte("x"), 0o644)
	}
	paths := func(e agentwire.End) []string {
		var out []string
		for _, en := range e.Entries {
			out = append(out, en.Path)
		}
		return out
	}

	e := call(t, opt, agentwire.Request{Call: agentwire.CallList, Path: "/d", Depth: 1}).end(t)
	if got := strings.Join(paths(e), " "); got != "/d/a /d/b" || e.Truncated {
		t.Fatalf("depth 1 listed %q truncated %v", got, e.Truncated)
	}
	if !e.Entries[1].IsDir || !e.Entries[0].Regular || e.Entries[0].Size != 1 {
		t.Fatalf("entries %+v", e.Entries)
	}

	e = call(t, opt, agentwire.Request{Call: agentwire.CallList, Path: "/d", Depth: 2}).end(t)
	if got := strings.Join(paths(e), " "); got != "/d/a /d/b /d/b/c /d/b/e" || e.Truncated {
		t.Fatalf("depth 2 listed %q truncated %v", got, e.Truncated)
	}

	e = call(t, opt, agentwire.Request{Call: agentwire.CallList, Path: "/d", Depth: 3,
		Limit: 2}).end(t)
	if len(e.Entries) != 2 || !e.Truncated {
		t.Fatalf("limit 2 listed %q truncated %v", paths(e), e.Truncated)
	}
	e = call(t, opt, agentwire.Request{Call: agentwire.CallList, Path: "/d", Depth: 3,
		Limit: 5}).end(t)
	if len(e.Entries) != 5 || e.Truncated {
		t.Fatalf("limit 5 of 5 listed %q truncated %v", paths(e), e.Truncated)
	}

	for _, req := range []agentwire.Request{
		{Call: agentwire.CallList, Path: "/d", Depth: 0},
		{Call: agentwire.CallList, Path: "/d", Depth: 1, Limit: -1},
		{Call: agentwire.CallList, Path: "/d/a", Depth: 1},
	} {
		wantCode(t, call(t, opt, req).end(t), agentwire.CodeInvalid)
	}
	wantCode(t, call(t, opt, agentwire.Request{Call: agentwire.CallList, Path: "/none",
		Depth: 1}).end(t), agentwire.CodeNotFound)
}

// A walk reads at most 1,000 directories, the top one included, and says so when it stops short
func TestListStopsAtMaxListDirs(t *testing.T) {
	opt, root := rooted(t)
	// An mtime at the epoch leaves ModUnixNano out, so 1,000 entries fit in one end
	epoch := time.Unix(0, 0)
	for i := range 1000 {
		dir := filepath.Join(root, "d", fmt.Sprintf("%04d", i))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(dir, epoch, epoch); err != nil {
			t.Fatal(err)
		}
	}
	list := func(depth int) agentwire.End {
		t.Helper()
		return call(t, opt, agentwire.Request{Call: agentwire.CallList, Path: "/d",
			Depth: depth}).end(t)
	}
	if e := list(1); len(e.Entries) != 1000 || e.Truncated {
		t.Fatalf("depth 1 listed %d entries truncated %v, want 1000 in full", len(e.Entries),
			e.Truncated)
	}
	// Depth 2 has the top and its 1,000 subdirectories to read
	if e := list(2); len(e.Entries) != 1000 || !e.Truncated {
		t.Fatalf("1,001 directories listed %d entries truncated %v, want 1000 and truncated",
			len(e.Entries), e.Truncated)
	}
	if err := os.Remove(filepath.Join(root, "d", "0999")); err != nil {
		t.Fatal(err)
	}
	if e := list(2); len(e.Entries) != 999 || e.Truncated {
		t.Fatalf("1,000 directories listed %d entries truncated %v, want 999 in full",
			len(e.Entries), e.Truncated)
	}
}

func TestListEndFitsJSONCap(t *testing.T) {
	opt, root := rooted(t)
	dir := filepath.Join(root, "many")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for i := range 1500 {
		writeFile(t, filepath.Join(dir, fmt.Sprintf("%04d-%s", i, strings.Repeat("n", 80))),
			nil, 0o644)
	}
	r := call(t, opt, agentwire.Request{Call: agentwire.CallList, Path: "/many", Depth: 1})
	e := r.end(t)
	last := r.frames[len(r.frames)-1]
	if len(last.Payload) > 64<<10 {
		t.Fatalf("the end holds %d bytes", len(last.Payload))
	}
	if !e.Truncated || len(e.Entries) < 100 || len(e.Entries) >= 1500 {
		t.Fatalf("%d entries, truncated %v", len(e.Entries), e.Truncated)
	}
}

func TestListLeavesOutNamesTheWireCannotCarry(t *testing.T) {
	opt, root := rooted(t)
	writeFile(t, filepath.Join(root, "d", "ok"), nil, 0o644)
	if err := os.WriteFile(filepath.Join(root, "d", "bad\xff"), nil, 0o644); err != nil {
		t.Skipf("this filesystem takes only UTF-8 names: %v", err)
	}
	e := call(t, opt, agentwire.Request{Call: agentwire.CallList, Path: "/d", Depth: 1}).end(t)
	if len(e.Entries) != 1 || e.Entries[0].Path != "/d/ok" || !e.Truncated {
		t.Fatalf("entries %+v truncated %v", e.Entries, e.Truncated)
	}
}

func TestListSaysSoWhenADirectoryCannotBeRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads a directory of mode 0")
	}
	opt, root := rooted(t)
	writeFile(t, filepath.Join(root, "d", "a"), nil, 0o644)
	shut := filepath.Join(root, "d", "shut")
	writeFile(t, filepath.Join(shut, "x"), nil, 0o644)
	if err := os.Chmod(shut, 0); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(shut, 0o755) }()

	e := call(t, opt, agentwire.Request{Call: agentwire.CallList, Path: "/d", Depth: 2}).end(t)
	var got []string
	for _, en := range e.Entries {
		got = append(got, en.Path)
	}
	if strings.Join(got, " ") != "/d/a /d/shut" || !e.Truncated {
		t.Fatalf("listed %q truncated %v, want the two entries and truncated", got, e.Truncated)
	}
	wantCode(t, call(t, opt, agentwire.Request{Call: agentwire.CallList, Path: "/d/shut",
		Depth: 1}).end(t), agentwire.CodeInvalid)
}

/* Serve */

func TestServe(t *testing.T) {
	dir, err := os.MkdirTemp("", "agent")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	l, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- agent.Serve(ctx, l, agent.Options{Root: dir}) }()

	for range 3 {
		c, err := net.Dial("unix", filepath.Join(dir, "s"))
		if err != nil {
			t.Fatal(err)
		}
		request(t, c, agentwire.Request{Call: agentwire.CallPing})
		if e := collect(t, c).end(t); e.Code != "" {
			t.Fatalf("ping %+v", e)
		}
		_ = c.Close()
	}

	c, err := net.Dial("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	request(t, c, agentwire.Request{Call: agentwire.CallExec,
		Argv: []string{"sh", "-c", "echo $$; sleep 100"}})
	f, err := agentwire.NewReader(c, agentwire.DefaultLimits()).Next()
	if err != nil {
		t.Fatal(err)
	}
	pgid, _ := strconv.Atoi(strings.TrimSpace(string(f.Payload)))
	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("Serve ended with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Serve kept running after its context ended")
	}
	// Serve reaps only the leader, so the killed member may linger briefly until init reaps it
	deadline := time.Now().Add(2 * time.Second)
	for pgid > 0 && syscall.Kill(-pgid, 0) == nil {
		if time.Now().After(deadline) {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			t.Fatal("an exec outlived Serve by 2 s")
		}
		time.Sleep(time.Millisecond)
	}

	if err := agent.Serve(context.Background(), l, agent.Options{}); err == nil {
		t.Fatal("Serve on a closed listener returned nil")
	}
	if err := agent.Serve(context.Background(), l, agent.Options{Root: "relative"}); err == nil {
		t.Fatal("Serve took a relative root")
	}
}
