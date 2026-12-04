package agent

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/bugnet-sh/bugnet-run/agentwire"
	"github.com/bugnet-sh/bugnet-run/internal/sandbox"
)

const (
	// defaultPath is the PATH an exec gets unless its env sets one
	defaultPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	// pipeChunk is the most stdout one read of the pipe takes
	pipeChunk = 64 << 10
	// quietAfterExit ends the output of an exited command once its stdout stays empty this long
	quietAfterExit = 100 * time.Millisecond
	// groupKills and groupKillGap bound how long a cancel keeps killing a process group
	groupKills   = 100
	groupKillGap = 10 * time.Millisecond
	// entropyLen is the host random bytes an identity call mixes into the kernel
	entropyLen = 32
)

// oomScoreFile holds the agent's own OOM score, which init sets to -1000
const oomScoreFile = "/proc/self/oom_score_adj"

// startMu keeps one start at a time while the agent's OOM score is lowered for it
var startMu sync.Mutex

/* Exec */

// exec runs argv in a process group of its own, streams its stdout and sends its exit code
func (a *call) exec(req agentwire.Request) {
	cmd, err := a.command(req)
	if err != nil {
		a.fail(err, false)
		return
	}
	r, w, err := os.Pipe()
	if err != nil {
		a.fail(err, false)
		return
	}
	defer func() { _ = r.Close() }()
	cmd.Stdout = w
	err = start(cmd)
	_ = w.Close()
	if err != nil {
		_ = a.end(agentwire.End{Code: startCode(err)})
		return
	}
	pgid := cmd.Process.Pid
	exited := make(chan struct{})
	go func() {
		awaitExit(cmd)
		close(exited)
	}()
	stop := make(chan struct{})
	defer close(stop)
	chunks := make(chan []byte)
	var quiet atomic.Bool
	go a.pump(r, chunks, stop, &quiet)
	// The host sends nothing after an exec request, so any frame or a close cancels it
	cancelled := make(chan struct{})
	go func() {
		_, _ = a.hostReader().Next()
		close(cancelled)
	}()

	if !a.relay(r, &quiet, chunks, exited, cancelled) {
		// On Linux the leader is still unreaped, so no other group can hold its number here
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		reap(cmd, exited)
		killGroup(pgid)
		return
	}
	code, ok := exitCode(reap(cmd, exited))
	if !ok {
		_ = a.end(agentwire.End{Code: agentwire.CodeInternal})
		return
	}
	_ = a.end(agentwire.End{Exit: &code})
}

// relay sends stdout as out frames, true once the command has exited and its output has ended
func (a *call) relay(
	r *os.File, quiet *atomic.Bool, chunks <-chan []byte, exited, cancelled <-chan struct{},
) bool {
	var (
		gone    bool
		pending []byte
		turn    <-chan time.Time
	)
	for chunks != nil || !gone || len(pending) > 0 {
		if len(pending) > 0 && turn == nil {
			if d := a.send.wait(); d > 0 {
				turn = time.After(d)
			} else {
				n := min(len(pending), maxChunk)
				if a.send.frame(agentwire.KindOut, pending[:n]) != nil {
					return false
				}
				pending = pending[:copy(pending, pending[n:])]
				continue
			}
		}
		// A full frame waits for its turn before the pipe is read again
		in := chunks
		if len(pending) >= maxChunk {
			in = nil
		}
		select {
		case b, ok := <-in:
			if !ok {
				chunks = nil
				continue
			}
			pending = append(pending, b...)
		case <-exited:
			gone, exited = true, nil
			quiet.Store(true)
			// A read already waiting found the pipe empty, so its wait counts as quiet too
			_ = r.SetReadDeadline(a.opt.now().Add(quietAfterExit))
		case <-turn:
			turn = nil
		case <-cancelled:
			return false
		case <-a.ctx.Done():
			return false
		}
	}
	return true
}

// reap collects the leader once it has exited and returns how it ended
func reap(cmd *exec.Cmd, exited <-chan struct{}) *os.ProcessState {
	<-exited
	if cmd.ProcessState == nil {
		_ = cmd.Wait()
	}
	return cmd.ProcessState
}

// killGroup kills the group again until it is empty, since a child forked during a kill escapes it
func killGroup(pgid int) {
	for range groupKills {
		if syscall.Kill(-pgid, syscall.SIGKILL) != nil {
			return
		}
		time.Sleep(groupKillGap)
	}
}

// pump passes each read of r on until r ends, a read after the exit waiting quietAfterExit at most
func (a *call) pump(r *os.File, chunks chan<- []byte, stop <-chan struct{}, quiet *atomic.Bool) {
	defer close(chunks)
	buf := make([]byte, pipeChunk)
	for {
		// Timed from each read, so a slow host never cuts bytes still in the pipe
		if quiet.Load() {
			_ = r.SetReadDeadline(a.opt.now().Add(quietAfterExit))
		}
		n, err := r.Read(buf)
		if n > 0 {
			select {
			case chunks <- append([]byte(nil), buf[:n]...):
			case <-stop:
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// command builds argv with no shell, stdin and stderr on /dev/null, in a group of its own
func (a *call) command(req agentwire.Request) (*exec.Cmd, error) {
	if len(req.Argv) == 0 || req.Argv[0] == "" {
		return nil, invalid("exec needs a command")
	}
	for _, arg := range req.Argv {
		if strings.IndexByte(arg, 0) >= 0 {
			return nil, invalid("an argument holds NUL")
		}
	}
	env, err := environ(req.Env)
	if err != nil {
		return nil, err
	}
	dir := a.root.Path(home)
	if req.Cwd != "" {
		p, err := sandboxPath(req.Cwd)
		if err != nil {
			return nil, err
		}
		dir = a.root.Path(p)
	} else if info, err := os.Stat(dir); err != nil || !info.IsDir() {
		dir = a.root.Dir()
	}
	prog, err := lookPath(req.Argv[0], pathOf(env))
	if err != nil {
		return nil, err
	}
	return &exec.Cmd{
		Path: prog, Args: req.Argv, Env: env, Dir: dir,
		SysProcAttr: &syscall.SysProcAttr{Setpgid: true},
	}, nil
}

// environ is PATH and HOME, then the request's variables, sorted by name
func environ(extra map[string]string) ([]string, error) {
	vars := map[string]string{"PATH": defaultPath, "HOME": home}
	for k, v := range extra {
		if k == "" || strings.ContainsAny(k, "=\x00") {
			return nil, invalid("environment name %q", k)
		}
		if strings.IndexByte(v, 0) >= 0 {
			return nil, invalid("environment value of %s holds NUL", k)
		}
		vars[k] = v
	}
	env := make([]string, 0, len(vars))
	for _, k := range slices.Sorted(maps.Keys(vars)) {
		env = append(env, k+"="+vars[k])
	}
	return env, nil
}

func pathOf(env []string) string {
	for _, kv := range env {
		if v, ok := strings.CutPrefix(kv, "PATH="); ok {
			return v
		}
	}
	return ""
}

// lookPath finds name in the absolute directories of list, taking a name with a slash as it is
func lookPath(name, list string) (string, error) {
	if strings.Contains(name, "/") {
		return name, nil
	}
	for _, dir := range filepath.SplitList(list) {
		if !filepath.IsAbs(dir) {
			continue
		}
		p := filepath.Join(dir, name)
		if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() &&
			info.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", invalid("%s is not on PATH", name)
}

// start runs cmd at OOM score 0 though the agent runs protected, so the kernel may kill it
func start(cmd *exec.Cmd) error {
	startMu.Lock()
	defer startMu.Unlock()
	if restore, ok := unprotect(); ok {
		defer restore()
	}
	return cmd.Start()
}

// unprotect raises a negative OOM score of the agent to 0 and returns what puts it back
func unprotect() (func(), bool) {
	b, err := os.ReadFile(oomScoreFile)
	if err != nil {
		return nil, false
	}
	old := strings.TrimSpace(string(b))
	if n, err := strconv.Atoi(old); err != nil || n >= 0 {
		return nil, false
	}
	if setOOMScore("0") != nil {
		return nil, false
	}
	return func() {
		if err := setOOMScore(old); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "bugnet-run: restore oom_score_adj %s: %v\n", old, err)
		}
	}, true
}

func setOOMScore(v string) error {
	f, err := os.OpenFile(oomScoreFile, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	_, err = f.WriteString(v)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// startCode is invalid for a request that names nothing runnable, internal when resources ran out
func startCode(err error) string {
	for _, errno := range []syscall.Errno{syscall.EAGAIN, syscall.ENOMEM, syscall.EMFILE,
		syscall.ENFILE} {
		if errors.Is(err, errno) {
			return agentwire.CodeInternal
		}
	}
	return agentwire.CodeInvalid
}

// exitCode is the command's own code, or 128 plus the signal that ended it
func exitCode(s *os.ProcessState) (int, bool) {
	if s == nil {
		return 0, false
	}
	if ws, ok := s.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal()), true
	}
	return s.ExitCode(), s.Exited()
}

/* Identity */

// identity is what one identity call sets in a guest restored from a snapshot
type identity struct {
	clock     int64
	entropy   []byte
	machineID string
	bootID    string
}

// identity sets the clock, reseeds the kernel and gives the guest fresh machine and boot ids
func (a *call) identity(req agentwire.Request) {
	id, err := checkIdentity(req)
	if err != nil {
		a.fail(err, false)
		return
	}
	if err := setIdentity(a.root, id); err != nil {
		_ = a.end(agentwire.End{Code: agentwire.CodeInternal})
		return
	}
	_ = a.end(agentwire.End{})
}

func checkIdentity(req agentwire.Request) (identity, error) {
	switch {
	case req.ClockUnixNano <= 0:
		return identity{}, invalid("identity needs the host's clock")
	case len(req.Entropy) != entropyLen:
		return identity{}, invalid("identity needs %d random bytes, not %d", entropyLen,
			len(req.Entropy))
	case len(req.MachineID) != 32 || !lowerHex(req.MachineID) ||
		strings.Trim(req.MachineID, "0") == "":
		return identity{}, invalid("machine id %q", req.MachineID)
	case !uuid(req.BootID):
		return identity{}, invalid("boot id %q", req.BootID)
	}
	return identity{clock: req.ClockUnixNano, entropy: req.Entropy, machineID: req.MachineID,
		bootID: req.BootID}, nil
}

func lowerHex(s string) bool {
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// uuid accepts the lowercase 8-4-4-4-12 form the kernel's boot_id reads
func uuid(s string) bool {
	parts := strings.Split(s, "-")
	if len(parts) != 5 {
		return false
	}
	for i, n := range []int{8, 4, 4, 4, 12} {
		if len(parts[i]) != n || !lowerHex(parts[i]) {
			return false
		}
	}
	return true
}

// Guest files the identity call writes, each mapped through the root
const (
	machineIDFile = "/etc/machine-id"
	bootIDFile    = "/proc/sys/kernel/random/boot_id"
	bootIDSource  = sandbox.RunDir + "/boot_id"
	urandom       = "/dev/urandom"
)
