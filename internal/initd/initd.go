// Package initd is PID 1 of a self guest, which mounts, reaps and keeps the agent running
package initd

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/bugnet-sh/bugnet-run/internal/sandbox"
)

const (
	// backoff is the least time between two starts of the agent
	backoff = time.Second
	// stopGrace is how long a stopping agent has between SIGTERM and SIGKILL
	stopGrace = 5 * time.Second
	// killWait bounds the wait for the agent to go after SIGKILL
	killWait = time.Second
	// oomScoreFile holds init's own OOM score, which the agent inherits
	oomScoreFile = "/proc/self/oom_score_adj"
	// agentOOMScore keeps the guest's OOM killer off the agent
	agentOOMScore = "-1000"
	// guestPath is the PATH the agent starts with
	guestPath = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
	// kmsg is the kernel log, which the guest's dmesg reads
	kmsg = "/dev/kmsg"
	// guestHostname is the name every self guest answers to
	guestHostname = "bugnet"
	// guestOpenFiles is the soft and hard open files limit of the agent and every command
	guestOpenFiles = 1 << 20
)

// Mount is one filesystem init mounts, skipped where its target is a mount point already
type Mount struct {
	Target string
	FSType string
	// Data is the filesystem's own options
	Data   string
	NoSuid bool
	NoDev  bool
	NoExec bool
}

// Dir is a directory init makes with exactly its mode where nothing exists yet
type Dir struct {
	Path string
	Mode fs.FileMode
}

// Symlink is a link init makes where nothing exists yet
type Symlink struct {
	Path   string
	Target string
}

// Plan is what init sets up before the agent starts, in this order
type Plan struct {
	Mounts     []Mount
	Dirs       []Dir
	Symlinks   []Symlink
	Interfaces []string
	// Hostname is the name init gives the system, empty leaving it as it is
	Hostname string
	// OpenFiles is init's soft and hard RLIMIT_NOFILE, which every child inherits, zero leaving it
	OpenFiles uint64
}

// GuestPlan is the plan of a self guest, whose kernel set eth0 up from its ip= argument
func GuestPlan() Plan {
	return Plan{
		Mounts: []Mount{
			{Target: "/proc", FSType: "proc", NoSuid: true, NoDev: true, NoExec: true},
			{Target: "/sys", FSType: "sysfs", NoSuid: true, NoDev: true, NoExec: true},
			{Target: "/dev", FSType: "devtmpfs", Data: "mode=0755", NoSuid: true},
			{Target: "/dev/pts", FSType: "devpts", Data: "gid=5,mode=0620,ptmxmode=0666",
				NoSuid: true, NoExec: true},
			// POSIX shared memory and semaphores, as Python's multiprocessing takes them
			{Target: "/dev/shm", FSType: "tmpfs", Data: "mode=1777", NoSuid: true, NoDev: true},
			{Target: "/run", FSType: "tmpfs", Data: "mode=0755", NoSuid: true, NoDev: true},
			{Target: "/sys/fs/cgroup", FSType: "cgroup2", NoSuid: true, NoDev: true,
				NoExec: true},
			// /tmp stays a directory of the root disk, so its files take the disk and not memory
		},
		// The fresh /run hides the image's /run/lock, where /var/lock points
		Dirs: []Dir{{Path: "/run/lock", Mode: 0o777 | fs.ModeSticky}},
		// devtmpfs has none of these, which shells and scripts open
		Symlinks: []Symlink{
			{Path: "/dev/fd", Target: "/proc/self/fd"},
			{Path: "/dev/stdin", Target: "/proc/self/fd/0"},
			{Path: "/dev/stdout", Target: "/proc/self/fd/1"},
			{Path: "/dev/stderr", Target: "/proc/self/fd/2"},
		},
		Interfaces: []string{"lo"},
		Hostname:   guestHostname,
		OpenFiles:  guestOpenFiles,
	}
}

// Options shape init
type Options struct {
	// Root maps the plan's paths under a directory, empty meaning /
	Root string
	Plan Plan
	// Agent is the agent's argv, its first word a path, kept running backoff apart at least
	Agent []string
	// Env is the agent's environment, nil meaning init's own
	Env []string
	// Log takes init's lines and, as a file, the agent's output, nil meaning /dev/kmsg or stderr
	Log io.Writer
}

// Guest is init as a self guest runs it
func Guest() Options {
	return Options{
		Plan:  GuestPlan(),
		Agent: []string{sandbox.RunnerPath, "agent"},
		Env:   []string{"PATH=" + guestPath, "HOME=/root"},
	}
}

// Run sets the plan up, then reaps every child and keeps the agent running until ctx ends
func Run(ctx context.Context, opt Options) int {
	// The plan comes first, since /dev/kmsg may need /dev mounted
	problems := setUp(opt.Root, opt.Plan)
	log, out, closeLog := openLog(opt.Log)
	defer closeLog()
	for _, err := range problems {
		log.printf("%v", err)
	}
	if err := os.WriteFile(oomScoreFile, []byte(agentOOMScore), 0); err != nil {
		log.printf("oom_score_adj: %v", err)
	}
	null, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		log.printf("%v", err)
	} else {
		defer func() { _ = null.Close() }()
	}
	if out == nil {
		out = null
	}
	sigs := make(chan os.Signal, 64)
	// Catching every signal keeps the runtime from ending PID 1 on one, and a child gets defaults
	signal.Notify(sigs)
	defer signal.Stop(sigs)
	k := &keeper{opt: opt, log: log, sigs: sigs, stdin: null, out: out}
	return k.loop(ctx)
}

// setUp makes the plan under dir and returns what failed, trying every step whatever failed
func setUp(dir string, plan Plan) []error {
	root, err := sandbox.NewRoot(dir)
	if err != nil {
		return []error{err}
	}
	var errs []error
	for _, m := range plan.Mounts {
		if err := mount(root.Path(m.Target), m); err != nil {
			errs = append(errs, fmt.Errorf("mount %s on %s: %w", m.FSType, m.Target, err))
		}
	}
	for _, d := range plan.Dirs {
		if err := mkdir(root.Path(d.Path), d.Mode); err != nil {
			errs = append(errs, fmt.Errorf("make %s: %w", d.Path, err))
		}
	}
	for _, s := range plan.Symlinks {
		if err := symlink(root.Path(s.Path), s.Target); err != nil {
			errs = append(errs, fmt.Errorf("link %s: %w", s.Path, err))
		}
	}
	for _, name := range plan.Interfaces {
		if err := linkUp(name); err != nil {
			errs = append(errs, fmt.Errorf("bring up %s: %w", name, err))
		}
	}
	if plan.Hostname != "" {
		if err := setHostname(plan.Hostname); err != nil {
			errs = append(errs, fmt.Errorf("set the hostname %s: %w", plan.Hostname, err))
		}
	}
	if plan.OpenFiles > 0 {
		// syscall.Setrlimit also stops Go from putting the old soft limit back in each child
		lim := syscall.Rlimit{Cur: plan.OpenFiles, Max: plan.OpenFiles}
		if err := syscall.Setrlimit(syscall.RLIMIT_NOFILE, &lim); err != nil {
			errs = append(errs, fmt.Errorf("set the open files limit to %d: %w", plan.OpenFiles,
				err))
		}
	}
	return errs
}

// mkdir makes the directory path with mode whatever the umask, unless something is at path already
func mkdir(path string, mode fs.FileMode) error {
	err := os.Mkdir(path, mode)
	if errors.Is(err, fs.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

// symlink points path at target unless something is at path already
func symlink(path, target string) error {
	_, err := os.Lstat(path)
	if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return os.Symlink(target, path)
}

// openLog returns init's logger and the file for the agent's output, nil meaning /dev/null
func openLog(w io.Writer) (logger, *os.File, func()) {
	if w != nil {
		f, _ := w.(*os.File)
		return logger{w: w}, f, func() {}
	}
	f, err := os.OpenFile(kmsg, os.O_WRONLY, 0)
	if err != nil {
		return logger{w: os.Stderr}, os.Stderr, func() {}
	}
	return logger{w: f}, f, func() { _ = f.Close() }
}

// logger writes each line in one write, so each is one record of /dev/kmsg
type logger struct{ w io.Writer }

func (l logger) printf(format string, args ...any) {
	_, _ = fmt.Fprintf(l.w, "bugnet-init: %s\n", fmt.Sprintf(format, args...))
}

// keeper runs the agent and reaps on one goroutine, so no pid is signalled after its reap
type keeper struct {
	opt  Options
	log  logger
	sigs chan os.Signal
	// stdin and out are the agent's standard files, kept open for every start
	stdin, out *os.File
	// pid is the running agent, zero when none runs
	pid  int
	last time.Time
}

// loop reaps on every signal and starts the agent whenever none runs and backoff has passed
func (k *keeper) loop(ctx context.Context) int {
	var retry <-chan time.Time
	for {
		k.reap()
		if ctx.Err() != nil {
			return k.stop()
		}
		if k.pid == 0 && len(k.opt.Agent) > 0 && retry == nil {
			if time.Since(k.last) >= backoff {
				k.start()
			}
			if k.pid == 0 {
				retry = time.After(time.Until(k.last.Add(backoff)))
			}
		}
		select {
		case <-ctx.Done():
		case <-k.sigs:
		case <-retry:
			retry = nil
		}
	}
}

// start runs the agent in a session of its own, from /
func (k *keeper) start() {
	k.last = time.Now()
	env := k.opt.Env
	if env == nil {
		env = os.Environ()
	}
	pid, err := syscall.ForkExec(k.opt.Agent[0], k.opt.Agent, &syscall.ProcAttr{
		Dir:   "/",
		Env:   env,
		Files: []uintptr{fd(k.stdin), fd(k.out), fd(k.out)},
		Sys:   &syscall.SysProcAttr{Setsid: true},
	})
	if err != nil {
		k.log.printf("start %s: %v", k.opt.Agent[0], err)
		return
	}
	k.pid = pid
}

// fd is f's descriptor, or one the child finds closed when f is nil
func fd(f *os.File) uintptr {
	if f == nil {
		return ^uintptr(0)
	}
	return f.Fd()
}

// reap collects every child that has exited, the orphans the kernel hands PID 1 included
func (k *keeper) reap() {
	for {
		var ws syscall.WaitStatus
		pid, err := syscall.Wait4(-1, &ws, syscall.WNOHANG, nil)
		if errors.Is(err, syscall.EINTR) {
			continue
		}
		if err != nil || pid <= 0 {
			return
		}
		if pid == k.pid {
			k.pid = 0
			k.log.printf("agent pid %d %s", pid, ended(ws))
		}
	}
}

func ended(ws syscall.WaitStatus) string {
	switch {
	case ws.Exited():
		return fmt.Sprintf("exited with status %d", ws.ExitStatus())
	case ws.Signaled():
		return fmt.Sprintf("ended by %v", ws.Signal())
	}
	return "ended"
}

// stop ends the agent with SIGTERM, then SIGKILL after stopGrace, and is 1 if it outlives both
func (k *keeper) stop() int {
	if k.pid == 0 {
		return 0
	}
	_ = syscall.Kill(k.pid, syscall.SIGTERM)
	if k.await(stopGrace) {
		return 0
	}
	_ = syscall.Kill(k.pid, syscall.SIGKILL)
	if k.await(killWait) {
		return 0
	}
	k.log.printf("agent pid %d outlived SIGKILL", k.pid)
	return 1
}

// await reaps until the agent has gone or d has passed
func (k *keeper) await(d time.Duration) bool {
	deadline := time.After(d)
	for {
		k.reap()
		if k.pid == 0 {
			return true
		}
		select {
		case <-k.sigs:
		case <-deadline:
			k.reap()
			return k.pid == 0
		}
	}
}
