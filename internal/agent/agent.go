// Package agent answers the host's calls on vsock port 52 inside a self guest, one per connection
package agent

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"syscall"
	"time"

	"github.com/bugnet-sh/bugnet-run/agentwire"
	"github.com/bugnet-sh/bugnet-run/internal/sandbox"
)

const (
	// home is where relative paths and an exec without a cwd start
	home = "/root"
	// maxChunk is the most bytes one out or data frame carries
	maxChunk = 1 << 20
	// frameGap keeps the agent at 1,000 frames a second, half what the host's helper takes
	frameGap = time.Millisecond
	// requestWait is how long a new connection may take to send its request
	requestWait = 10 * time.Second
	// drainWait bounds how long the agent reads and drops frames after refusing a write
	drainWait = 5 * time.Second
	// hostFrames loosely caps the frames a second from the host, which the agent trusts
	hostFrames = 100_000
	// maxPath is the longest sandbox path a call takes or an entry carries
	maxPath = 4096
)

// Options shape how the agent answers
type Options struct {
	// Root maps every sandbox path under a directory, empty or / in a guest
	Root string
	// Now replaces time.Now when set, so a skewed clock only moves where wall-clock deadlines land
	Now func() time.Time
}

func (o Options) now() time.Time {
	if o.Now != nil {
		return o.Now()
	}
	return time.Now()
}

// Serve answers each connection l accepts until ctx ends, then cancels the calls still running
func Serve(ctx context.Context, l net.Listener, opt Options) error {
	if _, err := sandbox.NewRoot(opt.Root); err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(ctx)
	var calls sync.WaitGroup
	defer calls.Wait()
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()
	pause := time.Duration(0)
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			if !retryable(err) {
				return err
			}
			pause = min(max(2*pause, 5*time.Millisecond), time.Second)
			select {
			case <-time.After(pause):
			case <-ctx.Done():
				return nil
			}
			continue
		}
		pause = 0
		calls.Go(func() { Handle(ctx, c, opt) })
	}
}

// retryable reports an accept failure that passes once resources free up
func retryable(err error) bool {
	for _, errno := range []syscall.Errno{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS,
		syscall.ENOMEM, syscall.ECONNABORTED, syscall.EINTR, syscall.EAGAIN} {
		if errors.Is(err, errno) {
			return true
		}
	}
	return false
}

// Handle answers the one call c carries and closes c, closing it early once ctx ends
func Handle(ctx context.Context, c net.Conn, opt Options) {
	defer func() { _ = c.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	a := &call{ctx: ctx, conn: c, opt: opt, send: &sender{w: c, now: opt.now}}
	root, err := sandbox.NewRoot(opt.Root)
	if err != nil {
		_ = a.end(agentwire.End{Code: agentwire.CodeInternal})
		return
	}
	a.root = root
	req, err := a.request()
	if errors.Is(err, errRefused) {
		_ = a.end(agentwire.End{Code: agentwire.CodeInvalid})
	}
	if err != nil {
		return
	}
	a.dispatch(req)
}

// errRefused marks a request the agent read but will not run
var errRefused = errors.New("agent: request refused")

// call is one connection and the call it carries
type call struct {
	ctx  context.Context
	conn net.Conn
	opt  Options
	root sandbox.Root
	send *sender
}

// request reads the req frame within requestWait
func (a *call) request() (agentwire.Request, error) {
	var req agentwire.Request
	limits := agentwire.Limits{FramesPerSecond: hostFrames,
		Deadline: a.opt.now().Add(requestWait)}
	f, err := agentwire.NewReader(a.conn, limits).Next()
	if err != nil {
		if errors.Is(err, agentwire.ErrTooLarge) || errors.Is(err, agentwire.ErrUnknownKind) {
			return req, fmt.Errorf("%w: %w", errRefused, err)
		}
		return req, err
	}
	if err := a.conn.SetReadDeadline(time.Time{}); err != nil {
		return req, err
	}
	if f.Kind != agentwire.KindReq {
		return req, fmt.Errorf("%w: a %q frame before the request", errRefused, f.Kind)
	}
	if err := agentwire.DecodeJSON(f, agentwire.DefaultLimits(), &req); err != nil {
		return req, fmt.Errorf("%w: %w", errRefused, err)
	}
	return req, nil
}

func (a *call) dispatch(req agentwire.Request) {
	switch req.Call {
	case agentwire.CallPing:
		_ = a.end(agentwire.End{})
	case agentwire.CallIdentity:
		a.identity(req)
	case agentwire.CallExec:
		a.exec(req)
	case agentwire.CallRead:
		a.read(req)
	case agentwire.CallWrite:
		a.write(req, false)
	case agentwire.CallOpenWrite:
		a.write(req, true)
	case agentwire.CallOpenRead:
		a.openRead(req)
	case agentwire.CallList:
		a.list(req)
	case agentwire.CallStat:
		a.stat(req)
	case agentwire.CallRealpath:
		a.realpath(req)
	default:
		_ = a.end(agentwire.End{Code: agentwire.CodeInvalid})
	}
}

// hostReader reads the frames the host sends after its request
func (a *call) hostReader() *agentwire.Reader {
	return agentwire.NewReader(a.conn, agentwire.Limits{FramesPerSecond: hostFrames})
}

// end sends the end frame that closes the call
func (a *call) end(e agentwire.End) error { return a.send.end(e) }

// fail ends the call with the code err carries
func (a *call) fail(err error, writing bool) { _ = a.end(agentwire.End{Code: code(err, writing)}) }

// refuse ends a call the host may still be sending to, then drops what it sends for a while
func (a *call) refuse(err error, writing bool) {
	if a.end(agentwire.End{Code: code(err, writing)}) != nil {
		return
	}
	// Closing with frames unread could reset the stream before the host reads the end
	if a.conn.SetReadDeadline(a.opt.now().Add(drainWait)) == nil {
		_, _ = io.Copy(io.Discard, a.conn)
	}
}

/* Frames out */

// sender writes the agent's frames at most one per frameGap, so no burst trips the helper
type sender struct {
	w    io.Writer
	now  func() time.Time
	last time.Time
}

// wait is how long the next frame must wait for its turn
func (s *sender) wait() time.Duration {
	if s.last.IsZero() {
		return 0
	}
	return s.last.Add(frameGap).Sub(s.now())
}

func (s *sender) frame(k agentwire.Kind, p []byte) error {
	if d := s.wait(); d > 0 {
		time.Sleep(d)
	}
	err := agentwire.WriteFrame(s.w, agentwire.Frame{Kind: k, Payload: p})
	s.last = s.now()
	return err
}

// end encodes e with zero fields left out, refusing invalid UTF-8 instead of mangling it
func (s *sender) end(e agentwire.End) error {
	b, err := json.Marshal(e, json.OmitZeroStructFields(true))
	if err != nil {
		b = []byte(`{"code":"` + agentwire.CodeInternal + `"}`)
	}
	return s.frame(agentwire.KindEnd, b)
}

/* Codes */

// codeError is a failure whose end code is already decided
type codeError struct {
	code string
	err  error
}

func (e *codeError) Error() string { return e.code + ": " + e.err.Error() }
func (e *codeError) Unwrap() error { return e.err }

func invalid(format string, args ...any) error {
	return &codeError{code: agentwire.CodeInvalid, err: fmt.Errorf(format, args...)}
}

// code maps err to an end code, a path through a file being not_found unless the call writes
func code(err error, writing bool) string {
	var ce *codeError
	switch {
	case errors.As(err, &ce):
		return ce.code
	case errors.Is(err, syscall.ENOSPC), errors.Is(err, syscall.EDQUOT):
		return agentwire.CodeNoSpace
	case errors.Is(err, syscall.ENOENT):
		return agentwire.CodeNotFound
	case errors.Is(err, syscall.ENOTDIR):
		if writing {
			return agentwire.CodeInvalid
		}
		return agentwire.CodeNotFound
	}
	for _, errno := range []syscall.Errno{syscall.EISDIR, syscall.ELOOP, syscall.ENAMETOOLONG,
		syscall.EINVAL, syscall.EEXIST, syscall.ENOTEMPTY, syscall.EROFS, syscall.EPERM,
		syscall.EACCES, syscall.ETXTBSY, syscall.EXDEV, syscall.EBUSY} {
		if errors.Is(err, errno) {
			return agentwire.CodeInvalid
		}
	}
	return agentwire.CodeInternal
}
