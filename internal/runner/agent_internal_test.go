package runner

import (
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/bugnet-sh/bugnet-run/agentwire"
)

// agentCall sends req to the agent listening at sock and returns its output and end frame
func agentCall(t *testing.T, sock string, req agentwire.Request) ([]byte, agentwire.End) {
	t.Helper()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	b, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	if err := agentwire.WriteFrame(c, agentwire.Frame{Kind: agentwire.KindReq,
		Payload: b}); err != nil {
		t.Fatal(err)
	}
	rd := agentwire.NewReader(c, agentwire.DefaultLimits())
	var out []byte
	for {
		f, err := rd.Next()
		if err != nil {
			t.Fatalf("%s call: %v", req.Call, err)
		}
		switch f.Kind {
		case agentwire.KindOut:
			out = append(out, f.Payload...)
		case agentwire.KindEnd:
			var e agentwire.End
			if err := agentwire.DecodeJSON(f, agentwire.DefaultLimits(), &e); err != nil {
				t.Fatal(err)
			}
			return out, e
		default:
			t.Fatalf("%s call answered a %q frame", req.Call, f.Kind)
		}
	}
}

// The agent outlives a SIGHUP, yet every command it runs gets SIGHUP at its default action
func TestServeAgentLeavesSIGHUPToCommands(t *testing.T) {
	// A short directory, since a Unix socket path holds at most 104 bytes on macOS
	dir, err := os.MkdirTemp("", "agent")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	sock := filepath.Join(dir, "s")
	l, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- serveAgent(l, dir) }()
	defer func() {
		_ = l.Close()
		select {
		case err := <-served:
			if !errors.Is(err, net.ErrClosed) {
				t.Errorf("serveAgent ended with %v, want a closed listener", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("serveAgent kept running after its listener closed")
		}
	}()

	if _, e := agentCall(t, sock, agentwire.Request{Call: agentwire.CallPing}); e.Code != "" {
		t.Fatalf("ping %+v", e)
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	out, e := agentCall(t, sock, agentwire.Request{Call: agentwire.CallExec,
		Argv: []string{"sh", "-c", "kill -HUP $$; echo alive"}})
	if e.Code != "" || e.Exit == nil || *e.Exit != 128+int(syscall.SIGHUP) {
		exit := -1
		if e.Exit != nil {
			exit = *e.Exit
		}
		t.Fatalf("code %q exit %d out %q, want exit 129 from the hangup", e.Code, exit, out)
	}
}
