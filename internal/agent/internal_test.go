package agent

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"runtime"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// The group stands for one that took a cancelled group's number after the agent reaped its leader
func TestKillGroupRepeatsOnlyOffLinux(t *testing.T) {
	cmd := exec.Command("sleep", "60")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()
	killGroup(cmd.Process.Pid)
	select {
	case <-exited:
		if runtime.GOOS == "linux" {
			t.Fatal("killGroup killed a group on Linux, where the first kill reached every member")
		}
	case <-time.After(300 * time.Millisecond):
		_ = cmd.Process.Kill()
		<-exited
		if runtime.GOOS != "linux" {
			t.Fatal("killGroup left the group running off Linux")
		}
	}
}

// A host slower than quietAfterExit must not cost the bytes still in the pipe at the exit
func TestPumpKeepsPipedBytesWhileTheHostIsSlow(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	// w stays open, as a child left behind would hold it
	defer func() { _ = w.Close() }()
	want := bytes.Repeat([]byte("0123456789abcdef"), 3*pipeChunk/16)
	go func() { _, _ = w.Write(want) }()

	a := &call{ctx: context.Background()}
	var quiet atomic.Bool
	quiet.Store(true)
	_ = r.SetReadDeadline(time.Now().Add(quietAfterExit))
	chunks := make(chan []byte)
	stop := make(chan struct{})
	defer close(stop)
	go a.pump(r, chunks, stop, &quiet)

	var got []byte
	for b := range chunks {
		got = append(got, b...)
		time.Sleep(2 * quietAfterExit)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("got %d of %d bytes", len(got), len(want))
	}
}
