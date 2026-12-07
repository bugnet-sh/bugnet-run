package agent

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

const (
	// afVsock is AF_VSOCK, which the syscall package does not name
	afVsock = 40
	// cidAny is VMADDR_CID_ANY, which takes connections to any CID of this guest
	cidAny = 0xffffffff
	// vsockBacklog is how many connections may wait to be accepted
	vsockBacklog = 128
)

// sockaddrVM is struct sockaddr_vm from linux/vm_sockets.h
type sockaddrVM struct {
	Family    uint16
	Reserved1 uint16
	Port      uint32
	CID       uint32
	Flags     uint8
	Zero      [3]uint8
}

// ListenVsock listens on port of any CID through raw AF_VSOCK syscalls, which net lacks
func ListenVsock(port uint32) (net.Listener, error) {
	fd, err := syscall.Socket(afVsock,
		syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0)
	if err != nil {
		return nil, os.NewSyscallError("socket", err)
	}
	sa := sockaddrVM{Family: afVsock, Port: port, CID: cidAny}
	if _, _, errno := syscall.Syscall(syscall.SYS_BIND, uintptr(fd),
		uintptr(unsafe.Pointer(&sa)), unsafe.Sizeof(sa)); errno != 0 {
		_ = syscall.Close(fd)
		return nil, os.NewSyscallError("bind", errno)
	}
	if err := syscall.Listen(fd, vsockBacklog); err != nil {
		_ = syscall.Close(fd)
		return nil, os.NewSyscallError("listen", err)
	}
	// A non-blocking descriptor joins the runtime poller, so Accept and Close never block
	f := os.NewFile(uintptr(fd), "vsock:"+strconv.FormatUint(uint64(port), 10))
	rc, err := f.SyscallConn()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return &vsockListener{f: f, rc: rc, addr: vsockAddr{cid: cidAny, port: port}}, nil
}

type vsockListener struct {
	f    *os.File
	rc   syscall.RawConn
	addr vsockAddr
}

func (l *vsockListener) Accept() (net.Conn, error) {
	var (
		nfd   int
		peer  sockaddrVM
		errno syscall.Errno
	)
	err := l.rc.Read(func(fd uintptr) bool {
		size := uint32(unsafe.Sizeof(peer))
		r, _, e := syscall.Syscall6(syscall.SYS_ACCEPT4, fd, uintptr(unsafe.Pointer(&peer)),
			uintptr(unsafe.Pointer(&size)), syscall.SOCK_CLOEXEC|syscall.SOCK_NONBLOCK, 0, 0)
		if e == syscall.EAGAIN {
			return false
		}
		nfd, errno = int(r), e
		return true
	})
	if err != nil {
		return nil, &net.OpError{Op: "accept", Net: "vsock", Addr: l.addr, Err: err}
	}
	if errno != 0 {
		return nil, &net.OpError{Op: "accept", Net: "vsock", Addr: l.addr,
			Err: os.NewSyscallError("accept4", errno)}
	}
	f := os.NewFile(uintptr(nfd), "vsock")
	return &vsockConn{f: f, local: l.addr, remote: vsockAddr{cid: peer.CID, port: peer.Port}},
		nil
}

func (l *vsockListener) Close() error   { return l.f.Close() }
func (l *vsockListener) Addr() net.Addr { return l.addr }

// vsockConn is an accepted vsock stream, read and written through the runtime poller
type vsockConn struct {
	f             *os.File
	local, remote vsockAddr
}

func (c *vsockConn) Read(p []byte) (int, error)         { return c.f.Read(p) }
func (c *vsockConn) Write(p []byte) (int, error)        { return c.f.Write(p) }
func (c *vsockConn) Close() error                       { return c.f.Close() }
func (c *vsockConn) LocalAddr() net.Addr                { return c.local }
func (c *vsockConn) RemoteAddr() net.Addr               { return c.remote }
func (c *vsockConn) SetDeadline(t time.Time) error      { return c.f.SetDeadline(t) }
func (c *vsockConn) SetReadDeadline(t time.Time) error  { return c.f.SetReadDeadline(t) }
func (c *vsockConn) SetWriteDeadline(t time.Time) error { return c.f.SetWriteDeadline(t) }

// vsockAddr is a CID and a port
type vsockAddr struct {
	cid, port uint32
}

func (a vsockAddr) Network() string { return "vsock" }
func (a vsockAddr) String() string  { return fmt.Sprintf("%d:%d", a.cid, a.port) }
