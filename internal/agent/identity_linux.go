package agent

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"

	"github.com/bugnet-sh/bugnet-run/internal/sandbox"
)

// Linux's ioctl numbers for the random device, from linux/random.h
const (
	rndAddEntropy = 0x40085203
	rndReseedCRNG = 0x5207
)

// clockRealtime is CLOCK_REALTIME
const clockRealtime = 0

// setIdentity steps the clock, reseeds the kernel's pool, then writes the machine and boot ids
func setIdentity(root sandbox.Root, id identity) error {
	ts := syscall.NsecToTimespec(id.clock)
	if _, _, errno := syscall.Syscall(syscall.SYS_CLOCK_SETTIME, clockRealtime,
		uintptr(unsafe.Pointer(&ts)), 0); errno != 0 {
		return fmt.Errorf("clock_settime: %w", errno)
	}
	if err := reseed(root.Path(urandom), id.entropy); err != nil {
		return fmt.Errorf("reseed: %w", err)
	}
	if err := writeMachineID(root.Path(machineIDFile), id.machineID); err != nil {
		return fmt.Errorf("machine-id: %w", err)
	}
	if err := bindBootID(root.Path(bootIDSource), root.Path(bootIDFile), id.bootID); err != nil {
		return fmt.Errorf("boot_id: %w", err)
	}
	return nil
}

// reseed credits seed to the kernel with RNDADDENTROPY, then forces RNDRESEEDCRNG
func reseed(device string, seed []byte) error {
	arg := make([]byte, 8+len(seed))
	binary.NativeEndian.PutUint32(arg[0:4], uint32(len(seed))*8)
	binary.NativeEndian.PutUint32(arg[4:8], uint32(len(seed)))
	copy(arg[8:], seed)
	f, err := os.OpenFile(device, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	fd := f.Fd()
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, rndAddEntropy,
		uintptr(unsafe.Pointer(&arg[0]))); errno != 0 {
		return errno
	}
	if _, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, rndReseedCRNG, 0); errno != 0 {
		return errno
	}
	return nil
}

// writeMachineID replaces the file by rename, 0444 as systemd leaves it
func writeMachineID(target, id string) error {
	u, err := newUpload(target)
	if err != nil {
		return err
	}
	if _, err := u.f.WriteString(id + "\n"); err != nil {
		u.discard()
		return err
	}
	_, err = u.finish(target, 0o444)
	return err
}

// bindBootID writes the id to source and bind-mounts source over target unless it is already
func bindBootID(source, target, id string) error {
	if err := os.MkdirAll(filepath.Dir(source), 0o755); err != nil {
		return err
	}
	// Written in place, since a bind mount already over target shows this very file
	f, err := os.OpenFile(source, os.O_WRONLY|os.O_CREATE|os.O_TRUNC|syscall.O_NOFOLLOW, 0o444)
	if err != nil {
		return err
	}
	_, err = f.WriteString(id + "\n")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	src, err := os.Stat(source)
	if err != nil {
		return err
	}
	dst, err := os.Stat(target)
	if err != nil {
		return err
	}
	if !os.SameFile(src, dst) {
		if err := syscall.Mount(source, target, "", syscall.MS_BIND, ""); err != nil {
			return err
		}
	}
	got, err := os.ReadFile(target)
	if err != nil {
		return err
	}
	if string(got) != id+"\n" {
		return fmt.Errorf("%s reads %q after the mount", target, got)
	}
	return nil
}
