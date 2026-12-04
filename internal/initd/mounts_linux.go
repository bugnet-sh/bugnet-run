package initd

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

// mount mounts m on target unless target is a mount point already, making the directory first
func mount(target string, m Mount) error {
	if err := os.MkdirAll(target, 0o755); err != nil {
		return err
	}
	if mountPoint(target) {
		return nil
	}
	var flags uintptr
	if m.NoSuid {
		flags |= syscall.MS_NOSUID
	}
	if m.NoDev {
		flags |= syscall.MS_NODEV
	}
	if m.NoExec {
		flags |= syscall.MS_NOEXEC
	}
	return syscall.Mount(m.FSType, target, m.FSType, flags, m.Data)
}

// mountPoint reports a directory on another device than its parent, as each mount's root is
func mountPoint(dir string) bool {
	var st, parent syscall.Stat_t
	if syscall.Stat(dir, &st) != nil || syscall.Stat(filepath.Dir(dir), &parent) != nil {
		return false
	}
	return st.Dev != parent.Dev
}

// setHostname names the system in init's UTS namespace, as hostname NAME does
func setHostname(name string) error {
	return os.NewSyscallError("sethostname", syscall.Sethostname([]byte(name)))
}

// ifreqFlags is struct ifreq from linux/if.h with the flags member of its union
type ifreqFlags struct {
	Name  [syscall.IFNAMSIZ]byte
	Flags uint16
	_     [22]byte
}

// linkFlags returns the flags of the network interface name
func linkFlags(name string) (uint16, error) {
	var ifr ifreqFlags
	err := ifreq(name, syscall.SIOCGIFFLAGS, &ifr)
	return ifr.Flags, err
}

// linkUp sets IFF_UP on the network interface name, as ip link set up does
func linkUp(name string) error {
	var ifr ifreqFlags
	if err := ifreq(name, syscall.SIOCGIFFLAGS, &ifr); err != nil {
		return err
	}
	if ifr.Flags&syscall.IFF_UP != 0 {
		return nil
	}
	ifr.Flags |= syscall.IFF_UP
	return ifreq(name, syscall.SIOCSIFFLAGS, &ifr)
}

// ifreq runs one interface ioctl named by req on ifr for the interface name
func ifreq(name string, req uintptr, ifr *ifreqFlags) error {
	if name == "" || len(name) >= syscall.IFNAMSIZ {
		return fmt.Errorf("interface name %q", name)
	}
	copy(ifr.Name[:], name)
	s, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return os.NewSyscallError("socket", err)
	}
	defer func() { _ = syscall.Close(s) }()
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(s), req, uintptr(unsafe.Pointer(ifr)))
	if errno != 0 {
		return os.NewSyscallError("ioctl", errno)
	}
	return nil
}
