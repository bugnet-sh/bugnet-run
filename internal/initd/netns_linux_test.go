package initd

import "syscall"

// newNetNS moves the calling thread into a network namespace of its own
func newNetNS() error {
	return syscall.Unshare(syscall.CLONE_NEWNET)
}
