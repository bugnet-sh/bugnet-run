package agent

import (
	"os/exec"
	"syscall"
	"unsafe"
)

// pPID is P_PID, which has waitid wait for one process
const pPID = 1

// awaitExit returns once the leader exits and leaves it unreaped, so its pid stays taken
func awaitExit(cmd *exec.Cmd) {
	// siginfo_t is 128 bytes on every Linux
	var info [16]uint64
	for {
		_, _, errno := syscall.Syscall6(syscall.SYS_WAITID, pPID, uintptr(cmd.Process.Pid),
			uintptr(unsafe.Pointer(&info[0])), syscall.WEXITED|syscall.WNOWAIT, 0, 0)
		switch errno {
		case 0:
			return
		case syscall.EINTR:
			continue
		default:
			// A waitid that fails falls back to reaping at once
			_ = cmd.Wait()
			return
		}
	}
}

// killGroup does nothing, since one kill reached every member and a repeat may hit a reused number
func killGroup(int) {}
