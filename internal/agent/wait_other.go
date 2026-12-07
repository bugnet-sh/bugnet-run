//go:build !linux

package agent

import (
	"os/exec"
	"syscall"
	"time"
)

// groupKills and groupKillGap bound how long a cancel keeps killing a process group
const (
	groupKills   = 100
	groupKillGap = 10 * time.Millisecond
)

// awaitExit returns once the leader exits, reaping it, since only Linux waits here without reaping
func awaitExit(cmd *exec.Cmd) { _ = cmd.Wait() }

// killGroup kills the group until it is empty, since off Linux a racing fork may escape a kill
func killGroup(pgid int) {
	for range groupKills {
		if syscall.Kill(-pgid, syscall.SIGKILL) != nil {
			return
		}
		time.Sleep(groupKillGap)
	}
}
