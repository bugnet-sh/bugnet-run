//go:build !linux

package agent

import "os/exec"

// awaitExit returns once the leader exits, reaping it, since only Linux waits here without reaping
func awaitExit(cmd *exec.Cmd) { _ = cmd.Wait() }
