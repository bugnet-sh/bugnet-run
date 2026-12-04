//go:build !linux

package agent

import (
	"errors"

	"github.com/bugnet-sh/bugnet-run/internal/sandbox"
)

// setIdentity has no clock, random device or mount to set off Linux
func setIdentity(sandbox.Root, identity) error { return errors.New("identity needs Linux") }
