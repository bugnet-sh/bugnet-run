//go:build !linux

package agent

import (
	"errors"
	"net"
)

// ListenVsock has no AF_VSOCK to listen on off Linux
func ListenVsock(uint32) (net.Listener, error) {
	return nil, errors.New("vsock needs Linux")
}
