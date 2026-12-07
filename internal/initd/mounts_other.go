//go:build !linux

package initd

import "errors"

// errNeedsLinux is every mount and interface step off Linux
var errNeedsLinux = errors.New("needs Linux")

func mount(string, Mount) error { return errNeedsLinux }

func linkFlags(string) (uint16, error) { return 0, errNeedsLinux }

func linkUp(string) error { return errNeedsLinux }

func setHostname(string) error { return errNeedsLinux }
