//go:build !linux

package initd

import "errors"

// newNetNS has no network namespace to make off Linux
func newNetNS() error {
	return errors.New("network namespaces need Linux")
}
