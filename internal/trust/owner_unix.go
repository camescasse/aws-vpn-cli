//go:build unix

package trust

import (
	"errors"
	"fmt"
	"os"
	"syscall"
)

// checkRootOwned fails when a user other than root can change path. A missing
// path is accepted: the list is then empty.
func checkRootOwned(path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("stat %s: %w", path, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("cannot read the owner of %s", path)
	}
	if st.Uid != 0 {
		return fmt.Errorf("%s must be owned by root (owner uid is %d)", path, st.Uid)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%s must not be writable by group or others (mode is %#o)", path, fi.Mode().Perm())
	}
	return nil
}
