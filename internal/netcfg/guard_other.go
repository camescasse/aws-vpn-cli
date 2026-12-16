//go:build !linux && !darwin

package netcfg

// newOSGuard returns nil: this platform has no kill switch implementation.
func newOSGuard() Guard {
	return nil
}
