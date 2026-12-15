//go:build darwin && !cgo

package netcfg

import (
	"context"
	"errors"
)

type darwinNoCGODNSBackend struct{}

func newOSDNSBackend() DNSBackend {
	return &darwinNoCGODNSBackend{}
}

func (b *darwinNoCGODNSBackend) Name() string {
	return DNSBackendDarwinSC
}

func (b *darwinNoCGODNSBackend) Prepare(_ context.Context, _ DNSConfig) (DNSState, error) {
	return DNSState{Backend: DNSBackendDarwinSC}, nil
}

func (b *darwinNoCGODNSBackend) Apply(_ context.Context, _ DNSConfig) (DNSState, error) {
	return DNSState{}, errors.New("netcfg: macOS DNS configuration requires CGO (SystemConfiguration.framework)")
}

func (b *darwinNoCGODNSBackend) Revert(_ context.Context, _ string, _ DNSState) error {
	return nil
}
