//go:build darwin && !cgo

package netmon

import (
	"log/slog"
	"sync"
)

type darwinNoCGOMonitor struct {
	events    chan Event
	filter    *ifaceFilter
	closeOnce sync.Once
}

var _ Monitor = (*darwinNoCGOMonitor)(nil)

// New returns a lightweight no-op Monitor when built for darwin with
// CGO_ENABLED=0 (for example during Linux-hosted cross-compilation checks).
// Real macOS sleep/wake and SCDynamicStore monitoring requires CGO.
func New(opts Options) (Monitor, error) {
	slog.Warn("netmon: built for darwin without cgo; sleep/wake and network-change monitoring disabled")
	return &darwinNoCGOMonitor{
		events: make(chan Event),
		filter: newIfaceFilter(opts.IgnoredInterface, nil, nil),
	}, nil
}

func (m *darwinNoCGOMonitor) Events() <-chan Event {
	return m.events
}

func (m *darwinNoCGOMonitor) SetIgnoredInterface(iface string) {
	m.filter.Set(iface)
}

func (m *darwinNoCGOMonitor) Close() error {
	m.closeOnce.Do(func() {
		close(m.events)
	})
	return nil
}
