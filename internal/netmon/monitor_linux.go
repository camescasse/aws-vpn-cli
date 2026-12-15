//go:build linux

package netmon

import (
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	logindService               = "org.freedesktop.login1"
	logindObjectPath            = dbus.ObjectPath("/org/freedesktop/login1")
	logindManagerInterface      = "org.freedesktop.login1.Manager"
	logindPrepareForSleepMember = "PrepareForSleep"
	logindPrepareForSleepSignal = logindManagerInterface + "." + logindPrepareForSleepMember
)

type linuxMonitor struct {
	deb      *debouncer
	filter   *ifaceFilter
	nlDone   chan struct{}
	dbusConn *dbus.Conn

	wg        sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
}

var _ Monitor = (*linuxMonitor)(nil)

// New starts a Linux network and sleep/wake monitor backed by netlink
// route/address subscriptions and systemd-logind D-Bus PrepareForSleep signals.
// If D-Bus or systemd-logind is unavailable, sleep/wake monitoring degrades
// gracefully while netlink monitoring continues normally.
func New(opts Options) (Monitor, error) {
	m := &linuxMonitor{
		deb:    newDebouncer(opts.Debounce),
		filter: newIfaceFilter(opts.IgnoredInterface, linuxLookupByName, linuxLookupByIndex),
		nlDone: make(chan struct{}),
	}

	routeCh := make(chan netlink.RouteUpdate, 64)
	if err := netlink.RouteSubscribeWithOptions(routeCh, m.nlDone, netlink.RouteSubscribeOptions{
		ErrorCallback: m.netlinkErrCallback("route"),
	}); err != nil {
		m.deb.Close()
		return nil, fmt.Errorf("netmon: subscribe netlink routes: %w", err)
	}
	m.wg.Add(1)
	go m.watchRoutes(routeCh)

	addrCh := make(chan netlink.AddrUpdate, 64)
	if err := netlink.AddrSubscribeWithOptions(addrCh, m.nlDone, netlink.AddrSubscribeOptions{
		ErrorCallback: m.netlinkErrCallback("addr"),
	}); err != nil {
		close(m.nlDone)
		m.wg.Wait()
		m.deb.Close()
		return nil, fmt.Errorf("netmon: subscribe netlink addrs: %w", err)
	}
	m.wg.Add(1)
	go m.watchAddrs(addrCh)

	if conn, sigCh, err := subscribeLogind(); err != nil {
		slog.Warn("netmon: systemd-logind D-Bus unavailable; sleep/wake monitoring disabled", "err", err)
	} else {
		m.dbusConn = conn
		m.wg.Add(1)
		go m.watchDBus(sigCh)
	}

	return m, nil
}

func (m *linuxMonitor) Events() <-chan Event {
	return m.deb.Events()
}

func (m *linuxMonitor) SetIgnoredInterface(iface string) {
	m.filter.Set(iface)
}

func (m *linuxMonitor) Close() error {
	m.closeOnce.Do(func() {
		// Signal netlink subscriptions to close their sockets.
		close(m.nlDone)

		// Close our private D-Bus connection, which closes sigCh and stops
		// godbus worker goroutines.
		if m.dbusConn != nil {
			if err := m.dbusConn.Close(); err != nil {
				m.closeErr = err
			}
		}

		// Wait for all watcher goroutines to drain their channels and exit
		// before shutting down the debouncer.
		m.wg.Wait()
		m.deb.Close()
	})
	return m.closeErr
}

func (m *linuxMonitor) isClosing() bool {
	select {
	case <-m.nlDone:
		return true
	default:
		return false
	}
}

func (m *linuxMonitor) netlinkErrCallback(kind string) func(error) {
	return func(err error) {
		if m.isClosing() {
			return
		}
		slog.Warn("netmon: netlink subscription error", "kind", kind, "err", err)
	}
}

func (m *linuxMonitor) watchRoutes(ch <-chan netlink.RouteUpdate) {
	defer m.wg.Done()
	for upd := range ch {
		if m.isClosing() {
			continue
		}
		if m.shouldIgnoreRoute(upd) {
			continue
		}
		m.deb.Push(Event{
			Kind:   EventNetworkChange,
			Reason: formatRouteReason(upd),
			Time:   time.Now(),
		})
	}
}

func (m *linuxMonitor) watchAddrs(ch <-chan netlink.AddrUpdate) {
	defer m.wg.Done()
	for upd := range ch {
		if m.isClosing() {
			continue
		}
		if m.filter.IsIgnoredIndex(upd.LinkIndex) {
			continue
		}
		m.deb.Push(Event{
			Kind:   EventNetworkChange,
			Reason: formatAddrReason(upd),
			Time:   time.Now(),
		})
	}
}

func (m *linuxMonitor) watchDBus(sigCh <-chan *dbus.Signal) {
	defer m.wg.Done()
	for sig := range sigCh {
		if m.isClosing() {
			continue
		}
		if ev, ok := parseLogindSignal(sig); ok {
			m.deb.Push(ev)
		}
	}
}

func (m *linuxMonitor) shouldIgnoreRoute(upd netlink.RouteUpdate) bool {
	// Ignore transient kernel-cloned routes (e.g. IPv6 PMTU cache entries).
	if upd.Flags&unix.RTM_F_CLONED != 0 {
		return true
	}
	if upd.LinkIndex > 0 {
		return m.filter.IsIgnoredIndex(upd.LinkIndex)
	}
	if len(upd.MultiPath) > 0 {
		hasIdx := false
		for _, nh := range upd.MultiPath {
			if nh == nil || nh.LinkIndex <= 0 {
				continue
			}
			hasIdx = true
			if !m.filter.IsIgnoredIndex(nh.LinkIndex) {
				return false
			}
		}
		return hasIdx
	}
	return false
}

func subscribeLogind() (*dbus.Conn, chan *dbus.Signal, error) {
	conn, err := dbus.ConnectSystemBus()
	if err != nil {
		return nil, nil, fmt.Errorf("connect system bus: %w", err)
	}

	if err := conn.AddMatchSignal(
		dbus.WithMatchSender(logindService),
		dbus.WithMatchObjectPath(logindObjectPath),
		dbus.WithMatchInterface(logindManagerInterface),
		dbus.WithMatchMember(logindPrepareForSleepMember),
	); err != nil {
		_ = conn.Close()
		return nil, nil, fmt.Errorf("add PrepareForSleep match rule: %w", err)
	}

	sigCh := make(chan *dbus.Signal, 16)
	conn.Signal(sigCh)
	return conn, sigCh, nil
}

func parseLogindSignal(sig *dbus.Signal) (Event, bool) {
	if sig == nil {
		return Event{}, false
	}
	if sig.Path != logindObjectPath || sig.Name != logindPrepareForSleepSignal {
		return Event{}, false
	}
	if len(sig.Body) < 1 {
		return Event{}, false
	}
	sleeping, ok := sig.Body[0].(bool)
	if !ok {
		return Event{}, false
	}
	if sleeping {
		return Event{
			Kind:   EventSleep,
			Reason: "logind PrepareForSleep(true)",
			Time:   time.Now(),
		}, true
	}
	return Event{
		Kind:   EventWake,
		Reason: "logind PrepareForSleep(false)",
		Time:   time.Now(),
	}, true
}

func linuxLookupByName(name string) (int, bool) {
	link, err := netlink.LinkByName(name)
	if err != nil || link == nil || link.Attrs() == nil {
		return 0, false
	}
	return link.Attrs().Index, true
}

func linuxLookupByIndex(index int) (string, bool) {
	link, err := netlink.LinkByIndex(index)
	if err != nil || link == nil || link.Attrs() == nil {
		return "", false
	}
	return link.Attrs().Name, true
}

func formatRouteReason(upd netlink.RouteUpdate) string {
	action := "changed"
	switch upd.Type {
	case unix.RTM_NEWROUTE:
		action = "added"
	case unix.RTM_DELROUTE:
		action = "deleted"
	}
	dst := "default"
	if upd.Dst != nil {
		dst = upd.Dst.String()
	}
	return fmt.Sprintf("netlink route %s (%s)", action, dst)
}

func formatAddrReason(upd netlink.AddrUpdate) string {
	action := "deleted"
	if upd.NewAddr {
		action = "added"
	}
	return fmt.Sprintf("netlink addr %s (%s)", action, upd.LinkAddress.String())
}
