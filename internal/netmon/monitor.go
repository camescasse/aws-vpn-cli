package netmon

import (
	"strings"
	"sync"
	"time"
)

// DefaultDebounce is the default quiet-period duration used to coalesce bursts
// of EventNetworkChange notifications into a single event.
const DefaultDebounce = 500 * time.Millisecond

const (
	eventChannelBuffer = 32
	maxImmediateQueue  = 1024
)

// EventKind classifies an OS sleep/wake or network-topology transition.
type EventKind string

const (
	// EventSleep indicates the system is entering sleep/suspend.
	EventSleep EventKind = "sleep"
	// EventWake indicates the system has resumed from sleep/suspend.
	EventWake EventKind = "wake"
	// EventNetworkChange indicates a route or interface-address change on a
	// non-ignored network interface.
	EventNetworkChange EventKind = "network_change"
)

// Event describes a single system power or network transition.
type Event struct {
	Kind   EventKind
	Reason string
	Time   time.Time
}

// Monitor observes OS sleep/wake and network-change transitions.
type Monitor interface {
	// Events returns a read-only channel of observed transitions. The channel
	// is closed when Close completes.
	Events() <-chan Event

	// SetIgnoredInterface sets the interface name (such as the active VPN TUN
	// device "tun0" or "utun4") whose route/address updates should be ignored.
	// Passing an empty string clears the filter.
	SetIgnoredInterface(iface string)

	// Close stops all platform watchers, releases OS resources, and closes
	// the Events channel. Close is safe to call multiple times.
	Close() error
}

// Options configures a platform Monitor returned by New.
type Options struct {
	// Debounce is the quiet-period duration used to coalesce bursts of
	// EventNetworkChange into a single event. Values <= 0 default to
	// DefaultDebounce (500ms).
	Debounce time.Duration

	// IgnoredInterface optionally sets an initial interface name whose
	// updates should be ignored.
	IgnoredInterface string
}

// debouncer coalesces bursts of EventNetworkChange into a single emission
// after a quiet period while delivering EventSleep and EventWake immediately.
// Push never blocks, making it safe to invoke from OS/CGO callbacks.
type debouncer struct {
	window time.Duration
	out    chan Event

	mu         sync.Mutex
	closed     bool
	immediate  []Event
	hasPending bool
	pending    Event
	pendingAt  time.Time

	wake      chan struct{}
	stop      chan struct{}
	done      chan struct{}
	closeOnce sync.Once
}

func newDebouncer(window time.Duration) *debouncer {
	if window <= 0 {
		window = DefaultDebounce
	}
	d := &debouncer{
		window: window,
		out:    make(chan Event, eventChannelBuffer),
		wake:   make(chan struct{}, 1),
		stop:   make(chan struct{}),
		done:   make(chan struct{}),
	}
	go d.loop()
	return d
}

func (d *debouncer) Events() <-chan Event {
	return d.out
}

func (d *debouncer) Push(ev Event) {
	now := time.Now()
	if ev.Time.IsZero() {
		ev.Time = now
	}

	d.mu.Lock()
	if d.closed {
		d.mu.Unlock()
		return
	}

	if ev.Kind == EventNetworkChange {
		d.hasPending = true
		d.pending = ev
		d.pendingAt = now.Add(d.window)
	} else {
		if len(d.immediate) >= maxImmediateQueue {
			copy(d.immediate, d.immediate[1:])
			d.immediate[len(d.immediate)-1] = ev
		} else {
			d.immediate = append(d.immediate, ev)
		}
	}
	d.mu.Unlock()

	select {
	case d.wake <- struct{}{}:
	default:
	}
}

func (d *debouncer) Close() {
	d.closeOnce.Do(func() {
		d.mu.Lock()
		d.closed = true
		close(d.stop)
		d.mu.Unlock()

		select {
		case d.wake <- struct{}{}:
		default:
		}
	})
	<-d.done
}

func (d *debouncer) loop() {
	defer func() {
		close(d.out)
		close(d.done)
	}()

	timer := time.NewTimer(time.Hour)
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	defer timer.Stop()

	for {
		d.mu.Lock()
		if d.closed {
			d.mu.Unlock()
			return
		}

		if len(d.immediate) > 0 {
			ev := d.immediate[0]
			d.immediate[0] = Event{}
			d.immediate = d.immediate[1:]
			if len(d.immediate) == 0 {
				d.immediate = d.immediate[:0]
			}
			d.mu.Unlock()

			select {
			case d.out <- ev:
			case <-d.stop:
				return
			}
			continue
		}

		if d.hasPending {
			remaining := time.Until(d.pendingAt)
			if remaining <= 0 {
				ev := d.pending
				d.hasPending = false
				d.pending = Event{}
				d.mu.Unlock()

				select {
				case d.out <- ev:
				case <-d.stop:
					return
				}
				continue
			}

			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(remaining)
			d.mu.Unlock()

			select {
			case <-d.stop:
				return
			case <-d.wake:
			case <-timer.C:
			}
			continue
		}

		d.mu.Unlock()
		select {
		case <-d.stop:
			return
		case <-d.wake:
		}
	}
}

// ifaceFilter tracks an ignored network interface by name and lazily caches
// its OS link index so events remain filtered even during link creation and
// teardown (after the link has been removed from kernel tables).
type ifaceFilter struct {
	mu            sync.Mutex
	name          string
	index         int
	lookupByName  func(name string) (int, bool)
	lookupByIndex func(index int) (string, bool)
}

func newIfaceFilter(
	initial string,
	lookupByName func(name string) (int, bool),
	lookupByIndex func(index int) (string, bool),
) *ifaceFilter {
	f := &ifaceFilter{
		lookupByName:  lookupByName,
		lookupByIndex: lookupByIndex,
	}
	if initial != "" {
		f.Set(initial)
	}
	return f
}

func (f *ifaceFilter) Set(iface string) {
	iface = strings.TrimSpace(iface)
	var resolvedIdx int
	if iface != "" && f.lookupByName != nil {
		if idx, ok := f.lookupByName(iface); ok && idx > 0 {
			resolvedIdx = idx
		}
	}

	f.mu.Lock()
	f.name = iface
	f.index = resolvedIdx
	f.mu.Unlock()
}

func (f *ifaceFilter) Name() string {
	f.mu.Lock()
	name := f.name
	f.mu.Unlock()
	return name
}

func (f *ifaceFilter) IsIgnoredName(iface string) bool {
	iface = strings.TrimSpace(iface)
	if iface == "" {
		return false
	}
	f.mu.Lock()
	name := f.name
	f.mu.Unlock()
	return name != "" && name == iface
}

func (f *ifaceFilter) IsIgnoredIndex(linkIndex int) bool {
	if linkIndex <= 0 {
		return false
	}

	f.mu.Lock()
	name := f.name
	cachedIdx := f.index
	f.mu.Unlock()

	if name == "" {
		return false
	}
	if cachedIdx != 0 && linkIndex == cachedIdx {
		return true
	}
	if f.lookupByIndex == nil {
		return false
	}

	resolvedName, ok := f.lookupByIndex(linkIndex)
	if !ok || resolvedName != name {
		return false
	}

	f.mu.Lock()
	if f.name == name {
		f.index = linkIndex
	}
	f.mu.Unlock()
	return true
}

// FakeMonitor is an exported test double implementing Monitor so callers
// (such as internal/daemon) can deterministically drive sleep/wake and
// network-change scenarios in unit tests.
type FakeMonitor struct {
	mu        sync.RWMutex
	events    chan Event
	done      chan struct{}
	closed    bool
	closeOnce sync.Once

	ignoredMu sync.RWMutex
	ignored   string
}

var _ Monitor = (*FakeMonitor)(nil)

// NewFakeMonitor constructs an initialized FakeMonitor ready for use.
func NewFakeMonitor() *FakeMonitor {
	return &FakeMonitor{
		events: make(chan Event, eventChannelBuffer),
		done:   make(chan struct{}),
	}
}

// Emit delivers ev on Events(). If ev.Time is zero, it is stamped with
// time.Now(). Calling Emit on a closed FakeMonitor is a safe no-op.
func (f *FakeMonitor) Emit(ev Event) {
	if ev.Time.IsZero() {
		ev.Time = time.Now()
	}

	f.mu.RLock()
	defer f.mu.RUnlock()
	if f.closed {
		return
	}

	select {
	case f.events <- ev:
	case <-f.done:
	}
}

// Events returns the fake monitor's event channel.
func (f *FakeMonitor) Events() <-chan Event {
	return f.events
}

// SetIgnoredInterface records the ignored interface name.
func (f *FakeMonitor) SetIgnoredInterface(iface string) {
	f.ignoredMu.Lock()
	f.ignored = strings.TrimSpace(iface)
	f.ignoredMu.Unlock()
}

// IgnoredInterface returns the most recently configured ignored interface name.
func (f *FakeMonitor) IgnoredInterface() string {
	f.ignoredMu.RLock()
	defer f.ignoredMu.RUnlock()
	return f.ignored
}

// Close closes the Events channel and unblocks any pending Emit calls.
func (f *FakeMonitor) Close() error {
	f.closeOnce.Do(func() {
		close(f.done)
		f.mu.Lock()
		f.closed = true
		close(f.events)
		f.mu.Unlock()
	})
	return nil
}
