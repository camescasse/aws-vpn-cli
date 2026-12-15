package daemon

import (
	"context"
	"sync"
	"time"

	"github.com/camescasse/aws-vpn-cli/internal/ipc"
)

const hubChannelBuffer = 32

type hubSub struct {
	in chan ipc.Status
}

// Hub broadcasts VPN status snapshots to concurrent subscribers with immediate
// replay of the latest snapshot, non-blocking fanout (dropping stale buffered
// items for slow readers), and optional per-subscriber byte-counter ticks.
type Hub struct {
	mu     sync.Mutex
	seq    uint64
	latest ipc.Status
	subs   map[uint64]*hubSub
	nextID uint64
}

// NewHub creates a Hub initialized to the disconnected state.
func NewHub() *Hub {
	return &Hub{
		seq: 1,
		latest: ipc.Status{
			Seq:       1,
			Timestamp: time.Now().UTC(),
			State:     ipc.StateDisconnected,
		},
		subs: make(map[uint64]*hubSub),
	}
}

// Latest returns a deep copy of the most recently published status snapshot.
func (h *Hub) Latest() ipc.Status {
	h.mu.Lock()
	defer h.mu.Unlock()
	return cloneStatus(h.latest)
}

// Publish increments the monotonic sequence number, stamps Timestamp in UTC,
// stores the snapshot, and fans it out non-blockingly to all subscribers.
func (h *Hub) Publish(st ipc.Status) ipc.Status {
	h.mu.Lock()
	defer h.mu.Unlock()

	h.seq++
	snap := cloneStatus(st)
	snap.Seq = h.seq
	snap.Timestamp = time.Now().UTC()
	h.latest = snap

	for _, sub := range h.subs {
		pushLatest(sub.in, cloneStatus(snap))
	}
	return cloneStatus(snap)
}

// nextSeq allocates the next monotonic sequence number without overwriting
// h.latest (used for per-subscriber periodic byte-counter ticks).
func (h *Hub) nextSeq() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seq++
	return h.seq
}

func (h *Hub) removeSub(id uint64) {
	h.mu.Lock()
	delete(h.subs, id)
	h.mu.Unlock()
}

// Subscribe registers a status event subscriber that immediately receives the
// current snapshot followed by all future state transitions.
//
// When statsInterval > 0 and statsFn is non-nil, a per-subscriber ticker polls
// statsFn only while connected and emits an updated snapshot only when RxBytes
// or TxBytes changed since the last emission to this subscriber.
// When statsInterval <= 0, periodic byte-counter ticks are completely disabled.
func (h *Hub) Subscribe(
	ctx context.Context,
	statsInterval time.Duration,
	statsFn func() (rx, tx uint64, connected bool),
) (<-chan ipc.Status, func()) {
	if ctx == nil {
		ctx = context.Background()
	}

	h.mu.Lock()
	id := h.nextID
	h.nextID++
	initial := cloneStatus(h.latest)
	sub := &hubSub{
		in: make(chan ipc.Status, hubChannelBuffer),
	}
	h.subs[id] = sub
	h.mu.Unlock()

	if statsFn != nil && initial.State == ipc.StateConnected {
		if rx, tx, connected := statsFn(); connected {
			initial.RxBytes = rx
			initial.TxBytes = tx
		}
	}

	out := make(chan ipc.Status, hubChannelBuffer)
	// Deliver the initial snapshot immediately so callers can read synchronously.
	out <- cloneStatus(initial)

	stopCh := make(chan struct{})
	doneCh := make(chan struct{})

	go func() {
		defer close(doneCh)
		defer close(out)
		defer h.removeSub(id)

		lastSnap := initial
		lastRx := initial.RxBytes
		lastTx := initial.TxBytes

		var ticker *time.Ticker
		var tickCh <-chan time.Time
		if statsInterval > 0 && statsFn != nil {
			ticker = time.NewTicker(statsInterval)
			defer ticker.Stop()
			tickCh = ticker.C
		}

		emitPublished := func(st ipc.Status) {
			if st.State == ipc.StateConnected && statsFn != nil {
				if rx, tx, connected := statsFn(); connected {
					st.RxBytes = rx
					st.TxBytes = tx
				}
			}
			lastSnap = cloneStatus(st)
			lastRx = st.RxBytes
			lastTx = st.TxBytes
			pushLatest(out, st)
		}

		for {
			select {
			case <-stopCh:
				return
			case <-ctx.Done():
				return
			case st := <-sub.in:
				emitPublished(st)
			case <-tickCh:
				// Prioritize any queued state transition before polling stats so we
				// never emit a stale connected snapshot after a disconnect started.
				select {
				case st := <-sub.in:
					emitPublished(st)
					continue
				default:
				}

				if lastSnap.State != ipc.StateConnected {
					continue
				}
				rx, tx, connected := statsFn()
				if !connected {
					continue
				}
				if rx == lastRx && tx == lastTx {
					continue
				}

				lastRx = rx
				lastTx = tx
				tickSnap := cloneStatus(lastSnap)
				tickSnap.Seq = h.nextSeq()
				tickSnap.Timestamp = time.Now().UTC()
				tickSnap.RxBytes = rx
				tickSnap.TxBytes = tx
				pushLatest(out, tickSnap)
			}
		}
	}()

	var stopOnce sync.Once
	unsub := func() {
		stopOnce.Do(func() {
			close(stopCh)
			h.removeSub(id)
		})
		<-doneCh
	}

	return out, unsub
}

// pushLatest sends st to ch without blocking. If ch is full, it drains one
// stale buffered item before attempting to push st so slow clients never stall
// publishers and always observe the newest state.
func pushLatest(ch chan ipc.Status, st ipc.Status) {
	select {
	case ch <- st:
		return
	default:
	}

	select {
	case <-ch:
	default:
	}

	select {
	case ch <- st:
	default:
	}
}

func cloneStatus(st ipc.Status) ipc.Status {
	cp := st
	if len(st.Routes) > 0 {
		cp.Routes = append([]string(nil), st.Routes...)
	}
	if len(st.DNSServers) > 0 {
		cp.DNSServers = append([]string(nil), st.DNSServers...)
	}
	if len(st.DNSDomains) > 0 {
		cp.DNSDomains = append([]string(nil), st.DNSDomains...)
	}
	if len(st.Banners) > 0 {
		cp.Banners = append([]string(nil), st.Banners...)
	}
	if st.ConnectedSince != nil {
		t := *st.ConnectedSince
		cp.ConnectedSince = &t
	}
	return cp
}
