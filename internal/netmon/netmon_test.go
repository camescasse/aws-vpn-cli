package netmon

import (
	"fmt"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestDebouncerCoalescesNetworkChangeBurst(t *testing.T) {
	const window = 60 * time.Millisecond
	d := newDebouncer(window)
	defer d.Close()

	// Emit a rapid burst of 20 network-change events spaced 5ms apart.
	start := time.Now()
	for i := 0; i < 20; i++ {
		d.Push(Event{
			Kind:   EventNetworkChange,
			Reason: fmt.Sprintf("burst1-%d", i),
		})
		time.Sleep(5 * time.Millisecond)
	}

	// Exactly one coalesced event should arrive after the quiet period.
	select {
	case ev, ok := <-d.Events():
		if !ok {
			t.Fatal("events channel closed unexpectedly")
		}
		if ev.Kind != EventNetworkChange {
			t.Fatalf("expected kind %q, got %q", EventNetworkChange, ev.Kind)
		}
		if ev.Reason != "burst1-19" {
			t.Fatalf("expected latest reason %q, got %q", "burst1-19", ev.Reason)
		}
		if ev.Time.IsZero() {
			t.Fatal("expected non-zero event timestamp")
		}
		if time.Since(start) < window {
			t.Fatalf("event fired before debounce window elapsed")
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for coalesced EventNetworkChange")
	}

	// Verify no second event arrives for the first burst.
	select {
	case ev := <-d.Events():
		t.Fatalf("unexpected duplicate event after coalesced burst: %+v", ev)
	case <-time.After(120 * time.Millisecond):
	}

	// A separate subsequent burst should emit a second coalesced event.
	for i := 0; i < 5; i++ {
		d.Push(Event{
			Kind:   EventNetworkChange,
			Reason: fmt.Sprintf("burst2-%d", i),
		})
		time.Sleep(5 * time.Millisecond)
	}

	select {
	case ev, ok := <-d.Events():
		if !ok {
			t.Fatal("events channel closed unexpectedly")
		}
		if ev.Kind != EventNetworkChange || ev.Reason != "burst2-4" {
			t.Fatalf("unexpected second burst event: %+v", ev)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for second burst EventNetworkChange")
	}
}

func TestDebouncerDeliversSleepWakeImmediately(t *testing.T) {
	const window = 400 * time.Millisecond
	d := newDebouncer(window)
	defer d.Close()

	// Start a pending network-change debounce timer first.
	d.Push(Event{Kind: EventNetworkChange, Reason: "route-churn"})

	// Push sleep and wake immediately after.
	sentAt := time.Now()
	d.Push(Event{Kind: EventSleep, Reason: "lid-closed"})
	d.Push(Event{Kind: EventWake, Reason: "lid-opened"})

	for _, wantKind := range []EventKind{EventSleep, EventWake} {
		select {
		case ev, ok := <-d.Events():
			if !ok {
				t.Fatalf("events channel closed while waiting for %s", wantKind)
			}
			if ev.Kind != wantKind {
				t.Fatalf("expected immediate event %q, got %q (%+v)", wantKind, ev.Kind, ev)
			}
			if delay := time.Since(sentAt); delay > 150*time.Millisecond {
				t.Fatalf("expected %s to bypass %v debounce, took %v", wantKind, window, delay)
			}
		case <-time.After(200 * time.Millisecond):
			t.Fatalf("timed out waiting for immediate %s event", wantKind)
		}
	}

	// The pending network change should still be delivered once the debounce window completes.
	select {
	case ev, ok := <-d.Events():
		if !ok {
			t.Fatal("events channel closed unexpectedly")
		}
		if ev.Kind != EventNetworkChange || ev.Reason != "route-churn" {
			t.Fatalf("unexpected debounced event: %+v", ev)
		}
		if elapsed := time.Since(sentAt); elapsed < 300*time.Millisecond {
			t.Fatalf("debounced network change arrived too early: %v", elapsed)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("timed out waiting for pending EventNetworkChange")
	}
}

func TestDebouncerCloseCleanAndConcurrent(t *testing.T) {
	t.Run("cancels pending timer promptly", func(t *testing.T) {
		d := newDebouncer(5 * time.Second)
		d.Push(Event{Kind: EventNetworkChange, Reason: "pending"})

		closeStart := time.Now()
		d.Close()
		if elapsed := time.Since(closeStart); elapsed > 250*time.Millisecond {
			t.Fatalf("Close waited too long (%v); should cancel pending timer immediately", elapsed)
		}

		// Events channel must be closed.
		select {
		case _, ok := <-d.Events():
			if ok {
				t.Fatal("expected Events channel to be closed after Close")
			}
		case <-time.After(100 * time.Millisecond):
			t.Fatal("Events channel did not close")
		}

		// Calling Push and Close again after Close must be safe no-ops.
		d.Push(Event{Kind: EventWake, Reason: "after-close"})
		d.Close()
	})

	t.Run("unblocks when consumer stops reading", func(t *testing.T) {
		d := newDebouncer(50 * time.Millisecond)
		for i := 0; i < eventChannelBuffer*3; i++ {
			d.Push(Event{Kind: EventWake, Reason: "flood"})
		}

		done := make(chan struct{})
		go func() {
			d.Close()
			close(done)
		}()

		select {
		case <-done:
		case <-time.After(500 * time.Millisecond):
			t.Fatal("Close deadlocked with full Events buffer")
		}
	})

	t.Run("concurrent push and close", func(t *testing.T) {
		d := newDebouncer(10 * time.Millisecond)
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func(id int) {
				defer wg.Done()
				for i := 0; i < 100; i++ {
					kind := EventNetworkChange
					if i%7 == 0 {
						kind = EventWake
					}
					d.Push(Event{Kind: kind, Reason: fmt.Sprintf("g%d-%d", id, i)})
				}
			}(g)
		}

		time.Sleep(5 * time.Millisecond)
		var closeWG sync.WaitGroup
		for c := 0; c < 4; c++ {
			closeWG.Add(1)
			go func() {
				defer closeWG.Done()
				d.Close()
			}()
		}

		wg.Wait()
		closeWG.Wait()
	})
}

func TestIfaceFilterResolutionAndTeardown(t *testing.T) {
	var mu sync.Mutex
	links := map[int]string{
		2: "eth0",
	}

	byName := func(name string) (int, bool) {
		mu.Lock()
		defer mu.Unlock()
		for idx, n := range links {
			if n == name {
				return idx, true
			}
		}
		return 0, false
	}
	byIndex := func(idx int) (string, bool) {
		mu.Lock()
		defer mu.Unlock()
		n, ok := links[idx]
		return n, ok
	}

	// Configure ignored interface BEFORE tun0 exists.
	f := newIfaceFilter("tun0", byName, byIndex)
	if f.IsIgnoredIndex(2) {
		t.Fatal("eth0 should not be ignored")
	}

	// Simulate tun0 appearing with ifindex 7.
	mu.Lock()
	links[7] = "tun0"
	mu.Unlock()

	if !f.IsIgnoredIndex(7) {
		t.Fatal("tun0 (index 7) should be lazily resolved and ignored")
	}
	if f.IsIgnoredIndex(2) {
		t.Fatal("eth0 (index 2) should remain non-ignored")
	}

	// Simulate tun0 disappearing from kernel during teardown: cached index 7
	// must still be ignored so teardown RTM_DELROUTE/RTM_DELADDR don't fire.
	mu.Lock()
	delete(links, 7)
	mu.Unlock()

	if !f.IsIgnoredIndex(7) {
		t.Fatal("cached tun0 index 7 should remain ignored during teardown")
	}

	// Simulate tun0 recreated with a new ifindex 9.
	mu.Lock()
	links[9] = "tun0"
	mu.Unlock()

	if !f.IsIgnoredIndex(9) {
		t.Fatal("recreated tun0 (index 9) should be resolved and ignored")
	}

	// Clearing ignored interface stops ignoring everything.
	f.Set("")
	if f.IsIgnoredIndex(9) || f.IsIgnoredName("tun0") {
		t.Fatal("expected nothing to be ignored after clearing filter")
	}
}

func TestFakeMonitor(t *testing.T) {
	fm := NewFakeMonitor()

	if got := fm.IgnoredInterface(); got != "" {
		t.Fatalf("expected empty initial ignored interface, got %q", got)
	}
	fm.SetIgnoredInterface("tun0")
	if got := fm.IgnoredInterface(); got != "tun0" {
		t.Fatalf("expected ignored interface %q, got %q", "tun0", got)
	}

	explicitTime := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	fm.Emit(Event{Kind: EventSleep, Reason: "test-sleep", Time: explicitTime})
	fm.Emit(Event{Kind: EventWake, Reason: "test-wake"})
	fm.Emit(Event{Kind: EventNetworkChange, Reason: "wifi-switch"})

	ev1 := <-fm.Events()
	if ev1.Kind != EventSleep || ev1.Reason != "test-sleep" || !ev1.Time.Equal(explicitTime) {
		t.Fatalf("unexpected first event: %+v", ev1)
	}
	ev2 := <-fm.Events()
	if ev2.Kind != EventWake || ev2.Reason != "test-wake" || ev2.Time.IsZero() {
		t.Fatalf("unexpected second event: %+v", ev2)
	}
	ev3 := <-fm.Events()
	if ev3.Kind != EventNetworkChange || ev3.Reason != "wifi-switch" || ev3.Time.IsZero() {
		t.Fatalf("unexpected third event: %+v", ev3)
	}

	// Fill buffer completely and ensure concurrent Emit + Close never deadlocks or panics.
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for j := 0; j < eventChannelBuffer*2; j++ {
				fm.Emit(Event{Kind: EventNetworkChange, Reason: fmt.Sprintf("flood-%d-%d", id, j)})
				fm.SetIgnoredInterface(fmt.Sprintf("tun%d", id))
			}
		}(i)
	}

	time.Sleep(5 * time.Millisecond)
	if err := fm.Close(); err != nil {
		t.Fatalf("first Close returned error: %v", err)
	}
	if err := fm.Close(); err != nil {
		t.Fatalf("second Close returned error: %v", err)
	}
	wg.Wait()

	// Emit after Close must be a safe no-op.
	fm.Emit(Event{Kind: EventWake, Reason: "after-close"})

	// Drain remaining buffered items and verify channel is closed.
	for range fm.Events() {
	}
	if _, ok := <-fm.Events(); ok {
		t.Fatal("expected FakeMonitor Events channel to be closed")
	}
}

func TestLinuxNewSmokeAndZeroLeak(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux-only smoke test")
	}

	runSmoke := func(t *testing.T) {
		t.Helper()

		// Let any background runtime/test goroutines settle before taking baseline.
		runtime.GC()
		runtime.Gosched()
		baseline := runtime.NumGoroutine()

		m, err := New(Options{
			Debounce:         50 * time.Millisecond,
			IgnoredInterface: "lo",
		})
		if err != nil {
			t.Fatalf("New failed in non-root Linux environment: %v", err)
		}

		m.SetIgnoredInterface("tun0")
		m.SetIgnoredInterface("")

		if err := m.Close(); err != nil {
			t.Fatalf("Close returned error: %v", err)
		}
		// Verify Close is idempotent.
		if err := m.Close(); err != nil {
			t.Fatalf("second Close returned error: %v", err)
		}

		// Events channel must be closed once Close returns.
		select {
		case _, ok := <-m.Events():
			if ok {
				// Drain any event that happened to arrive before Close completed.
				for range m.Events() {
				}
			}
		case <-time.After(200 * time.Millisecond):
			t.Fatal("Events channel was not closed after Close")
		}

		// Confirm zero goroutine leaks (allow brief scheduling settle for external
		// netlink/dbus transport shutdown goroutines).
		deadline := time.Now().Add(1 * time.Second)
		for {
			runtime.GC()
			cur := runtime.NumGoroutine()
			if cur <= baseline {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("goroutine leak detected after Close: baseline=%d current=%d", baseline, cur)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}

	t.Run("default environment", runSmoke)

	t.Run("dbus unavailable degrades gracefully", func(t *testing.T) {
		t.Setenv("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/nonexistent/aws-vpn-cli-netmon-test.sock")
		runSmoke(t)
	})
}
