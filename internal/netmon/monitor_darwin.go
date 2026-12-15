//go:build darwin && cgo

package netmon

/*
#cgo LDFLAGS: -framework IOKit -framework SystemConfiguration -framework CoreFoundation

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOMessage.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

extern void netmonDarwinReadyCallback(uintptr_t handle, int status);
extern void netmonDarwinPowerCallback(uintptr_t handle, int kind);
extern void netmonDarwinNetworkCallback(uintptr_t handle, char *reason, char *primaryIface);

typedef struct {
	uintptr_t handle;
	CFRunLoopRef runLoop;
	io_connect_t rootPort;
	IONotificationPortRef notifyPort;
	io_object_t notifier;
	SCDynamicStoreRef store;
	CFRunLoopSourceRef storeSource;
} netmon_darwin_ctx_t;

static void netmon_observer_callback(CFRunLoopObserverRef observer, CFRunLoopActivity activity, void *info) __attribute__((unused));
static void netmon_observer_callback(CFRunLoopObserverRef observer, CFRunLoopActivity activity, void *info) {
	(void)observer;
	(void)activity;
	netmon_darwin_ctx_t *ctx = (netmon_darwin_ctx_t *)info;
	if (ctx != NULL) {
		netmonDarwinReadyCallback(ctx->handle, 0);
	}
}

static void netmon_power_callback(void *refcon, io_service_t service, natural_t messageType, void *messageArgument) __attribute__((unused));
static void netmon_power_callback(void *refcon, io_service_t service, natural_t messageType, void *messageArgument) {
	(void)service;
	netmon_darwin_ctx_t *ctx = (netmon_darwin_ctx_t *)refcon;
	if (ctx == NULL) {
		return;
	}
	switch (messageType) {
	case kIOMessageCanSystemSleep:
		// Acknowledge idle sleep so macOS does not stall for 30 seconds.
		IOAllowPowerChange(ctx->rootPort, (long)(intptr_t)messageArgument);
		break;
	case kIOMessageSystemWillSleep:
		netmonDarwinPowerCallback(ctx->handle, 1);
		IOAllowPowerChange(ctx->rootPort, (long)(intptr_t)messageArgument);
		break;
	case kIOMessageSystemHasPoweredOn:
		netmonDarwinPowerCallback(ctx->handle, 2);
		break;
	default:
		break;
	}
}

static void netmon_sc_callback(SCDynamicStoreRef store, CFArrayRef changedKeys, void *info) __attribute__((unused));
static void netmon_sc_callback(SCDynamicStoreRef store, CFArrayRef changedKeys, void *info) {
	netmon_darwin_ctx_t *ctx = (netmon_darwin_ctx_t *)info;
	if (ctx == NULL) {
		return;
	}

	if (changedKeys == NULL || CFArrayGetCount(changedKeys) == 0) {
		char fallback[] = "SCDynamicStore";
		char empty[] = "";
		netmonDarwinNetworkCallback(ctx->handle, fallback, empty);
		return;
	}

	CFIndex count = CFArrayGetCount(changedKeys);
	for (CFIndex i = 0; i < count; i++) {
		char keyBuf[128] = "SCDynamicStore";
		char ifaceBuf[64] = "";

		CFStringRef key = (CFStringRef)CFArrayGetValueAtIndex(changedKeys, i);
		if (key != NULL && CFGetTypeID(key) == CFStringGetTypeID()) {
			CFStringGetCString(key, keyBuf, sizeof(keyBuf), kCFStringEncodingUTF8);
			CFPropertyListRef prop = SCDynamicStoreCopyValue(store, key);
			if (prop != NULL) {
				if (CFGetTypeID(prop) == CFDictionaryGetTypeID()) {
					CFTypeRef iface = CFDictionaryGetValue((CFDictionaryRef)prop, kSCDynamicStorePropNetPrimaryInterface);
					if (iface != NULL && CFGetTypeID(iface) == CFStringGetTypeID()) {
						CFStringGetCString((CFStringRef)iface, ifaceBuf, sizeof(ifaceBuf), kCFStringEncodingUTF8);
					}
				}
				CFRelease(prop);
			}
		}
		netmonDarwinNetworkCallback(ctx->handle, keyBuf, ifaceBuf);
	}
}

static inline netmon_darwin_ctx_t *netmon_darwin_alloc(uintptr_t handle) {
	netmon_darwin_ctx_t *ctx = (netmon_darwin_ctx_t *)calloc(1, sizeof(netmon_darwin_ctx_t));
	if (ctx != NULL) {
		ctx->handle = handle;
	}
	return ctx;
}

static inline void netmon_darwin_run(netmon_darwin_ctx_t *ctx) {
	ctx->runLoop = CFRunLoopGetCurrent();
	CFRetain(ctx->runLoop);

	int activeSources = 0;

	ctx->rootPort = IORegisterForSystemPower(ctx, &ctx->notifyPort, netmon_power_callback, &ctx->notifier);
	if (ctx->rootPort != MACH_PORT_NULL && ctx->notifyPort != NULL) {
		CFRunLoopSourceRef powerSource = IONotificationPortGetRunLoopSource(ctx->notifyPort);
		if (powerSource != NULL) {
			CFRunLoopAddSource(ctx->runLoop, powerSource, kCFRunLoopDefaultMode);
			activeSources++;
		}
	}

	SCDynamicStoreContext scCtx = {0, ctx, NULL, NULL, NULL};
	ctx->store = SCDynamicStoreCreate(kCFAllocatorDefault, CFSTR("aws-vpn-cli-netmon"), netmon_sc_callback, &scCtx);
	if (ctx->store != NULL) {
		const void *keys[2] = {
			CFSTR("State:/Network/Global/IPv4"),
			CFSTR("State:/Network/Global/IPv6"),
		};
		CFArrayRef keyArray = CFArrayCreate(kCFAllocatorDefault, keys, 2, &kCFTypeArrayCallBacks);
		if (keyArray != NULL) {
			if (SCDynamicStoreSetNotificationKeys(ctx->store, keyArray, NULL)) {
				ctx->storeSource = SCDynamicStoreCreateRunLoopSource(kCFAllocatorDefault, ctx->store, 0);
				if (ctx->storeSource != NULL) {
					CFRunLoopAddSource(ctx->runLoop, ctx->storeSource, kCFRunLoopDefaultMode);
					activeSources++;
				}
			}
			CFRelease(keyArray);
		}
	}

	CFRunLoopObserverRef observer = NULL;
	if (activeSources > 0) {
		CFRunLoopObserverContext obsCtx = {0, ctx, NULL, NULL, NULL};
		observer = CFRunLoopObserverCreate(
			kCFAllocatorDefault,
			kCFRunLoopEntry,
			false,
			0,
			netmon_observer_callback,
			&obsCtx
		);
	}

	if (activeSources == 0 || observer == NULL) {
		netmonDarwinReadyCallback(ctx->handle, -1);
	} else {
		CFRunLoopAddObserver(ctx->runLoop, observer, kCFRunLoopDefaultMode);
		CFRunLoopRun();
		CFRunLoopRemoveObserver(ctx->runLoop, observer, kCFRunLoopDefaultMode);
	}

	if (observer != NULL) {
		CFRelease(observer);
	}

	if (ctx->storeSource != NULL) {
		CFRunLoopRemoveSource(ctx->runLoop, ctx->storeSource, kCFRunLoopDefaultMode);
		CFRelease(ctx->storeSource);
		ctx->storeSource = NULL;
	}
	if (ctx->store != NULL) {
		CFRelease(ctx->store);
		ctx->store = NULL;
	}

	if (ctx->notifyPort != NULL) {
		CFRunLoopSourceRef powerSource = IONotificationPortGetRunLoopSource(ctx->notifyPort);
		if (powerSource != NULL) {
			CFRunLoopRemoveSource(ctx->runLoop, powerSource, kCFRunLoopDefaultMode);
		}
		if (ctx->notifier != IO_OBJECT_NULL) {
			IODeregisterForSystemPower(&ctx->notifier);
		}
		if (ctx->rootPort != MACH_PORT_NULL) {
			IOServiceClose(ctx->rootPort);
			ctx->rootPort = MACH_PORT_NULL;
		}
		IONotificationPortDestroy(ctx->notifyPort);
		ctx->notifyPort = NULL;
	} else if (ctx->rootPort != MACH_PORT_NULL) {
		if (ctx->notifier != IO_OBJECT_NULL) {
			IODeregisterForSystemPower(&ctx->notifier);
		}
		IOServiceClose(ctx->rootPort);
		ctx->rootPort = MACH_PORT_NULL;
	}
}

static inline void netmon_darwin_stop(netmon_darwin_ctx_t *ctx) {
	if (ctx != NULL && ctx->runLoop != NULL) {
		CFRunLoopStop(ctx->runLoop);
	}
}

static inline void netmon_darwin_destroy(netmon_darwin_ctx_t *ctx) {
	if (ctx == NULL) {
		return;
	}
	if (ctx->runLoop != NULL) {
		CFRelease(ctx->runLoop);
		ctx->runLoop = NULL;
	}
	free(ctx);
}
*/
import "C"

import (
	"errors"
	"runtime"
	"runtime/cgo"
	"sync"
	"time"
)

type darwinMonitor struct {
	deb    *debouncer
	filter *ifaceFilter
	handle cgo.Handle
	ctx    *C.netmon_darwin_ctx_t

	readyOnce sync.Once
	readyCh   chan error
	doneCh    chan struct{}
	closeOnce sync.Once
}

var _ Monitor = (*darwinMonitor)(nil)

// New starts a macOS sleep/wake and network-change monitor backed by IOKit
// IORegisterForSystemPower and SystemConfiguration SCDynamicStore.
func New(opts Options) (Monitor, error) {
	m := &darwinMonitor{
		deb:     newDebouncer(opts.Debounce),
		filter:  newIfaceFilter(opts.IgnoredInterface, nil, nil),
		readyCh: make(chan error, 1),
		doneCh:  make(chan struct{}),
	}
	m.handle = cgo.NewHandle(m)

	ctx := C.netmon_darwin_alloc(C.uintptr_t(m.handle))
	if ctx == nil {
		m.handle.Delete()
		m.deb.Close()
		return nil, errors.New("netmon: failed to allocate macOS monitor context")
	}
	m.ctx = ctx

	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		defer close(m.doneCh)
		C.netmon_darwin_run(ctx)
	}()

	if err := <-m.readyCh; err != nil {
		<-m.doneCh
		C.netmon_darwin_destroy(ctx)
		m.ctx = nil
		m.handle.Delete()
		m.deb.Close()
		return nil, err
	}

	return m, nil
}

func (m *darwinMonitor) Events() <-chan Event {
	return m.deb.Events()
}

func (m *darwinMonitor) SetIgnoredInterface(iface string) {
	m.filter.Set(iface)
}

func (m *darwinMonitor) Close() error {
	m.closeOnce.Do(func() {
		C.netmon_darwin_stop(m.ctx)
		<-m.doneCh
		C.netmon_darwin_destroy(m.ctx)
		m.ctx = nil
		m.handle.Delete()
		m.deb.Close()
	})
	return nil
}

//export netmonDarwinReadyCallback
func netmonDarwinReadyCallback(handle C.uintptr_t, status C.int) {
	m, ok := cgo.Handle(handle).Value().(*darwinMonitor)
	if !ok || m == nil {
		return
	}
	m.readyOnce.Do(func() {
		if status != 0 {
			m.readyCh <- errors.New("netmon: failed to register macOS power/network runloop sources")
			return
		}
		m.readyCh <- nil
	})
}

//export netmonDarwinPowerCallback
func netmonDarwinPowerCallback(handle C.uintptr_t, kind C.int) {
	m, ok := cgo.Handle(handle).Value().(*darwinMonitor)
	if !ok || m == nil {
		return
	}
	switch kind {
	case 1:
		m.deb.Push(Event{
			Kind:   EventSleep,
			Reason: "IOKit kIOMessageSystemWillSleep",
			Time:   time.Now(),
		})
	case 2:
		m.deb.Push(Event{
			Kind:   EventWake,
			Reason: "IOKit kIOMessageSystemHasPoweredOn",
			Time:   time.Now(),
		})
	}
}

//export netmonDarwinNetworkCallback
func netmonDarwinNetworkCallback(handle C.uintptr_t, cReason *C.char, cPrimaryIface *C.char) {
	m, ok := cgo.Handle(handle).Value().(*darwinMonitor)
	if !ok || m == nil {
		return
	}

	var primaryIface string
	if cPrimaryIface != nil {
		primaryIface = C.GoString(cPrimaryIface)
	}
	if m.filter.IsIgnoredName(primaryIface) {
		return
	}

	reason := "SCDynamicStore"
	if cReason != nil {
		if s := C.GoString(cReason); s != "" {
			reason = "SCDynamicStore " + s
		}
	}
	m.deb.Push(Event{
		Kind:   EventNetworkChange,
		Reason: reason,
		Time:   time.Now(),
	})
}
