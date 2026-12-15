//go:build darwin && cgo

package netcfg

/*
#cgo LDFLAGS: -framework SystemConfiguration -framework CoreFoundation
#include <CoreFoundation/CoreFoundation.h>
#include <SystemConfiguration/SystemConfiguration.h>
#include <stdint.h>
#include <stdlib.h>

static SCDynamicStoreRef scOpenSession(void) {
	CFStringRef keys[1] = { kSCDynamicStoreUseSessionKeys };
	CFTypeRef values[1] = { kCFBooleanTrue };
	CFDictionaryRef opts = CFDictionaryCreate(
		kCFAllocatorDefault,
		(const void **)keys,
		(const void **)values,
		1,
		&kCFTypeDictionaryKeyCallBacks,
		&kCFTypeDictionaryValueCallBacks
	);
	if (opts == NULL) {
		return NULL;
	}
	SCDynamicStoreRef store = SCDynamicStoreCreateWithOptions(
		kCFAllocatorDefault,
		CFSTR("aws-vpn-cli"),
		opts,
		NULL,
		NULL
	);
	CFRelease(opts);
	return store;
}

static CFMutableArrayRef scMakeStringArray(char **items, int count) {
	CFMutableArrayRef arr = CFArrayCreateMutable(kCFAllocatorDefault, count, &kCFTypeArrayCallBacks);
	if (arr == NULL) {
		return NULL;
	}
	for (int i = 0; i < count; i++) {
		CFStringRef s = CFStringCreateWithCString(kCFAllocatorDefault, items[i], kCFStringEncodingUTF8);
		if (s == NULL) {
			CFRelease(arr);
			return NULL;
		}
		CFArrayAppendValue(arr, s);
		CFRelease(s);
	}
	return arr;
}

static int scSetDNS(
	SCDynamicStoreRef store,
	const char *keyStr,
	char **servers, int nServers,
	char **searchDomains, int nSearch,
	char **matchDomains, int nMatch,
	int32_t matchOrder
) {
	if (store == NULL || keyStr == NULL) {
		return 0;
	}
	CFStringRef key = CFStringCreateWithCString(kCFAllocatorDefault, keyStr, kCFStringEncodingUTF8);
	if (key == NULL) {
		return 0;
	}

	CFMutableDictionaryRef dict = CFDictionaryCreateMutable(
		kCFAllocatorDefault,
		4,
		&kCFTypeDictionaryKeyCallBacks,
		&kCFTypeDictionaryValueCallBacks
	);
	if (dict == NULL) {
		CFRelease(key);
		return 0;
	}

	int ok = 0;
	CFMutableArrayRef srvArr = scMakeStringArray(servers, nServers);
	if (srvArr == NULL) {
		goto cleanup;
	}
	CFDictionarySetValue(dict, kSCPropNetDNSServerAddresses, srvArr);
	CFRelease(srvArr);

	if (nSearch > 0) {
		CFMutableArrayRef searchArr = scMakeStringArray(searchDomains, nSearch);
		if (searchArr == NULL) {
			goto cleanup;
		}
		CFDictionarySetValue(dict, kSCPropNetDNSSearchDomains, searchArr);
		CFRelease(searchArr);
	}

	if (nMatch > 0) {
		CFMutableArrayRef matchArr = scMakeStringArray(matchDomains, nMatch);
		if (matchArr == NULL) {
			goto cleanup;
		}
		CFDictionarySetValue(dict, kSCPropNetDNSSupplementalMatchDomains, matchArr);
		CFRelease(matchArr);

		CFMutableArrayRef orderArr = CFArrayCreateMutable(kCFAllocatorDefault, nMatch, &kCFTypeArrayCallBacks);
		if (orderArr == NULL) {
			goto cleanup;
		}
		for (int i = 0; i < nMatch; i++) {
			CFNumberRef num = CFNumberCreate(kCFAllocatorDefault, kCFNumberSInt32Type, &matchOrder);
			if (num == NULL) {
				CFRelease(orderArr);
				goto cleanup;
			}
			CFArrayAppendValue(orderArr, num);
			CFRelease(num);
		}
		CFDictionarySetValue(dict, kSCPropNetDNSSupplementalMatchOrders, orderArr);
		CFRelease(orderArr);
	}

	if (SCDynamicStoreSetValue(store, key, dict)) {
		ok = 1;
	}

cleanup:
	CFRelease(dict);
	CFRelease(key);
	return ok;
}

static void scRemoveDNS(SCDynamicStoreRef store, const char *keyStr) {
	if (store == NULL || keyStr == NULL) {
		return;
	}
	CFStringRef key = CFStringCreateWithCString(kCFAllocatorDefault, keyStr, kCFStringEncodingUTF8);
	if (key != NULL) {
		SCDynamicStoreRemoveValue(store, key);
		CFRelease(key);
	}
}

static void scCloseSession(SCDynamicStoreRef store) {
	if (store != NULL) {
		CFRelease(store);
	}
}
*/
import "C"

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"unsafe"
)

const darwinSupplementalMatchOrder int32 = 50000

type darwinDNSBackend struct {
	mu    sync.Mutex
	store C.SCDynamicStoreRef
	key   string
}

func newOSDNSBackend() DNSBackend {
	return &darwinDNSBackend{}
}

func (b *darwinDNSBackend) Name() string {
	return DNSBackendDarwinSC
}

func (b *darwinDNSBackend) Prepare(_ context.Context, _ DNSConfig) (DNSState, error) {
	return DNSState{Backend: DNSBackendDarwinSC}, nil
}

func (b *darwinDNSBackend) Apply(_ context.Context, cfg DNSConfig) (DNSState, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.closeLocked()

	servers := make([]string, 0, len(cfg.Servers))
	for _, srv := range cfg.Servers {
		if srv.IsValid() {
			servers = append(servers, srv.Unmap().String())
		}
	}
	if len(servers) == 0 {
		return DNSState{Backend: DNSBackendDarwinSC}, nil
	}

	searchDomains := cleanDomains(cfg.SearchDomains)
	matchDomains := cleanDomains(cfg.OverrideDomains)
	if len(matchDomains) == 0 {
		// Empty string registers a catch-all supplemental resolver so VPN DNS
		// resolves private Route 53 hosted zones and public names cleanly.
		matchDomains = []string{""}
	}

	store := C.scOpenSession()
	if store == 0 {
		return DNSState{}, errors.New("netcfg: SCDynamicStoreCreateWithOptions failed")
	}

	key := fmt.Sprintf("State:/Network/Service/aws-vpn-cli-%s/DNS", cfg.TunIface)
	cKey := C.CString(key)
	defer C.free(unsafe.Pointer(cKey))

	srvPtr, freeServers := makeCStringArray(servers)
	defer freeServers()
	searchPtr, freeSearch := makeCStringArray(searchDomains)
	defer freeSearch()
	matchPtr, freeMatch := makeCStringArray(matchDomains)
	defer freeMatch()

	ok := C.scSetDNS(
		store,
		cKey,
		srvPtr, C.int(len(servers)),
		searchPtr, C.int(len(searchDomains)),
		matchPtr, C.int(len(matchDomains)),
		C.int32_t(darwinSupplementalMatchOrder),
	)
	if ok == 0 {
		C.scCloseSession(store)
		return DNSState{}, fmt.Errorf("netcfg: SCDynamicStoreSetValue(%s) failed", key)
	}

	b.store = store
	b.key = key
	return DNSState{Backend: DNSBackendDarwinSC}, nil
}

func (b *darwinDNSBackend) Revert(_ context.Context, _ string, _ DNSState) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closeLocked()
	return nil
}

func (b *darwinDNSBackend) closeLocked() {
	if b.store == 0 {
		return
	}
	if b.key != "" {
		cKey := C.CString(b.key)
		C.scRemoveDNS(b.store, cKey)
		C.free(unsafe.Pointer(cKey))
	}
	C.scCloseSession(b.store)
	b.store = 0
	b.key = ""
}

func cleanDomains(in []string) []string {
	seen := make(map[string]struct{}, len(in))
	var out []string
	for _, raw := range in {
		d := strings.TrimSpace(raw)
		d = strings.TrimPrefix(d, "~")
		d = strings.TrimSuffix(d, ".")
		if d == "" {
			continue
		}
		key := strings.ToLower(d)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, d)
	}
	return out
}

func makeCStringArray(ss []string) (**C.char, func()) {
	if len(ss) == 0 {
		return nil, func() {}
	}
	ptrSize := unsafe.Sizeof((*C.char)(nil))
	raw := C.malloc(C.size_t(len(ss)) * C.size_t(ptrSize))
	slice := unsafe.Slice((**C.char)(raw), len(ss))
	for i, s := range ss {
		slice[i] = C.CString(s)
	}
	return (**C.char)(raw), func() {
		for i := range slice {
			C.free(unsafe.Pointer(slice[i]))
		}
		C.free(raw)
	}
}
