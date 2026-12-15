//go:build darwin && !ios

package tundns

import (
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"strings"
	"sync"

	"github.com/ebitengine/purego"
)

// A synthetic service owned only by Lumi. AddTemporaryValue fails on collision;
// never overwrite or unconditionally remove a key owned by another session.
const serviceKey = "State:/Network/Service/24E2351E-8FFF-4504-AB29-85A9C149DA4F/DNS"

// Like tailscale/net/dns/manager_darwin.go, match the root only. Longer
// supplemental domains still win. Do not replace the user's search list.
func resolverPlist(servers []netip.Addr) string {
	var b strings.Builder
	b.WriteString(`<plist version="1.0"><dict>
<key>SearchOrder</key><integer>100000</integer>
<key>SupplementalMatchDomains</key><array><string></string></array>
<key>ServerAddresses</key><array>`)
	for _, ip := range servers {
		b.WriteString("<string>" + ip.String() + "</string>")
	}
	b.WriteString(`</array></dict></plist>`)
	return b.String()
}

// Resolve public framework symbols lazily, including in CGO_ENABLED=0 builds.
// Keep the framework loaded for the worker lifetime, not the store session.
type systemConfiguration struct {
	newString func(uintptr, string, uint32) uintptr
	newData   func(uintptr, string, int) uintptr
	newPlist  func(uintptr, uintptr, uintptr, uintptr, uintptr) uintptr
	release   func(uintptr)
	newStore  func(uintptr, uintptr, uintptr, uintptr) uintptr
	add       func(uintptr, uintptr, uintptr) uint8
	lastError func() int32
}

var frameworks = sync.OnceValues(func() (*systemConfiguration, error) {
	lib, err := purego.Dlopen("/System/Library/Frameworks/SystemConfiguration.framework/SystemConfiguration", purego.RTLD_NOW|purego.RTLD_LOCAL)
	if err != nil {
		return nil, err
	}
	sc := new(systemConfiguration)
	for symbol, dest := range map[string]any{
		"CFStringCreateWithCString":       &sc.newString,
		"CFDataCreate":                    &sc.newData,
		"CFPropertyListCreateWithData":    &sc.newPlist,
		"CFRelease":                       &sc.release,
		"SCDynamicStoreCreate":            &sc.newStore,
		"SCDynamicStoreAddTemporaryValue": &sc.add,
		"SCError":                         &sc.lastError,
	} {
		address, err := purego.Dlsym(lib, symbol)
		if err != nil {
			return nil, fmt.Errorf("resolve %s: %w", symbol, err)
		}
		purego.RegisterFunc(dest, address)
	}
	return sc, nil
})

func publish(servers []netip.Addr) (func(), error) {
	sc, err := frameworks()
	if err != nil {
		return nil, err
	}
	return sc.install(resolverPlist(servers))
}

func (sc *systemConfiguration) install(plist string) (func(), error) {
	const utf8 = 0x08000100 // kCFStringEncodingUTF8
	key := sc.newString(0, serviceKey, utf8)
	if key == 0 {
		return nil, errors.New("create TUN DNS service key")
	}
	defer sc.release(key)
	data := sc.newData(0, plist, len(plist))
	if data == 0 {
		return nil, errors.New("create TUN DNS data")
	}
	defer sc.release(data)
	value := sc.newPlist(0, data, 0, 0, 0)
	if value == 0 {
		return nil, errors.New("invalid TUN DNS property list")
	}
	defer sc.release(value)

	runtime.LockOSThread() // SCError is thread-local.
	defer runtime.UnlockOSThread()
	store := sc.newStore(0, key, 0, 0)
	if store == 0 {
		return nil, fmt.Errorf("SCDynamicStoreCreate: %d", sc.lastError())
	}
	if sc.add(store, key, value) == 0 {
		code := sc.lastError()
		sc.release(store)
		return nil, fmt.Errorf("SCDynamicStoreAddTemporaryValue: %d", code)
	}
	// Closing the session removes only its temporary value. On process death
	// configd sees the disconnect even when no Go defer can run.
	return sync.OnceFunc(func() { sc.release(store) }), nil
}
