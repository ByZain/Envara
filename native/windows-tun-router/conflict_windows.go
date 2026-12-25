//go:build windows

package main

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

type tunRouteConflict struct {
	Detected    bool   `json:"conflict"`
	Interface   string `json:"interface,omitempty"`
	Destination string `json:"destination,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

var nonPublicIPv4Prefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("10.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

var fakeIPv4Prefix = netip.MustParsePrefix("198.18.0.0/15")

func isCompetingPublicIPv4Prefix(p netip.Prefix) bool {
	if !p.IsValid() || !p.Addr().Is4() {
		return false
	}
	p = p.Masked()
	if p.Bits() == 0 {
		return true
	}
	// Clash/Surge FakeIP pool hijacked by another TUN.
	if p.Bits() >= 15 && p.Bits() <= 16 && fakeIPv4Prefix.Contains(p.Addr()) {
		return true
	}
	// Only broad public prefixes (/1../8) count as competing global TUN routes.
	// Private/corporate VPN subnets (10/8, 172.16/12, 192.168/16, 100.64/10) are allowed.
	if p.Bits() > 8 {
		return false
	}
	for _, excluded := range nonPublicIPv4Prefixes {
		if excluded.Overlaps(p) && excluded.Bits() <= p.Bits() {
			return false
		}
	}
	return true
}

func isCompetingPublicIPv6Prefix(p netip.Prefix) bool {
	if !p.IsValid() || !p.Addr().Is6() {
		return false
	}
	p = p.Masked()
	return p.Bits() <= 3
}

const (
	ifTypePPP        = 23
	ifTypePropVirtual = 53
	ifTypeTunnel     = 131
)

var (
	procGetIPForwardTable2          = modIPHlpAPI.NewProc("GetIpForwardTable2")
	procFreeMibTable                = modIPHlpAPI.NewProc("FreeMibTable")
	procNotifyRouteChange2          = modIPHlpAPI.NewProc("NotifyRouteChange2")
	procCancelMibChangeNotify2      = modIPHlpAPI.NewProc("CancelMibChangeNotify2")
	procConvertInterfaceLUIDToAlias = modIPHlpAPI.NewProc("ConvertInterfaceLuidToAlias")
)

// rawSockaddrInet mirrors the 28-byte SOCKADDR_INET union used by
// MIB_IPFORWARD_ROW2 (IPv4 uses bytes 4..8, IPv6 uses bytes 8..24).
type rawSockaddrInet [28]byte

type ipAddressPrefix struct {
	RawPrefix    rawSockaddrInet
	PrefixLength uint8
	_            [3]byte
}

func (p *ipAddressPrefix) prefix() netip.Prefix {
	family := binary.LittleEndian.Uint16(p.RawPrefix[0:2])
	switch family {
	case windows.AF_INET:
		var addr [4]byte
		copy(addr[:], p.RawPrefix[4:8])
		return netip.PrefixFrom(netip.AddrFrom4(addr), int(p.PrefixLength)).Masked()
	case windows.AF_INET6:
		var addr [16]byte
		copy(addr[:], p.RawPrefix[8:24])
		return netip.PrefixFrom(netip.AddrFrom16(addr), int(p.PrefixLength)).Masked()
	default:
		return netip.Prefix{}
	}
}

// mibIPForwardRow2 mirrors MIB_IPFORWARD_ROW2 (104 bytes on x64 and arm64).
type mibIPForwardRow2 struct {
	InterfaceLUID        uint64
	InterfaceIndex       uint32
	DestinationPrefix    ipAddressPrefix
	NextHop              rawSockaddrInet
	SitePrefixLength     uint8
	ValidLifetime        uint32
	PreferredLifetime    uint32
	Metric               uint32
	Protocol             uint32
	Loopback             uint8
	AutoconfigureAddress uint8
	Publish              uint8
	Immortal             uint8
	Age                  uint32
	Origin               uint32
}

type mibIPForwardTable2 struct {
	NumEntries uint32
	_          uint32
	Table      [1]mibIPForwardRow2
}

func getIPForwardTable2(family uint32) ([]mibIPForwardRow2, error) {
	var tablePtr unsafe.Pointer
	r0, _, _ := procGetIPForwardTable2.Call(uintptr(family), uintptr(unsafe.Pointer(&tablePtr)))
	if r0 != 0 {
		return nil, syscall.Errno(r0)
	}
	if tablePtr == nil {
		return nil, nil
	}
	defer procFreeMibTable.Call(uintptr(tablePtr))
	table := (*mibIPForwardTable2)(tablePtr)
	count := int(table.NumEntries)
	if count <= 0 {
		return nil, nil
	}
	rows := unsafe.Slice(&table.Table[0], count)
	result := make([]mibIPForwardRow2, count)
	copy(result, rows)
	return result, nil
}

type adapterInfo struct {
	alias       string
	description string
	index       uint32
	ifType      uint32
	operStatus  uint32
}

func listAdapters() map[uint64]adapterInfo {
	out := make(map[uint64]adapterInfo)
	const flags = windows.GAA_FLAG_SKIP_ANYCAST | windows.GAA_FLAG_SKIP_MULTICAST | windows.GAA_FLAG_SKIP_DNS_SERVER
	size := uint32(16 * 1024)
	for attempt := 0; attempt < 4; attempt++ {
		buf := make([]byte, size)
		first := (*windows.IpAdapterAddresses)(unsafe.Pointer(&buf[0]))
		requested := size
		err := windows.GetAdaptersAddresses(windows.AF_UNSPEC, flags, 0, first, &requested)
		if err != nil {
			if err == windows.ERROR_BUFFER_OVERFLOW && requested > size {
				size = requested
				continue
			}
			return out
		}
		for addr := first; addr != nil; addr = addr.Next {
			info := adapterInfo{
				description: windows.UTF16PtrToString(addr.Description),
				index:       addr.IfIndex,
				ifType:      addr.IfType,
				operStatus:  addr.OperStatus,
			}
			if addr.FriendlyName != nil {
				info.alias = windows.UTF16PtrToString(addr.FriendlyName)
			}
			out[addr.Luid] = info
		}
		return out
	}
	return out
}

func interfaceAliasFromLUID(luid uint64) string {
	var buf [256]uint16
	r0, _, _ := procConvertInterfaceLUIDToAlias.Call(uintptr(unsafe.Pointer(&luid)), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if r0 != 0 {
		return ""
	}
	return windows.UTF16ToString(buf[:])
}

func isTunnelLikeInterface(info adapterInfo) bool {
	switch info.ifType {
	case ifTypeTunnel, ifTypePPP, ifTypePropVirtual:
		return true
	}
	text := strings.ToLower(info.alias + " " + info.description)
	for _, token := range []string{
		"tun", "wintun", "utun", "tap-", "tap ", "wireguard", "tailscale", "clash", "mihomo",
		"sing-tun", "singbox", "sing-box", "envara", "openvpn", "warp", "zerotier", "vpn",
		"nebula", "headscale", "surge", "ppp",
	} {
		if strings.Contains(text, token) {
			return true
		}
	}
	return false
}

func isCompetingRoutePrefix(prefix netip.Prefix) bool {
	if prefix.Addr().Is4() {
		return isCompetingPublicIPv4Prefix(prefix)
	}
	if prefix.Addr().Is6() {
		return isCompetingPublicIPv6Prefix(prefix)
	}
	return false
}

func resolveRowAlias(luid uint64, adapters map[uint64]adapterInfo) (adapterInfo, string, bool) {
	info, ok := adapters[luid]
	if ok && info.alias != "" {
		return info, info.alias, true
	}
	alias := interfaceAliasFromLUID(luid)
	if alias != "" {
		info.alias = alias
		return info, alias, true
	}
	return info, "", false
}

func detectCompetingTunRoutes(ignoreIface string) tunRouteConflict {
	rows, err := getIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return tunRouteConflict{Detected: false}
	}
	adapters := listAdapters()
	for _, row := range rows {
		if row.Loopback != 0 {
			continue
		}
		prefix := row.DestinationPrefix.prefix()
		if !prefix.IsValid() || !isCompetingRoutePrefix(prefix) {
			continue
		}
		info, alias, ok := resolveRowAlias(row.InterfaceLUID, adapters)
		if !ok || alias == "" {
			continue
		}
		if ignoreIface != "" && strings.EqualFold(alias, ignoreIface) {
			continue
		}
		if info.operStatus != 0 && info.operStatus != windows.IfOperStatusUp {
			continue
		}
		// Every physical adapter owns a 0.0.0.0/0 or ::/0 default route; only
		// treat a default route as competing when it sits on a tunnel/VPN
		// adapter. Split public prefixes (/1../8, 198.18/15, 2000::/3) are
		// never installed by a normal NIC, so they are competing anywhere.
		if prefix.Bits() == 0 && !isTunnelLikeInterface(info) {
			continue
		}
		return tunRouteConflict{
			Detected:    true,
			Interface:   alias,
			Destination: prefix.String(),
			Reason:      "competing-tun-vpn",
		}
	}
	return tunRouteConflict{Detected: false}
}

func verifyOwnTunRoutesPresent(ownIface string) bool {
	if ownIface == "" {
		return true
	}
	rows, err := getIPForwardTable2(windows.AF_UNSPEC)
	if err != nil {
		return true
	}
	adapters := listAdapters()
	// sing-tun installs the public IPv4 space as several broad prefixes
	// (1.0.0.0/8, 2.0.0.0/7, ... 128.0.0.0/1); at least four must remain
	// active on our own TUN interface.
	ownedPublic := 0
	for _, row := range rows {
		if row.Loopback != 0 {
			continue
		}
		_, alias, ok := resolveRowAlias(row.InterfaceLUID, adapters)
		if !ok || !strings.EqualFold(alias, ownIface) {
			continue
		}
		prefix := row.DestinationPrefix.prefix()
		if prefix.IsValid() && prefix.Addr().Is4() && isCompetingPublicIPv4Prefix(prefix) {
			ownedPublic++
		}
	}
	return ownedPublic >= 4
}

// startRouteChangeWatcher subscribes to iphlpapi route notifications without
// using sing-tun's internal winipcfg package. The callback is invoked from a
// dedicated goroutine and must not block.
func startRouteChangeWatcher(callback func()) (func(), error) {
	if callback == nil {
		return func() {}, nil
	}
	events := make(chan struct{}, 1)
	proc := windows.NewCallback(func(callerContext, row, notificationType uintptr) uintptr {
		select {
		case events <- struct{}{}:
		default:
		}
		return 0
	})
	var handle windows.Handle
	r0, _, _ := procNotifyRouteChange2.Call(uintptr(windows.AF_UNSPEC), proc, 0, 0, uintptr(unsafe.Pointer(&handle)))
	if r0 != 0 {
		return nil, errors.New("NotifyRouteChange2 failed: " + syscall.Errno(r0).Error())
	}
	done := make(chan struct{})
	go func() {
		for {
			select {
			case <-events:
				callback()
			case <-done:
				return
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(done)
			if handle != 0 {
				_, _, _ = procCancelMibChangeNotify2.Call(uintptr(handle))
			}
		})
	}, nil
}

