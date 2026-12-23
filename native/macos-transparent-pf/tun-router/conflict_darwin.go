//go:build darwin

package main

import (
	"net"
	"net/netip"
	"strings"
	"syscall"

	"golang.org/x/net/route"
	"golang.org/x/sys/unix"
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

func isTunnelInterfaceName(name string) bool {
	for _, prefix := range []string{"utun", "ppp", "ipsec", "tun", "wg", "tap"} {
		if strings.HasPrefix(name, prefix) && len(name) > len(prefix) {
			return true
		}
	}
	return false
}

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

func interfaceIndexNames() map[int]string {
	out := make(map[int]string)
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, iface := range ifaces {
		out[iface.Index] = iface.Name
	}
	return out
}

func routeMessagePrefix(rm *route.RouteMessage) (netip.Prefix, bool) {
	if len(rm.Addrs) <= syscall.RTAX_DST || rm.Addrs[syscall.RTAX_DST] == nil {
		return netip.Prefix{}, false
	}
	switch dst := rm.Addrs[syscall.RTAX_DST].(type) {
	case *route.Inet4Addr:
		addr := netip.AddrFrom4(dst.IP)
		bits := 32
		if len(rm.Addrs) > syscall.RTAX_NETMASK && rm.Addrs[syscall.RTAX_NETMASK] != nil {
			if mask, ok := rm.Addrs[syscall.RTAX_NETMASK].(*route.Inet4Addr); ok {
				ones, _ := net.IPv4Mask(mask.IP[0], mask.IP[1], mask.IP[2], mask.IP[3]).Size()
				bits = ones
			}
		} else if rm.Flags&unix.RTF_HOST == 0 && addr == netip.IPv4Unspecified() {
			bits = 0
		}
		return netip.PrefixFrom(addr, bits).Masked(), true
	case *route.Inet6Addr:
		addr := netip.AddrFrom16(dst.IP)
		bits := 128
		if len(rm.Addrs) > syscall.RTAX_NETMASK && rm.Addrs[syscall.RTAX_NETMASK] != nil {
			if mask, ok := rm.Addrs[syscall.RTAX_NETMASK].(*route.Inet6Addr); ok {
				ones, _ := net.IPMask(mask.IP[:]).Size()
				bits = ones
			}
		} else if rm.Flags&unix.RTF_HOST == 0 && addr == netip.IPv6Unspecified() {
			bits = 0
		}
		return netip.PrefixFrom(addr, bits).Masked(), true
	default:
		return netip.Prefix{}, false
	}
}

func detectCompetingTunRoutes(ignoreIface string) tunRouteConflict {
	names := interfaceIndexNames()
	for _, family := range []int{unix.AF_INET, unix.AF_INET6} {
		rib, err := route.FetchRIB(family, route.RIBTypeRoute, 0)
		if err != nil {
			continue
		}
		msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
		if err != nil {
			continue
		}
		for _, m := range msgs {
			rm, ok := m.(*route.RouteMessage)
			if !ok {
				continue
			}
			if rm.Flags&unix.RTF_UP == 0 {
				continue
			}
			if rm.Flags&(unix.RTF_REJECT|unix.RTF_BLACKHOLE|unix.RTF_IFSCOPE) != 0 {
				continue
			}
			ifaceName := names[rm.Index]
			if ifaceName == "" || ifaceName == ignoreIface || !isTunnelInterfaceName(ifaceName) {
				continue
			}
			prefix, ok := routeMessagePrefix(rm)
			if !ok {
				continue
			}
			if (family == unix.AF_INET && isCompetingPublicIPv4Prefix(prefix)) ||
				(family == unix.AF_INET6 && isCompetingPublicIPv6Prefix(prefix)) {
				return tunRouteConflict{
					Detected:    true,
					Interface:   ifaceName,
					Destination: prefix.String(),
					Reason:      "competing-tun-vpn",
				}
			}
		}
	}
	return tunRouteConflict{Detected: false}
}

func verifyOwnTunRoutesPresent(ownIface string) bool {
	if ownIface == "" {
		return true
	}
	names := interfaceIndexNames()
	rib, err := route.FetchRIB(unix.AF_INET, route.RIBTypeRoute, 0)
	if err != nil {
		return true
	}
	msgs, err := route.ParseRIB(route.RIBTypeRoute, rib)
	if err != nil {
		return true
	}
	// Verify at least 4 broad public IPv4 routes (e.g. 1.0.0.0/8, 128.0.0.0/2, etc.)
	// remain active on our own utun interface.
	ownedPublic := 0
	for _, m := range msgs {
		rm, ok := m.(*route.RouteMessage)
		if !ok || rm.Flags&unix.RTF_UP == 0 || rm.Flags&(unix.RTF_REJECT|unix.RTF_BLACKHOLE|unix.RTF_IFSCOPE) != 0 {
			continue
		}
		if names[rm.Index] != ownIface {
			continue
		}
		prefix, ok := routeMessagePrefix(rm)
		if ok && isCompetingPublicIPv4Prefix(prefix) {
			ownedPublic++
		}
	}
	return ownedPublic >= 4
}
