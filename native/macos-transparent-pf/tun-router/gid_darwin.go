//go:build darwin

package main

import (
	"encoding/binary"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const (
	pcbSnapshotTTL        = 40 * time.Millisecond
	pidGidCacheTTL        = 200 * time.Millisecond
	pidGidCacheMaxEntries = 2048

	xinpgenSize        = 24
	xsocketOffset      = 104
	xinpcbForeignPort  = 16
	xinpcbLocalPort    = 18
	xinpcbVFlag        = 44
	xinpcbForeignAddr  = 48
	xinpcbLocalAddr    = 64
	xinpcbIPv4Addr     = 12
	xsocketLastPID     = 68
	tcpExtraStructSize = 208
)

var darwinPCBStructSize = func() int {
	value, _ := syscall.Sysctl("kern.osrelease")
	major, _, _ := strings.Cut(value, ".")
	n, _ := strconv.ParseInt(major, 10, 64)
	if n >= 22 {
		return 408
	}
	return 384
}()

type pcbEntry struct {
	localAddr  netip.Addr
	remoteAddr netip.Addr
	localPort  uint16
	remotePort uint16
	pid        uint32
}

type pcbSnapshot struct {
	createdAt time.Time
	entries   []pcbEntry
}

type pidGidCacheEntry struct {
	createdAt time.Time
	gids      [3]uint32
	count     int
}

type darwinGIDResolver struct {
	pcbMu     sync.Mutex
	snapshots map[string]pcbSnapshot

	pidMu    sync.Mutex
	pidCache map[uint32]pidGidCacheEntry
}

func newDarwinGIDResolver() *darwinGIDResolver {
	return &darwinGIDResolver{
		snapshots: make(map[string]pcbSnapshot),
		pidCache:  make(map[uint32]pidGidCacheEntry),
	}
}

func normalizeAddrPort(ap netip.AddrPort) netip.AddrPort {
	if !ap.IsValid() {
		return ap
	}
	return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
}

func (r *darwinGIDResolver) loadSnapshot(network string, forceRefresh bool) (pcbSnapshot, bool, error) {
	r.pcbMu.Lock()
	defer r.pcbMu.Unlock()
	if !forceRefresh {
		if snap, ok := r.snapshots[network]; ok && time.Since(snap.createdAt) < pcbSnapshotTTL {
			return snap, true, nil
		}
	}
	var sysctlName string
	itemSize := darwinPCBStructSize
	switch network {
	case "tcp":
		sysctlName = "net.inet.tcp.pcblist_n"
		itemSize += tcpExtraStructSize
	case "udp":
		sysctlName = "net.inet.udp.pcblist_n"
	default:
		return pcbSnapshot{}, false, unix.EINVAL
	}
	raw, err := unix.SysctlRaw(sysctlName)
	if err != nil {
		return pcbSnapshot{}, false, err
	}
	entries := parsePCBSnapshot(raw, itemSize)
	snap := pcbSnapshot{createdAt: time.Now(), entries: entries}
	r.snapshots[network] = snap
	return snap, false, nil
}

func parsePCBSnapshot(buf []byte, itemSize int) []pcbEntry {
	if len(buf) <= xinpgenSize {
		return nil
	}
	entries := make([]pcbEntry, 0, (len(buf)-xinpgenSize)/itemSize)
	for i := xinpgenSize; i+itemSize <= len(buf); i += itemSize {
		inp := buf[i : i+xsocketOffset]
		so := buf[i+xsocketOffset : i+darwinPCBStructSize]
		if len(so) < xsocketLastPID+4 {
			continue
		}
		flag := inp[xinpcbVFlag]
		var localAddr, remoteAddr netip.Addr
		switch {
		case flag&0x1 != 0:
			var r4, l4 [4]byte
			copy(r4[:], inp[xinpcbForeignAddr+xinpcbIPv4Addr:xinpcbForeignAddr+xinpcbIPv4Addr+4])
			copy(l4[:], inp[xinpcbLocalAddr+xinpcbIPv4Addr:xinpcbLocalAddr+xinpcbIPv4Addr+4])
			remoteAddr = netip.AddrFrom4(r4)
			localAddr = netip.AddrFrom4(l4)
		case flag&0x2 != 0:
			var r6, l6 [16]byte
			copy(r6[:], inp[xinpcbForeignAddr:xinpcbForeignAddr+16])
			copy(l6[:], inp[xinpcbLocalAddr:xinpcbLocalAddr+16])
			remoteAddr = netip.AddrFrom16(r6)
			localAddr = netip.AddrFrom16(l6)
		default:
			continue
		}
		entries = append(entries, pcbEntry{
			remotePort: binary.BigEndian.Uint16(inp[xinpcbForeignPort : xinpcbForeignPort+2]),
			localPort:  binary.BigEndian.Uint16(inp[xinpcbLocalPort : xinpcbLocalPort+2]),
			localAddr:  localAddr,
			remoteAddr: remoteAddr,
			pid:        binary.NativeEndian.Uint32(so[xsocketLastPID : xsocketLastPID+4]),
		})
	}
	return entries
}

type pcbMatchKind uint8

const (
	pcbMatchNone pcbMatchKind = iota
	pcbMatchExact
	pcbMatchLocalFallback
	pcbMatchWildcardFallback
)

func matchPCBEntry(entries []pcbEntry, network string, source, destination netip.AddrPort) (pcbEntry, pcbMatchKind) {
	srcAddr := source.Addr()
	if !srcAddr.IsValid() {
		return pcbEntry{}, pcbMatchNone
	}
	var localFB, wildcardFB pcbEntry
	var hasLocalFB, hasWildcardFB bool
	for _, entry := range entries {
		if entry.localPort != source.Port() || srcAddr.BitLen() != entry.localAddr.BitLen() {
			continue
		}
		if entry.localAddr == srcAddr && destination.IsValid() &&
			entry.remotePort == destination.Port() && entry.remoteAddr == destination.Addr() {
			return entry, pcbMatchExact
		}
		if !destination.IsValid() && entry.localAddr == srcAddr {
			return entry, pcbMatchExact
		}
		if network == "tcp" {
			// During SYN_SENT on utun, local address can occasionally still be unspecified.
			if !hasWildcardFB && entry.localAddr.IsUnspecified() &&
				destination.IsValid() && entry.remotePort == destination.Port() && entry.remoteAddr == destination.Addr() {
				hasWildcardFB = true
				wildcardFB = entry
			}
			continue
		}
		if !hasLocalFB && entry.localAddr == srcAddr {
			hasLocalFB = true
			localFB = entry
		}
		if !hasWildcardFB && entry.localAddr.IsUnspecified() {
			hasWildcardFB = true
			wildcardFB = entry
		}
	}
	if hasLocalFB {
		return localFB, pcbMatchLocalFallback
	}
	if hasWildcardFB {
		return wildcardFB, pcbMatchWildcardFallback
	}
	return pcbEntry{}, pcbMatchNone
}

func (r *darwinGIDResolver) lookupPID(network string, source, destination netip.AddrPort) (uint32, bool) {
	source = normalizeAddrPort(source)
	destination = normalizeAddrPort(destination)
	for attempt := 0; attempt < 2; attempt++ {
		snap, fromCache, err := r.loadSnapshot(network, attempt > 0)
		if err != nil {
			return 0, false
		}
		entry, kind := matchPCBEntry(snap.entries, network, source, destination)
		if kind == pcbMatchNone {
			if fromCache {
				continue
			}
			return 0, false
		}
		if fromCache && kind != pcbMatchExact {
			continue
		}
		return entry.pid, true
	}
	return 0, false
}

func (r *darwinGIDResolver) lookupProcessGIDs(pid uint32) ([]uint32, bool) {
	if pid == 0 {
		return []uint32{0}, true
	}
	now := time.Now()
	r.pidMu.Lock()
	if cached, ok := r.pidCache[pid]; ok && now.Sub(cached.createdAt) < pidGidCacheTTL {
		r.pidMu.Unlock()
		return cached.gids[:cached.count], true
	}
	r.pidMu.Unlock()

	kp, err := unix.SysctlKinfoProc("kern.proc.pid", int(pid))
	if err != nil || kp == nil {
		return nil, false
	}
	var out [3]uint32
	n := 0
	add := func(g uint32) {
		for i := 0; i < n; i++ {
			if out[i] == g {
				return
			}
		}
		if n < len(out) {
			out[n] = g
			n++
		}
	}
	if kp.Eproc.Ucred.Ngroups > 0 {
		add(kp.Eproc.Ucred.Groups[0])
	}
	add(uint32(kp.Eproc.Pcred.P_rgid))
	add(uint32(kp.Eproc.Pcred.P_svgid))

	r.pidMu.Lock()
	if len(r.pidCache) >= pidGidCacheMaxEntries {
		clear(r.pidCache)
	}
	r.pidCache[pid] = pidGidCacheEntry{createdAt: now, gids: out, count: n}
	r.pidMu.Unlock()
	return out[:n], n > 0
}

func (r *darwinGIDResolver) resolveSocketGIDs(network string, source, destination netip.AddrPort) ([]uint32, uint32, bool) {
	pid, ok := r.lookupPID(network, source, destination)
	if !ok {
		return nil, 0, false
	}
	gids, ok := r.lookupProcessGIDs(pid)
	if !ok {
		return nil, pid, false
	}
	return gids, pid, true
}
