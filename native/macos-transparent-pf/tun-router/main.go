//go:build darwin

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
)

type requestMsg struct {
	ID          any                `json:"id"`
	Op          string             `json:"op"`
	GID         uint32             `json:"gid"`
	Route       socksRoute         `json:"route"`
	DirectRules *directRulesConfig `json:"directRules,omitempty"`
}

var stdoutMu sync.Mutex

func emitJSON(v any) {
	data, err := json.Marshal(v)
	if err != nil {
		return
	}
	stdoutMu.Lock()
	_, _ = os.Stdout.Write(append(data, '\n'))
	stdoutMu.Unlock()
}

func defaultExcludeIPv4() []netip.Prefix {
	cidrs := []string{
		"0.0.0.0/8",
		"10.0.0.0/8",
		"100.64.0.0/10",
		"127.0.0.0/8",
		"169.254.0.0/16",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"224.0.0.0/4",
		"240.0.0.0/4",
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, s := range cidrs {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func defaultExcludeIPv6() []netip.Prefix {
	cidrs := []string{
		"::1/128",
		"fc00::/7",
		"fe80::/10",
		"ff00::/8",
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, s := range cidrs {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func allocateFreeTunIPv4() netip.Prefix {
	used := make(map[netip.Addr]struct{})
	if ifaces, err := net.Interfaces(); err == nil {
		for _, iface := range ifaces {
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				if ipNet, ok := a.(*net.IPNet); ok {
					if addr, ok := netip.AddrFromSlice(ipNet.IP); ok {
						used[addr.Unmap()] = struct{}{}
					}
				}
			}
		}
	}
	for b := 18; b <= 19; b++ {
		startC := 200
		if b == 19 {
			startC = 1
		}
		for c := startC; c <= 254; c++ {
			addr := netip.AddrFrom4([4]byte{198, byte(b), byte(c), 1})
			if _, exists := used[addr]; !exists {
				return netip.PrefixFrom(addr, 30)
			}
		}
	}
	return netip.MustParsePrefix("198.18.250.1/30")
}

func main() {
	if len(os.Args) >= 2 && os.Args[1] == "--check-conflict" {
		ignoreIface := ""
		if len(os.Args) >= 3 {
			ignoreIface = os.Args[2]
		}
		emitJSON(detectCompetingTunRoutes(ignoreIface))
		return
	}
	if os.Geteuid() != 0 {
		emitJSON(map[string]any{"type": "error", "code": "ROOT_REQUIRED", "message": "must run as root"})
		os.Exit(126)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	log := logger.NOP()
	finder := control.NewDefaultInterfaceFinder()
	if err := finder.Update(); err != nil {
		emitJSON(map[string]any{"type": "error", "code": "INTERFACE_FINDER_FAILED", "message": err.Error()})
		os.Exit(1)
	}

	netMonitor, err := tun.NewNetworkUpdateMonitor(log)
	if err != nil {
		emitJSON(map[string]any{"type": "error", "code": "NET_MONITOR_FAILED", "message": err.Error()})
		os.Exit(1)
	}
	ifMonitor, err := tun.NewDefaultInterfaceMonitor(netMonitor, log, tun.DefaultInterfaceMonitorOptions{
		InterfaceFinder: finder,
	})
	if err != nil {
		emitJSON(map[string]any{"type": "error", "code": "IF_MONITOR_FAILED", "message": err.Error()})
		os.Exit(1)
	}
	if err := netMonitor.Start(); err != nil {
		emitJSON(map[string]any{"type": "error", "code": "NET_MONITOR_START_FAILED", "message": err.Error()})
		os.Exit(1)
	}
	defer netMonitor.Close()
	if err := ifMonitor.Start(); err != nil {
		emitJSON(map[string]any{"type": "error", "code": "IF_MONITOR_START_FAILED", "message": err.Error()})
		os.Exit(1)
	}
	defer ifMonitor.Close()

	tunName := tun.CalculateInterfaceName("")
	if tunName == "" {
		tunName = "utun99"
	}
	tunIPv4 := allocateFreeTunIPv4()
	tunOpts := tun.Options{
		Name:                     tunName,
		Inet4Address:             []netip.Prefix{tunIPv4},
		Inet6Address:             []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
		MTU:                      9000,
		AutoRoute:                true,
		Inet4RouteExcludeAddress: defaultExcludeIPv4(),
		Inet6RouteAddress:        []netip.Prefix{netip.MustParsePrefix("2000::/3")},
		Inet6RouteExcludeAddress: defaultExcludeIPv6(),
		InterfaceFinder:          finder,
		InterfaceMonitor:         ifMonitor,
		Logger:                   log,
	}

	tunDev, err := tun.New(tunOpts)
	if err != nil {
		emitJSON(map[string]any{"type": "error", "code": "TUN_OPEN_FAILED", "message": err.Error()})
		os.Exit(1)
	}
	actualName, err := tunDev.Name()
	if err != nil || actualName == "" {
		actualName = tunName
	}
	tunOpts.Name = actualName

	handler := newGIDSplitHandler(finder, ifMonitor)
	stack, err := tun.NewStack("gvisor", tun.StackOptions{
		Context:         ctx,
		Tun:             tunDev,
		TunOptions:      tunOpts,
		UDPTimeout:      5 * time.Minute,
		Handler:         handler,
		Logger:          log,
		InterfaceFinder: finder,
	})
	if err != nil {
		_ = tunDev.Close()
		emitJSON(map[string]any{"type": "error", "code": "STACK_INIT_FAILED", "message": err.Error()})
		os.Exit(1)
	}

	if err := stack.Start(); err != nil {
		_ = stack.Close()
		_ = tunDev.Close()
		emitJSON(map[string]any{"type": "error", "code": "STACK_START_FAILED", "message": err.Error()})
		os.Exit(1)
	}

	if err := tunDev.Start(); err != nil {
		_ = stack.Close()
		_ = tunDev.Close()
		emitJSON(map[string]any{"type": "error", "code": "TUN_ROUTE_FAILED", "message": err.Error()})
		os.Exit(1)
	}

	// Watch kernel routing table changes while active: if another global TUN VPN
	// grabs public routes or overwrites our utun routes, emit route-conflict immediately
	// so the supervisor can fail-closed and terminate managed apps before IP leakage.
	var conflictMu sync.Mutex
	var conflictTimer *time.Timer
	var conflictEmitted bool
	var closing bool
	conflictElem := netMonitor.RegisterCallback(func() {
		conflictMu.Lock()
		defer conflictMu.Unlock()
		if closing || conflictEmitted || handler.activeGIDCount() == 0 {
			return
		}
		if conflictTimer != nil {
			conflictTimer.Reset(300 * time.Millisecond)
			return
		}
		conflictTimer = time.AfterFunc(300*time.Millisecond, func() {
			conflictMu.Lock()
			if closing || conflictEmitted || handler.activeGIDCount() == 0 {
				conflictMu.Unlock()
				return
			}
			conflictMu.Unlock()

			conflict := detectCompetingTunRoutes(actualName)
			if !conflict.Detected && !verifyOwnTunRoutesPresent(actualName) {
				conflict = tunRouteConflict{
					Detected:  true,
					Interface: actualName,
					Reason:    "routes-overwritten",
				}
			}
			if !conflict.Detected {
				return
			}
			conflictMu.Lock()
			if closing || conflictEmitted {
				conflictMu.Unlock()
				return
			}
			conflictEmitted = true
			conflictMu.Unlock()
			emitJSON(map[string]any{
				"type":        "route-conflict",
				"interface":   conflict.Interface,
				"destination": conflict.Destination,
				"reason":      conflict.Reason,
			})
		})
	})

	var closeOnce sync.Once
	shutdown := func() {
		closeOnce.Do(func() {
			conflictMu.Lock()
			closing = true
			if conflictTimer != nil {
				conflictTimer.Stop()
			}
			conflictMu.Unlock()
			netMonitor.UnregisterCallback(conflictElem)
			cancel()
			_ = stack.Close()
			_ = tunDev.Close()
		})
	}
	defer shutdown()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigCh
		shutdown()
		os.Exit(0)
	}()

	defaultIf := ""
	if iface := ifMonitor.DefaultInterface(); iface != nil {
		defaultIf = iface.Name
	}
	emitJSON(map[string]any{
		"type":      "ready",
		"utun":      actualName,
		"defaultIf": defaultIf,
	})

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			continue
		}
		var req requestMsg
		if err := json.Unmarshal(line, &req); err != nil {
			continue
		}
		switch req.Op {
		case "add-gid":
			if err := handler.addGID(req.GID, req.Route); err != nil {
				emitJSON(map[string]any{"type": "reply", "id": req.ID, "ok": false, "message": err.Error()})
			} else {
				emitJSON(map[string]any{"type": "reply", "id": req.ID, "ok": true, "result": map[string]any{"gid": req.GID}})
			}
		case "block-gid":
			if err := handler.blockGID(req.GID); err != nil {
				emitJSON(map[string]any{"type": "reply", "id": req.ID, "ok": false, "message": err.Error()})
			} else {
				emitJSON(map[string]any{"type": "reply", "id": req.ID, "ok": true, "result": map[string]any{"gid": req.GID}})
			}
		case "remove-gid":
			handler.removeGID(req.GID)
			emitJSON(map[string]any{"type": "reply", "id": req.ID, "ok": true, "result": map[string]any{"gid": req.GID}})
		case "set-direct-rules":
			var cfg directRulesConfig
			if req.DirectRules != nil {
				cfg = *req.DirectRules
			}
			if err := handler.setDirectRules(cfg); err != nil {
				emitJSON(map[string]any{"type": "reply", "id": req.ID, "ok": false, "message": err.Error()})
			} else {
				emitJSON(map[string]any{"type": "reply", "id": req.ID, "ok": true, "result": map[string]any{"ok": true}})
			}
		case "status":
			curIf := ""
			if iface := ifMonitor.DefaultInterface(); iface != nil {
				curIf = iface.Name
			}
			emitJSON(map[string]any{
				"type": "reply",
				"id":   req.ID,
				"ok":   true,
				"result": map[string]any{
					"utun":      actualName,
					"defaultIf": curIf,
					"active":    handler.activeGIDCount(),
				},
			})
		case "shutdown":
			shutdown()
			emitJSON(map[string]any{"type": "reply", "id": req.ID, "ok": true, "result": map[string]any{"ok": true}})
			return
		default:
			emitJSON(map[string]any{"type": "reply", "id": req.ID, "ok": false, "message": fmt.Sprintf("unknown op: %s", req.Op)})
		}
	}
}
