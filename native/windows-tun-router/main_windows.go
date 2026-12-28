//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	"golang.org/x/sys/windows"
)

const defaultTunName = "EnvaraWinTun"

// pipeClientConnectTimeout bounds how long the daemon waits for an
// authenticated pipe client before tearing down its TUN adapter.
const pipeClientConnectTimeout = 20 * time.Second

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

type cliOptions struct {
	checkConflict  bool
	spawnSuspended bool
	daemon         bool
	pipeName       string
	tokenFile      string
	readyFile      string
	tunName        string
	allowedSID     string
	parentPID      uint32
	positional     []string
}

func parseCLI(args []string) (cliOptions, error) {
	var opts cliOptions
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "" {
			continue
		}
		if !strings.HasPrefix(arg, "--") {
			opts.positional = append(opts.positional, arg)
			continue
		}
		name, inlineValue, hasInline := strings.Cut(arg, "=")
		takeValue := func() (string, error) {
			if hasInline {
				return inlineValue, nil
			}
			if i+1 >= len(args) {
				return "", fmt.Errorf("missing value for %s", name)
			}
			i++
			return args[i], nil
		}
		switch name {
		case "--check-conflict":
			opts.checkConflict = true
		case "--spawn-suspended":
			opts.spawnSuspended = true
		case "--daemon":
			opts.daemon = true
		case "--pipe":
			value, err := takeValue()
			if err != nil {
				return opts, err
			}
			opts.pipeName = value
		case "--token-file":
			value, err := takeValue()
			if err != nil {
				return opts, err
			}
			opts.tokenFile = value
		case "--ready-file":
			value, err := takeValue()
			if err != nil {
				return opts, err
			}
			opts.readyFile = value
		case "--tun-name":
			value, err := takeValue()
			if err != nil {
				return opts, err
			}
			opts.tunName = value
		case "--allowed-sid":
			value, err := takeValue()
			if err != nil {
				return opts, err
			}
			opts.allowedSID = value
		case "--parent-pid":
			value, err := takeValue()
			if err != nil {
				return opts, err
			}
			parsed, err := strconv.ParseUint(strings.TrimSpace(value), 10, 32)
			if err != nil {
				return opts, fmt.Errorf("invalid --parent-pid: %w", err)
			}
			opts.parentPID = uint32(parsed)
		default:
			return opts, fmt.Errorf("unknown option: %s", name)
		}
	}
	return opts, nil
}

func writeJSONFileAtomic(path string, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	temp := path + ".tmp"
	if err := os.WriteFile(temp, data, 0o644); err != nil {
		return os.WriteFile(path, data, 0o644)
	}
	if err := os.Rename(temp, path); err != nil {
		_ = os.Remove(temp)
		return os.WriteFile(path, data, 0o644)
	}
	return nil
}

func emitDaemonError(readyFile, code, message string) {
	payload := spawnErrorMessage{Type: "error", Code: code, Message: message}
	if readyFile != "" {
		_ = writeJSONFileAtomic(readyFile, payload)
	}
	emitJSON(payload)
	fmt.Fprintln(os.Stderr, code+": "+message)
}

func loadAndDeleteTokenFile(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("read token file: %w", err)
	}
	_ = os.Remove(path)
	token, ok := normalizePipeToken(string(data))
	if !ok {
		return "", errors.New("token file must contain exactly 64 hex characters")
	}
	return token, nil
}

type daemonState struct {
	ctx       context.Context
	cancel    context.CancelFunc
	handler   *jobSplitHandler
	wfp       *wfpLoopbackFence
	ifMonitor tun.DefaultInterfaceMonitor
	pipe      *pipeServer
	dns       *splitDNSServer
	finder    control.InterfaceFinder
	log       logger.Logger

	preferredTunName string

	tunMu     sync.Mutex
	tun       tun.WinTun
	stack     tun.Stack
	tunCancel context.CancelFunc
	tunName   string

	conflictMu      sync.Mutex
	conflictTimer   *time.Timer
	conflictEmitted bool
	closing         bool

	onClosing         func()
	onSessionAttached func()
	isFamilyMarked    func(pid uint32) (bool, error)

	shutdownOnce sync.Once
	shutdownCh   chan struct{}
}

func (d *daemonState) shutdown() {
	d.shutdownOnce.Do(func() {
		if d.onClosing != nil {
			d.onClosing()
		}
		if d.handler != nil {
			d.handler.terminateAllSessions()
		}
		if d.wfp != nil {
			d.wfp.close()
		}
		if d.cancel != nil {
			d.cancel()
		}
		d.closeTun()
		if d.shutdownCh != nil {
			close(d.shutdownCh)
		}
	})
}

func (d *daemonState) stopConflictTimerLocked() {
	if d.conflictTimer != nil {
		d.conflictTimer.Stop()
		d.conflictTimer = nil
	}
}

func (d *daemonState) stopConflictTimer() {
	d.conflictMu.Lock()
	d.stopConflictTimerLocked()
	d.conflictMu.Unlock()
}

func (d *daemonState) resetConflictEmitted() {
	d.conflictMu.Lock()
	d.conflictEmitted = false
	d.conflictMu.Unlock()
}

func (d *daemonState) beginClosing() {
	d.conflictMu.Lock()
	d.closing = true
	d.stopConflictTimerLocked()
	d.conflictMu.Unlock()
}

func (d *daemonState) closeTunLocked() {
	if d.tunCancel != nil {
		d.tunCancel()
		d.tunCancel = nil
	}
	if d.stack != nil {
		_ = d.stack.Close()
		d.stack = nil
	}
	if d.tun != nil {
		_ = d.tun.Close()
		d.tun = nil
	}
	d.tunName = ""
	d.stopConflictTimer()
}

func (d *daemonState) closeTun() {
	d.tunMu.Lock()
	defer d.tunMu.Unlock()
	d.closeTunLocked()
}

func (d *daemonState) buildTunOptions(tunName string, log logger.Logger) tun.Options {
	return tun.Options{
		Name:                     tunName,
		Inet4Address:             []netip.Prefix{allocateFreeTunIPv4()},
		Inet6Address:             []netip.Prefix{netip.MustParsePrefix("fdfe:dcba:9876::1/126")},
		MTU:                      9000,
		AutoRoute:                true,
		Inet4RouteExcludeAddress: defaultExcludeIPv4(),
		Inet6RouteAddress:        []netip.Prefix{netip.MustParsePrefix("2000::/3")},
		Inet6RouteExcludeAddress: defaultExcludeIPv6(),
		EXP_DisableDNSHijack:     true,
		InterfaceFinder:          d.finder,
		InterfaceMonitor:         d.ifMonitor,
		Logger:                   log,
	}
}

func (d *daemonState) ensureTunStarted() (string, error) {
	d.tunMu.Lock()
	defer d.tunMu.Unlock()
	if d.tun != nil && d.stack != nil {
		return d.tunName, nil
	}
	if d.tun != nil || d.stack != nil {
		d.closeTunLocked()
	}
	if !tun.WithGVisor {
		return "", errors.New("gVisor support is not compiled into this binary; rebuild with -tags with_gvisor")
	}
	parentCtx := d.ctx
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	tunName := d.preferredTunName
	if tunName == "" {
		tunName = defaultTunName
	}
	tunCtx, tunCancel := context.WithCancel(parentCtx)
	log := d.log
	if log == nil {
		log = logger.NOP()
	}
	tunOpts := d.buildTunOptions(tunName, log)
	tunDev, err := tun.New(tunOpts)
	if err != nil {
		tunCancel()
		return "", fmt.Errorf("open tun: %w", err)
	}
	actualName, err := tunDev.Name()
	if err != nil || actualName == "" {
		actualName = tunName
	}
	tunOpts.Name = actualName
	stack, err := tun.NewStack("gvisor", tun.StackOptions{
		Context:         tunCtx,
		Tun:             tunDev,
		TunOptions:      tunOpts,
		UDPTimeout:      5 * time.Minute,
		Handler:         d.handler,
		Logger:          log,
		InterfaceFinder: d.finder,
	})
	if err != nil {
		_ = tunDev.Close()
		tunCancel()
		return "", fmt.Errorf("initialize gVisor stack: %w", err)
	}
	if err := stack.Start(); err != nil {
		_ = stack.Close()
		_ = tunDev.Close()
		tunCancel()
		return "", fmt.Errorf("start gVisor stack: %w", err)
	}
	if err := tunDev.Start(); err != nil {
		_ = stack.Close()
		_ = tunDev.Close()
		tunCancel()
		return "", fmt.Errorf("start tun: %w", err)
	}
	d.tun = tunDev
	d.stack = stack
	d.tunCancel = tunCancel
	d.tunName = actualName
	d.resetConflictEmitted()
	return actualName, nil
}

func (d *daemonState) stopTunIfIdle() {
	d.tunMu.Lock()
	defer d.tunMu.Unlock()
	if d.handler != nil && d.handler.activeSessionCount() > 0 {
		return
	}
	d.closeTunLocked()
}

func (d *daemonState) currentTunName() string {
	d.tunMu.Lock()
	defer d.tunMu.Unlock()
	return d.tunName
}

func (d *daemonState) dnsPipeName() string {
	if d.dns == nil {
		return ""
	}
	return d.dns.name
}

func (d *daemonState) scheduleConflictCheck() {
	if d.currentTunName() == "" || d.handler == nil || d.handler.activeSessionCount() == 0 {
		return
	}
	d.conflictMu.Lock()
	defer d.conflictMu.Unlock()
	if d.closing || d.conflictEmitted {
		return
	}
	if d.conflictTimer != nil {
		d.conflictTimer.Reset(300 * time.Millisecond)
		return
	}
	d.conflictTimer = time.AfterFunc(300*time.Millisecond, func() {
		d.conflictMu.Lock()
		skip := d.closing || d.conflictEmitted
		d.conflictMu.Unlock()
		if skip {
			return
		}
		d.runConflictCheck()
	})
}

func (d *daemonState) runConflictCheck() {
	tunName := d.currentTunName()
	if tunName == "" || d.handler == nil || d.handler.activeSessionCount() == 0 {
		return
	}
	conflict := detectCompetingTunRoutes(tunName)
	if !conflict.Detected && !verifyOwnTunRoutesPresent(tunName) {
		conflict = tunRouteConflict{
			Detected:  true,
			Interface: tunName,
			Reason:    "routes-overwritten",
		}
	}
	if !conflict.Detected {
		return
	}
	d.conflictMu.Lock()
	if d.closing || d.conflictEmitted {
		d.conflictMu.Unlock()
		return
	}
	d.conflictEmitted = true
	d.conflictMu.Unlock()
	sessionIDs, _ := d.handler.terminateAllSessionsWithIDs()
	for _, sessionID := range sessionIDs {
		if d.wfp != nil {
			d.wfp.removeSession(sessionID)
		}
	}
	if d.pipe != nil {
		d.pipe.broadcast(map[string]any{
			"type":        "route-conflict",
			"interface":   conflict.Interface,
			"destination": conflict.Destination,
			"reason":      conflict.Reason,
		})
	}
	d.stopTunIfIdle()
}

func (d *daemonState) currentDefaultIf() string {
	if d.ifMonitor == nil {
		return ""
	}
	if iface := d.ifMonitor.DefaultInterface(); iface != nil {
		return iface.Name
	}
	return ""
}

func (d *daemonState) isProcessFamilyMarked(pid uint32) (bool, error) {
	if d != nil && d.isFamilyMarked != nil {
		return d.isFamilyMarked(pid)
	}
	return processIsFamilyMarked(pid)
}

func (d *daemonState) attachSession(sessionID string, pid uint32, creationTime uint64, executablePath string, route socksRoute) (string, error) {
	if !validSessionID(sessionID) || pid == 0 || creationTime == 0 || !route.valid() {
		return "INVALID_REQUEST", errors.New("invalid session id, pid, creation time or route")
	}
	if d.handler.hasSession(sessionID) {
		return "SESSION_EXISTS", errors.New("session already exists")
	}
	if _, err := d.ensureTunStarted(); err != nil {
		return "TUN_OPEN_FAILED", err
	}
	job, err := createSessionJob()
	if err != nil {
		d.stopTunIfIdle()
		return "JOB_CREATE_FAILED", fmt.Errorf("create job object: %w", err)
	}
	if err := verifyAndAttachProcess(pid, creationTime, job); err != nil {
		_ = windows.CloseHandle(job)
		d.stopTunIfIdle()
		return "ATTACH_FAILED", err
	}
	marked, err := d.isProcessFamilyMarked(pid)
	if err != nil || !marked {
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.CloseHandle(job)
		d.stopTunIfIdle()
		if err != nil {
			return "FAMILY_MARK_MISSING", fmt.Errorf("process %d family marker unavailable: %w", pid, err)
		}
		return "FAMILY_MARK_MISSING", fmt.Errorf("process %d is missing the managed family marker", pid)
	}
	if strings.TrimSpace(executablePath) != "" && d.wfp != nil {
		if err := d.wfp.blockLoopbackForSession(sessionID, executablePath); err != nil {
			d.wfp.unblockSession(sessionID)
			_ = windows.TerminateJobObject(job, 1)
			_ = windows.CloseHandle(job)
			d.stopTunIfIdle()
			return "WFP_LOOPBACK_FENCE_FAILED", err
		}
	}
	if err := d.handler.addSession(sessionID, job, route); err != nil {
		if d.wfp != nil {
			d.wfp.unblockSession(sessionID)
		}
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.CloseHandle(job)
		d.stopTunIfIdle()
		return "SESSION_REGISTER_FAILED", err
	}
	return "", nil
}

func (d *daemonState) handlePipeRequest(conn *pipeConn, req pipeRequest) {
	switch req.Op {
	case "status":
		_ = conn.reply(req, true, map[string]any{
			"utun":      d.currentTunName(),
			"defaultIf": d.currentDefaultIf(),
			"active":    d.handler.activeSessionCount(),
			"sessions":  d.handler.sessionStatuses(),
		}, "", "")
	case "attach-session":
		code, err := d.attachSession(req.SessionID, req.PID, uint64(req.CreationTime), req.ExecutablePath, req.Route)
		if err != nil {
			_ = conn.reply(req, false, nil, code, err.Error())
			return
		}
		_ = conn.reply(req, true, map[string]any{
			"sessionId": req.SessionID,
			"pid":       req.PID,
			"attached":  true,
			"utun":      d.currentTunName(),
			"dnsPipe":   d.dnsPipeName(),
		}, "", "")
		if d.onSessionAttached != nil {
			d.onSessionAttached()
		}
	case "attach-pid":
		if !validSessionID(req.SessionID) || req.PID == 0 || req.CreationTime == 0 {
			_ = conn.reply(req, false, nil, "INVALID_REQUEST", "invalid session id, pid or creation time")
			return
		}
		marked, markErr := d.isProcessFamilyMarked(req.PID)
		if markErr != nil || !marked {
			message := fmt.Sprintf("process %d is missing the managed family marker", req.PID)
			if markErr != nil {
				message = fmt.Sprintf("process %d family marker unavailable: %v", req.PID, markErr)
			}
			_ = conn.reply(req, false, nil, "FAMILY_MARK_MISSING", message)
			return
		}
		if err := d.handler.attachPIDToSession(req.SessionID, req.PID, uint64(req.CreationTime)); err != nil {
			_ = conn.reply(req, false, nil, "ATTACH_FAILED", err.Error())
			return
		}
		_ = conn.reply(req, true, map[string]any{
			"ok":        true,
			"sessionId": req.SessionID,
			"pid":       req.PID,
			"attached":  true,
		}, "", "")
	case "block-session":
		if err := d.handler.blockSession(req.SessionID); err != nil {
			_ = conn.reply(req, false, nil, "SESSION_NOT_FOUND", err.Error())
			return
		}
		_ = conn.reply(req, true, map[string]any{"sessionId": req.SessionID, "blocked": true}, "", "")
	case "stop-session":
		cleaned := d.handler.stopSession(req.SessionID)
		if d.wfp != nil {
			d.wfp.unblockSession(req.SessionID)
		}
		d.stopTunIfIdle()
		_ = conn.reply(req, true, map[string]any{"sessionId": req.SessionID, "cleaned": cleaned, "ok": true}, "", "")
	case "set-direct-rules":
		if err := d.handler.direct.update(req.DirectRules); err != nil {
			_ = conn.reply(req, false, nil, "DIRECT_RULES_INVALID", err.Error())
			return
		}
		_ = conn.reply(req, true, map[string]any{"ok": true}, "", "")
	case "shutdown":
		_ = conn.reply(req, true, map[string]any{"ok": true}, "", "")
		go d.shutdown()
	default:
		_ = conn.reply(req, false, nil, "UNKNOWN_OP", "unknown op: "+req.Op)
	}
}

// userSIDFromProcessHandle derives the launching user's SID directly from the
// parent process token. This is tamper-proof, needs no extra subprocess, and
// lets the pipe DACL grant the exact non-elevated interactive user access even
// when the client omits --allowed-sid.
func userSIDFromProcessHandle(process windows.Handle) (string, error) {
	if process == 0 {
		return "", errors.New("missing process handle")
	}
	var token windows.Token
	if err := windows.OpenProcessToken(process, windows.TOKEN_QUERY, &token); err != nil {
		return "", fmt.Errorf("open parent process token: %w", err)
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("query parent token user: %w", err)
	}
	if user == nil || user.User.Sid == nil {
		return "", errors.New("parent process token has no user SID")
	}
	sid := normalizeSIDString(user.User.Sid.String())
	if sid == "" {
		return "", errors.New("parent process token user SID is invalid")
	}
	return sid, nil
}

func runDaemon(opts cliOptions) int {
	if !isProcessElevated() {
		emitDaemonError(opts.readyFile, "ADMIN_REQUIRED", "EnvaraWinTunRouter must run elevated as Administrator")
		return 126
	}
	if opts.pipeName == "" || opts.tokenFile == "" {
		emitDaemonError(opts.readyFile, "INVALID_ARGUMENTS", "--pipe and --token-file are required")
		return 2
	}
	token, err := loadAndDeleteTokenFile(opts.tokenFile)
	if err != nil {
		emitDaemonError(opts.readyFile, "TOKEN_FILE_INVALID", err.Error())
		return 1
	}

	allowedSID := normalizeSIDString(opts.allowedSID)
	var parentHandle windows.Handle
	if opts.parentPID != 0 {
		handle, err := windows.OpenProcess(windows.SYNCHRONIZE|windows.PROCESS_QUERY_LIMITED_INFORMATION, false, opts.parentPID)
		if err != nil {
			emitDaemonError(opts.readyFile, "PARENT_UNAVAILABLE", "unable to monitor parent process")
			return 1
		}
		if state, _ := windows.WaitForSingleObject(handle, 0); state == windows.WAIT_OBJECT_0 {
			_ = windows.CloseHandle(handle)
			emitDaemonError(opts.readyFile, "PARENT_UNAVAILABLE", "parent process already exited")
			return 1
		}
		parentHandle = handle
		defer windows.CloseHandle(parentHandle)
		if parentSID, err := userSIDFromProcessHandle(parentHandle); err == nil {
			// The parent process is the interactive client that will connect,
			// so its SID is authoritative over any caller-supplied value.
			allowedSID = parentSID
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	log := logger.NOP()
	finder := control.NewDefaultInterfaceFinder()
	if err := finder.Update(); err != nil {
		emitDaemonError(opts.readyFile, "INTERFACE_FINDER_FAILED", err.Error())
		return 1
	}

	netMonitor, err := tun.NewNetworkUpdateMonitor(log)
	if err != nil {
		emitDaemonError(opts.readyFile, "NET_MONITOR_FAILED", err.Error())
		return 1
	}
	ifMonitor, err := tun.NewDefaultInterfaceMonitor(netMonitor, log, tun.DefaultInterfaceMonitorOptions{
		InterfaceFinder: finder,
	})
	if err != nil {
		emitDaemonError(opts.readyFile, "IF_MONITOR_FAILED", err.Error())
		return 1
	}
	if err := netMonitor.Start(); err != nil {
		emitDaemonError(opts.readyFile, "NET_MONITOR_START_FAILED", err.Error())
		return 1
	}
	defer netMonitor.Close()
	if err := ifMonitor.Start(); err != nil {
		emitDaemonError(opts.readyFile, "IF_MONITOR_START_FAILED", err.Error())
		return 1
	}
	defer ifMonitor.Close()

	preferredTunName := opts.tunName
	if preferredTunName == "" {
		preferredTunName = defaultTunName
	}
	if !tun.WithGVisor {
		emitDaemonError(opts.readyFile, "GVISOR_UNAVAILABLE", "gVisor support is not compiled into this binary; rebuild with -tags with_gvisor")
		return 1
	}
	handler := newJobSplitHandler(finder, ifMonitor)
	wfpFence, err := newWFPLoopbackFence()
	if err != nil {
		emitDaemonError(opts.readyFile, "WFP_INIT_FAILED", err.Error())
		return 1
	}

	state := &daemonState{
		ctx:              ctx,
		cancel:           cancel,
		handler:          handler,
		wfp:              wfpFence,
		ifMonitor:        ifMonitor,
		finder:           finder,
		log:              log,
		preferredTunName: preferredTunName,
		shutdownCh:       make(chan struct{}),
	}

	// Watch kernel routing table changes while sessions are active: if another
	// global TUN VPN grabs public routes or overwrites our TUN routes, kill the
	// managed process families and notify every connected client immediately.
	state.onClosing = state.beginClosing
	state.onSessionAttached = state.scheduleConflictCheck
	conflictElem := netMonitor.RegisterCallback(state.scheduleConflictCheck)
	defer netMonitor.UnregisterCallback(conflictElem)
	if stopRouteWatch, watchErr := startRouteChangeWatcher(state.scheduleConflictCheck); watchErr == nil {
		defer stopRouteWatch()
	}

	pipe, err := newPipeServer(opts.pipeName, token, allowedSID, state.handlePipeRequest)
	if err != nil {
		emitDaemonError(opts.readyFile, "PIPE_INIT_FAILED", err.Error())
		state.shutdown()
		return 1
	}
	pipe.onLastClientDisconnected = func() { state.shutdown() }
	state.pipe = pipe
	dnsServer, err := newSplitDNSServer(opts.pipeName, token, allowedSID, handler)
	if err != nil {
		emitDaemonError(opts.readyFile, "DNS_PIPE_INIT_FAILED", err.Error())
		state.shutdown()
		return 1
	}
	state.dns = dnsServer
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- pipe.serve(ctx)
	}()
	dnsServeDone := make(chan error, 1)
	go func() {
		dnsServeDone <- dnsServer.serve(ctx)
	}()
	// Only tear the daemon down when no authenticated client ever connects
	// within the startup window. Once authenticated, it stays alive idle
	// without a Wintun adapter until shutdown, parent exit or disconnect.
	go func() {
		timer := time.NewTimer(pipeClientConnectTimeout)
		defer timer.Stop()
		select {
		case <-pipe.authenticated():
			return
		case <-timer.C:
			select {
			case <-pipe.authenticated():
				return
			default:
				state.shutdown()
			}
		case <-ctx.Done():
		}
	}()

	readyPayload := map[string]any{
		"type":      "ready",
		"utun":      "",
		"defaultIf": state.currentDefaultIf(),
		"dnsPipe":   dnsServer.name,
		"pid":       os.Getpid(),
	}
	if opts.readyFile != "" {
		if err := writeJSONFileAtomic(opts.readyFile, readyPayload); err != nil {
			emitDaemonError("", "READY_FILE_FAILED", err.Error())
			state.shutdown()
			return 1
		}
	}

	if parentHandle != 0 {
		go func() {
			_, _ = windows.WaitForSingleObject(parentHandle, windows.INFINITE)
			state.shutdown()
		}()
	}

	// Monitor attached Job Objects so Squirrel launcher stubs (e.g. Claude
	// Desktop's outer claude.exe exiting after spawning app-x.y.z\claude.exe)
	// stay alive until the entire Job process family reaches 0 active processes.
	go func() {
		ticker := time.NewTicker(500 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				for _, sid := range state.handler.jobs.emptySessions(1500 * time.Millisecond) {
					state.handler.stopSession(sid)
					if state.wfp != nil {
						state.wfp.unblockSession(sid)
					}
					if state.pipe != nil {
						state.pipe.broadcast(map[string]any{
							"type":      "session-ended",
							"sessionId": sid,
							"reason":    "job-empty",
						})
					}
					state.stopTunIfIdle()
				}
			}
		}
	}()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigCh)
	go func() {
		select {
		case <-sigCh:
			state.shutdown()
		case <-state.shutdownCh:
		}
	}()

	serveExited := false
	select {
	case <-state.shutdownCh:
	case err := <-serveDone:
		serveExited = true
		if err != nil {
			emitDaemonError(opts.readyFile, "PIPE_SERVER_FAILED", err.Error())
		}
		state.shutdown()
	case err := <-dnsServeDone:
		serveExited = true
		if err != nil {
			emitDaemonError(opts.readyFile, "DNS_PIPE_SERVER_FAILED", err.Error())
		}
		state.shutdown()
	}
	if !serveExited {
		select {
		case <-serveDone:
		case <-time.After(500 * time.Millisecond):
		}
		select {
		case <-dnsServeDone:
		case <-time.After(500 * time.Millisecond):
		}
	} else {
		// The remaining server observes ctx cancellation and exits; bound the wait.
		select {
		case <-serveDone:
		case <-dnsServeDone:
		case <-time.After(500 * time.Millisecond):
		}
	}
	return 0
}

func run(args []string) int {
	opts, err := parseCLI(args)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	switch {
	case opts.spawnSuspended:
		return runSpawnSuspended()
	case opts.checkConflict:
		ignoreIface := ""
		if len(opts.positional) > 0 {
			ignoreIface = opts.positional[0]
		}
		emitJSON(detectCompetingTunRoutes(ignoreIface))
		return 0
	case opts.daemon:
		return runDaemon(opts)
	default:
		fmt.Fprintln(os.Stderr, "usage: EnvaraWinTunRouter --check-conflict [ignoreIface] | --spawn-suspended | --daemon --pipe <name> --token-file <path> [--parent-pid <pid>] [--tun-name <name>] [--ready-file <path>]")
		return 2
	}
}

func main() {
	os.Exit(run(os.Args[1:]))
}
