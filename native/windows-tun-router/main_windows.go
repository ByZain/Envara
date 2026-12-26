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
	tun       tun.WinTun
	stack     tun.Stack
	handler   *jobSplitHandler
	wfp       *wfpLoopbackFence
	ifMonitor tun.DefaultInterfaceMonitor
	pipe      *pipeServer
	tunName   string

	onClosing         func()
	onSessionAttached func()

	shutdownOnce sync.Once
	shutdownCh   chan struct{}
}

func (d *daemonState) shutdown() {
	d.shutdownOnce.Do(func() {
		if d.onClosing != nil {
			d.onClosing()
		}
		d.handler.terminateAllSessions()
		if d.wfp != nil {
			d.wfp.close()
		}
		d.cancel()
		if d.stack != nil {
			_ = d.stack.Close()
		}
		if d.tun != nil {
			_ = d.tun.Close()
		}
		close(d.shutdownCh)
	})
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

func (d *daemonState) attachSession(sessionID string, pid uint32, creationTime uint64, executablePath string, route socksRoute) (string, error) {
	if !validSessionID(sessionID) || pid == 0 || creationTime == 0 || !route.valid() {
		return "INVALID_REQUEST", errors.New("invalid session id, pid, creation time or route")
	}
	if d.handler.hasSession(sessionID) {
		return "SESSION_EXISTS", errors.New("session already exists")
	}
	job, err := createSessionJob()
	if err != nil {
		return "JOB_CREATE_FAILED", fmt.Errorf("create job object: %w", err)
	}
	if err := verifyAndAttachProcess(pid, creationTime, job); err != nil {
		_ = windows.CloseHandle(job)
		return "ATTACH_FAILED", err
	}
	if strings.TrimSpace(executablePath) != "" && d.wfp != nil {
		if err := d.wfp.blockLoopbackForSession(sessionID, executablePath); err != nil {
			_ = windows.TerminateJobObject(job, 1)
			_ = windows.CloseHandle(job)
			return "WFP_LOOPBACK_FENCE_FAILED", err
		}
	}
	if err := d.handler.addSession(sessionID, job, route); err != nil {
		if d.wfp != nil {
			d.wfp.unblockSession(sessionID)
		}
		_ = windows.TerminateJobObject(job, 1)
		_ = windows.CloseHandle(job)
		return "SESSION_REGISTER_FAILED", err
	}
	return "", nil
}

func (d *daemonState) handlePipeRequest(conn *pipeConn, req pipeRequest) {
	switch req.Op {
	case "status":
		_ = conn.reply(req, true, map[string]any{
			"utun":      d.tunName,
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
		}, "", "")
		if d.onSessionAttached != nil {
			d.onSessionAttached()
		}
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

	tunName := opts.tunName
	if tunName == "" {
		tunName = defaultTunName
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
		EXP_DisableDNSHijack:     true,
		InterfaceFinder:          finder,
		InterfaceMonitor:         ifMonitor,
		Logger:                   log,
	}

	tunDev, err := tun.New(tunOpts)
	if err != nil {
		emitDaemonError(opts.readyFile, "TUN_OPEN_FAILED", err.Error())
		return 1
	}
	actualName, err := tunDev.Name()
	if err != nil || actualName == "" {
		actualName = tunName
	}
	tunOpts.Name = actualName

	handler := newJobSplitHandler(finder, ifMonitor)

	if !tun.WithGVisor {
		_ = tunDev.Close()
		emitDaemonError(opts.readyFile, "GVISOR_UNAVAILABLE", "gVisor support is not compiled into this binary; rebuild with -tags with_gvisor")
		return 1
	}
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
		emitDaemonError(opts.readyFile, "STACK_INIT_FAILED", err.Error())
		return 1
	}
	if err := stack.Start(); err != nil {
		_ = stack.Close()
		_ = tunDev.Close()
		emitDaemonError(opts.readyFile, "STACK_START_FAILED", err.Error())
		return 1
	}
	if err := tunDev.Start(); err != nil {
		_ = stack.Close()
		_ = tunDev.Close()
		emitDaemonError(opts.readyFile, "TUN_ROUTE_FAILED", err.Error())
		return 1
	}

	wfpFence, err := newWFPLoopbackFence()
	if err != nil {
		_ = stack.Close()
		_ = tunDev.Close()
		emitDaemonError(opts.readyFile, "WFP_INIT_FAILED", err.Error())
		return 1
	}

	state := &daemonState{
		ctx:        ctx,
		cancel:     cancel,
		tun:        tunDev,
		stack:      stack,
		handler:    handler,
		wfp:        wfpFence,
		ifMonitor:  ifMonitor,
		tunName:    actualName,
		shutdownCh: make(chan struct{}),
	}

	// Watch kernel routing table changes while sessions are active: if another
	// global TUN VPN grabs public routes or overwrites our TUN routes, kill the
	// managed process families and notify every connected client immediately.
	var conflictMu sync.Mutex
	var conflictTimer *time.Timer
	var conflictEmitted bool
	var closing bool
	runConflictCheck := func() {
		conflict := detectCompetingTunRoutes(state.tunName)
		if !conflict.Detected && !verifyOwnTunRoutesPresent(state.tunName) {
			conflict = tunRouteConflict{
				Detected:  true,
				Interface: state.tunName,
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
		state.handler.terminateAllSessions()
		if state.pipe != nil {
			state.pipe.broadcast(map[string]any{
				"type":        "route-conflict",
				"interface":   conflict.Interface,
				"destination": conflict.Destination,
				"reason":      conflict.Reason,
			})
		}
	}
	scheduleConflictCheck := func() {
		conflictMu.Lock()
		defer conflictMu.Unlock()
		if closing || conflictEmitted || state.handler.activeSessionCount() == 0 {
			return
		}
		if conflictTimer != nil {
			conflictTimer.Reset(300 * time.Millisecond)
			return
		}
		conflictTimer = time.AfterFunc(300*time.Millisecond, func() {
			conflictMu.Lock()
			skip := closing || conflictEmitted || state.handler.activeSessionCount() == 0
			conflictMu.Unlock()
			if skip {
				return
			}
			runConflictCheck()
		})
	}
	state.onClosing = func() {
		conflictMu.Lock()
		closing = true
		if conflictTimer != nil {
			conflictTimer.Stop()
		}
		conflictMu.Unlock()
	}
	state.onSessionAttached = scheduleConflictCheck
	conflictElem := netMonitor.RegisterCallback(scheduleConflictCheck)
	defer netMonitor.UnregisterCallback(conflictElem)
	if stopRouteWatch, watchErr := startRouteChangeWatcher(scheduleConflictCheck); watchErr == nil {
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
	serveDone := make(chan error, 1)
	go func() {
		serveDone <- pipe.serve(ctx)
	}()
	// Never leave EnvaraWinTun behind when the launching client fails to
	// authenticate: if no valid-token client connects shortly after the pipe
	// starts listening, tear the whole daemon down.
	go func() {
		timer := time.NewTimer(pipeClientConnectTimeout)
		defer timer.Stop()
		select {
		case <-pipe.authenticated():
		case <-timer.C:
			state.shutdown()
		case <-ctx.Done():
		}
	}()

	readyPayload := map[string]any{
		"type":      "ready",
		"utun":      state.tunName,
		"defaultIf": state.currentDefaultIf(),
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
	}
	if !serveExited {
		select {
		case <-serveDone:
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
