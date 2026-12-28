//go:build windows

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"testing"

	tun "github.com/sagernet/sing-tun"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/sys/windows"
)

var (
	unattributedSource      = testWinSocksaddr("198.18.0.1", 50123)
	unattributedDestination = testWinSocksaddr("203.0.113.9", 443)
)

func unattributedEntry(network string, pid uint32) pcbEntry {
	entry := pcbEntry{local: netip.MustParseAddrPort("198.18.0.1:50123"), pid: pid}
	if network == "tcp" {
		entry.remote = netip.MustParseAddrPort("203.0.113.9:443")
		entry.hasRemote = true
	}
	return entry
}

func newAttributionTestHandler(t *testing.T, query func(string) ([]pcbEntry, error)) *jobSplitHandler {
	t.Helper()
	handler := newJobSplitHandler(nil, nil)
	t.Cleanup(handler.close)
	handler.selfPID = 0
	handler.resolver.query = query
	handler.familyMarked = func(uint32) (bool, error) { return false, nil }
	return handler
}

// exitedPID returns the PID of a finished process whose handle stays open, so
// Windows cannot hand the PID to anything else during the test.
func exitedPID(t *testing.T) uint32 {
	t.Helper()
	proc := spawnAttachPIDTestProcess(t)
	handle, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, proc.pid)
	if err != nil {
		proc.cleanup()
		t.Fatalf("OpenProcess: %v", err)
	}
	t.Cleanup(func() { _ = windows.CloseHandle(handle) })
	proc.cleanup()
	if event, err := windows.WaitForSingleObject(handle, 5000); err != nil || event != windows.WAIT_OBJECT_0 {
		t.Fatalf("process did not exit: event=%d err=%v", event, err)
	}
	return proc.pid
}

func TestUnattributedFlowsAreDropped(t *testing.T) {
	exited := exitedPID(t)
	self := uint32(os.Getpid())
	cases := []struct {
		name  string
		query func(string) ([]pcbEntry, error)
		mark  func(uint32) (bool, error)
	}{
		{name: "socket table error", query: func(string) ([]pcbEntry, error) { return nil, errors.New("table unavailable") }},
		{name: "no owner", query: func(string) ([]pcbEntry, error) { return nil, nil }},
		{name: "ownerless row", query: func(n string) ([]pcbEntry, error) { return []pcbEntry{unattributedEntry(n, 0)}, nil }},
		{name: "owner exited", query: func(n string) ([]pcbEntry, error) { return []pcbEntry{unattributedEntry(n, exited)}, nil }},
		{
			name:  "marker unreadable",
			query: func(n string) ([]pcbEntry, error) { return []pcbEntry{unattributedEntry(n, self)}, nil },
			mark:  func(uint32) (bool, error) { return false, windows.ERROR_INVALID_HANDLE },
		},
	}
	for _, tc := range cases {
		for _, network := range []string{"tcp", "udp"} {
			t.Run(tc.name+"/"+network, func(t *testing.T) {
				handler := newAttributionTestHandler(t, tc.query)
				if tc.mark != nil {
					handler.familyMarked = tc.mark
				}
				if err := handler.PrepareConnection(network, unattributedSource, unattributedDestination); !errors.Is(err, tun.ErrDrop) {
					t.Fatalf("PrepareConnection = %v, want ErrDrop", err)
				}
				if len(handler.flows) != 0 {
					t.Fatal("a dropped flow must not leave a stored decision")
				}
			})
		}
	}
}

// The connection callback classifies again when no prepared decision exists;
// that path must not fall back to a direct dial either. A direct dial would
// surface the missing interface monitor instead of ErrDrop.
func TestUnattributedConnectionIsNotDialedDirectly(t *testing.T) {
	handler := newAttributionTestHandler(t, func(string) ([]pcbEntry, error) { return nil, nil })
	client, server := net.Pipe()
	defer client.Close()
	var got error
	handler.NewConnectionEx(context.Background(), server, unattributedSource, unattributedDestination, func(err error) { got = err })
	if !errors.Is(got, tun.ErrDrop) {
		t.Fatalf("NewConnectionEx closed with %v, want ErrDrop", got)
	}
	got = nil
	handler.NewPacketConnectionEx(context.Background(), closeOnlyPacketConn{}, unattributedSource, unattributedDestination, func(err error) { got = err })
	if !errors.Is(got, tun.ErrDrop) {
		t.Fatalf("NewPacketConnectionEx closed with %v, want ErrDrop", got)
	}
}

func TestTransientSocketTableErrorIsRetried(t *testing.T) {
	calls := 0
	handler := newAttributionTestHandler(t, func(n string) ([]pcbEntry, error) {
		calls++
		if calls == 1 {
			return nil, errors.New("transient")
		}
		return []pcbEntry{unattributedEntry(n, uint32(os.Getpid()))}, nil
	})
	if err := handler.PrepareConnection("tcp", unattributedSource, unattributedDestination); err != nil {
		t.Fatalf("PrepareConnection after retry: %v", err)
	}
}

func TestIdentifiedHostProcessStaysDirect(t *testing.T) {
	marks := map[string]func(uint32) (bool, error){
		"unmarked":               func(uint32) (bool, error) { return false, nil },
		"protected host process": func(uint32) (bool, error) { return false, windows.ERROR_ACCESS_DENIED },
	}
	for name, mark := range marks {
		for _, network := range []string{"tcp", "udp"} {
			t.Run(name+"/"+network, func(t *testing.T) {
				handler := newAttributionTestHandler(t, func(n string) ([]pcbEntry, error) {
					return []pcbEntry{unattributedEntry(n, uint32(os.Getpid()))}, nil
				})
				handler.familyMarked = mark
				if err := handler.PrepareConnection(network, unattributedSource, unattributedDestination); err != nil {
					t.Fatalf("PrepareConnection = %v, want direct", err)
				}
				dec, ok := handler.takeDecision(network, unattributedSource, unattributedDestination)
				if !ok || dec.managed || dec.blocked {
					t.Fatalf("decision = %+v ok=%v, want unmanaged", dec, ok)
				}
			})
		}
	}
}

func TestJobListMembershipWithoutOpeningProcess(t *testing.T) {
	proc := spawnAttachPIDTestProcess(t)
	defer proc.cleanup()
	job, err := createSessionJob()
	if err != nil {
		t.Fatalf("createSessionJob: %v", err)
	}
	manager := newWindowsJobManager()
	if err := manager.add("sess-list", job); err != nil {
		t.Fatalf("add: %v", err)
	}
	defer manager.terminate("sess-list")
	if id, managed, err := manager.sessionFromJobLists(proc.pid); err != nil || managed {
		t.Fatalf("before attach: id=%q managed=%v err=%v", id, managed, err)
	}
	if err := verifyAndAttachProcess(proc.pid, proc.creationTime, job); err != nil {
		t.Fatalf("attach: %v", err)
	}
	if id, managed, err := manager.sessionFromJobLists(proc.pid); err != nil || !managed || id != "sess-list" {
		t.Fatalf("after attach: id=%q managed=%v err=%v", id, managed, err)
	}
	// A process that joined a Job after being classified as unmanaged must not
	// keep its direct route.
	handler := newAttributionTestHandler(t, nil)
	handler.jobs = manager
	if !handler.isBlockedUnmanagedPID("tcp", proc.pid) {
		t.Fatal("a process now inside a managed Job must not be dialed directly")
	}
}

type closeOnlyPacketConn struct{ N.PacketConn }

func (closeOnlyPacketConn) Close() error { return nil }
