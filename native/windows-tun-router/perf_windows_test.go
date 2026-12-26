//go:build windows

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

func testWinSocksaddr(ip string, port uint16) M.Socksaddr {
	return M.SocksaddrFromNetIP(netip.AddrPortFrom(netip.MustParseAddr(ip), port))
}

func TestStoreDecisionHardCapUnderBurst(t *testing.T) {
	h := newJobSplitHandler(nil, nil)
	defer h.close()

	src := testWinSocksaddr("10.0.0.1", 40000)
	base := time.Now().Add(-3 * time.Second)

	for i := 0; i < 6000; i++ {
		dst := testWinSocksaddr("198.51.100.1", uint16((i%60000)+1))
		h.storeDecision("tcp", src, dst, flowDecision{
			createdAt: base.Add(time.Duration(i) * time.Microsecond),
			managed:   true,
		})
	}

	h.flowMu.Lock()
	count := len(h.flows)
	h.flowMu.Unlock()
	if count > flowHighWaterMark {
		t.Fatalf("flows exceeded hard cap: got %d, want <= %d", count, flowHighWaterMark)
	}
	if count == 0 {
		t.Fatal("expected recent flow decisions to remain cached")
	}
}

func TestPruneFlowsRemovesExpiredEntries(t *testing.T) {
	h := newJobSplitHandler(nil, nil)
	defer h.close()

	src := testWinSocksaddr("10.0.0.2", 40001)
	oldDst := testWinSocksaddr("198.51.100.2", 80)
	freshDst := testWinSocksaddr("198.51.100.2", 443)
	now := time.Now()

	h.storeDecision("tcp", src, oldDst, flowDecision{createdAt: now.Add(-20 * time.Second)})
	h.storeDecision("tcp", src, freshDst, flowDecision{createdAt: now.Add(-2 * time.Second)})

	h.pruneFlows(15 * time.Second)

	if _, ok := h.takeDecision("tcp", src, oldDst); ok {
		t.Fatal("expected expired flow decision to be pruned")
	}
	if _, ok := h.takeDecision("tcp", src, freshDst); !ok {
		t.Fatal("expected fresh flow decision to remain")
	}
}

func TestSpliceTCPIdleTimeoutAndContextCancel(t *testing.T) {
	t.Run("idle timeout terminates cleanly", func(t *testing.T) {
		a1, a2 := net.Pipe()
		b1, b2 := net.Pipe()
		defer a1.Close()
		defer a2.Close()
		defer b1.Close()
		defer b2.Close()

		done := make(chan error, 1)
		go func() {
			done <- spliceTCPWithTimeouts(context.Background(), a1, b1, 80*time.Millisecond, 50*time.Millisecond)
		}()

		select {
		case err := <-done:
			if err == nil {
				t.Fatal("expected timeout error from idle spliceTCP")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("spliceTCP hung past idle timeout")
		}
	})

	t.Run("context cancel terminates cleanly", func(t *testing.T) {
		a1, a2 := net.Pipe()
		b1, b2 := net.Pipe()
		defer a1.Close()
		defer a2.Close()
		defer b1.Close()
		defer b2.Close()

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- spliceTCPWithTimeouts(ctx, a1, b1, 10*time.Second, 50*time.Millisecond)
		}()

		time.Sleep(40 * time.Millisecond)
		cancel()

		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("expected context.Canceled, got %v", err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("spliceTCP hung after context cancel")
		}
	})
}
