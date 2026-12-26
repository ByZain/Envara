//go:build darwin

package main

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	M "github.com/sagernet/sing/common/metadata"
)

func testFlowDecisionKey(network string, src, dst M.Socksaddr) flowKey {
	return flowKey{
		network: network,
		src:     normalizeAddrPort(src.AddrPort()),
		dst:     normalizeAddrPort(dst.AddrPort()),
	}
}

func testSocksaddr(ip string, port uint16) M.Socksaddr {
	return M.SocksaddrFromNetIP(netip.AddrPortFrom(netip.MustParseAddr(ip), port))
}

func newPipePair(t *testing.T) (net.Conn, net.Conn) {
	t.Helper()
	a, b := net.Pipe()
	t.Cleanup(func() {
		_ = a.Close()
		_ = b.Close()
	})
	return a, b
}

func TestStoreDecisionHardCapEvictsOldest(t *testing.T) {
	h := newGIDSplitHandler(nil, nil)
	src := testSocksaddr("10.0.0.1", 40000)
	base := time.Now().Add(-4 * time.Second)

	for i := 0; i < flowHardCap; i++ {
		dst := testSocksaddr("198.51.100.1", uint16(i+1))
		h.storeDecision("tcp", src, dst, flowDecision{
			createdAt: base.Add(time.Duration(i) * time.Millisecond),
			managed:   true,
		})
	}
	if got := len(h.flows); got != flowHardCap {
		t.Fatalf("precondition: got %d flows, want %d", got, flowHardCap)
	}

	newest := testSocksaddr("198.51.100.1", uint16(flowHardCap+1))
	h.storeDecision("tcp", src, newest, flowDecision{createdAt: time.Now(), managed: true})
	if got := len(h.flows); got > flowSoftCap+1 {
		t.Fatalf("flow map exceeded soft cap after eviction: got %d, want <= %d", got, flowSoftCap+1)
	}

	oldest := testFlowDecisionKey("tcp", src, testSocksaddr("198.51.100.1", 1))
	if _, ok := h.flows[oldest]; ok {
		t.Fatal("expected oldest flow decision to be evicted")
	}
	kept := testFlowDecisionKey("tcp", src, testSocksaddr("198.51.100.1", uint16(flowHardCap)))
	if _, ok := h.flows[kept]; !ok {
		t.Fatal("expected newest pre-existing flow decision to be retained")
	}
	if _, ok := h.flows[testFlowDecisionKey("tcp", src, newest)]; !ok {
		t.Fatal("expected newly stored flow decision to be present")
	}
}

func TestPruneFlowsRemovesExpired(t *testing.T) {
	h := newGIDSplitHandler(nil, nil)
	src := testSocksaddr("10.0.0.2", 40001)
	now := time.Now()
	expiredDst := testSocksaddr("198.51.100.2", 80)
	freshDst := testSocksaddr("198.51.100.2", 443)
	h.storeDecision("tcp", src, expiredDst, flowDecision{createdAt: now.Add(-20 * time.Second)})
	h.storeDecision("tcp", src, freshDst, flowDecision{createdAt: now.Add(-5 * time.Second)})

	h.pruneFlows(15 * time.Second)

	if _, ok := h.flows[testFlowDecisionKey("tcp", src, expiredDst)]; ok {
		t.Fatal("expected expired flow decision to be pruned")
	}
	if _, ok := h.flows[testFlowDecisionKey("tcp", src, freshDst)]; !ok {
		t.Fatal("expected fresh flow decision to be retained")
	}
	if got := len(h.flows); got != 1 {
		t.Fatalf("got %d flows after prune, want 1", got)
	}
}

func TestFlowPruneRunsLazilyWithoutJanitor(t *testing.T) {
	h := newGIDSplitHandler(nil, nil)
	src := testSocksaddr("10.0.0.3", 40002)
	oldDst := testSocksaddr("198.51.100.3", 80)
	otherDst := testSocksaddr("198.51.100.3", 443)

	h.storeDecision("tcp", src, oldDst, flowDecision{createdAt: time.Now().Add(-20 * time.Second)})
	h.flowMu.Lock()
	h.lastPrune = time.Now().Add(-flowPruneInterval - time.Second)
	h.flowMu.Unlock()

	if _, ok := h.takeDecision("tcp", src, otherDst); ok {
		t.Fatal("unexpected decision for unrelated flow")
	}
	if _, ok := h.flows[testFlowDecisionKey("tcp", src, oldDst)]; ok {
		t.Fatal("expected lazy periodic prune during takeDecision to remove expired flow")
	}
}

func TestSpliceTCPRelaysDataAndCancels(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	clientSide, clientPeer := newPipePair(t)
	upstreamSide, upstreamPeer := newPipePair(t)

	done := make(chan error, 1)
	go func() {
		done <- spliceTCP(ctx, clientSide, upstreamSide)
	}()

	_ = clientPeer.SetDeadline(time.Now().Add(5 * time.Second))
	_ = upstreamPeer.SetDeadline(time.Now().Add(5 * time.Second))

	writeErr := make(chan error, 1)
	go func() {
		_, err := clientPeer.Write([]byte("ping"))
		writeErr <- err
	}()
	payload := make([]byte, 4)
	if _, err := io.ReadFull(upstreamPeer, payload); err != nil {
		t.Fatalf("read upstream: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("write client: %v", err)
	}
	if string(payload) != "ping" {
		t.Fatalf("upstream payload = %q, want ping", payload)
	}

	go func() {
		_, err := upstreamPeer.Write([]byte("pong"))
		writeErr <- err
	}()
	if _, err := io.ReadFull(clientPeer, payload); err != nil {
		t.Fatalf("read client: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("write upstream: %v", err)
	}
	if string(payload) != "pong" {
		t.Fatalf("client payload = %q, want pong", payload)
	}

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("spliceTCP error = %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("spliceTCP did not return after context cancellation")
	}
}

func TestSpliceTCPIdleTimeout(t *testing.T) {
	clientSide, _ := newPipePair(t)
	upstreamSide, _ := newPipePair(t)

	done := make(chan error, 1)
	start := time.Now()
	go func() {
		done <- spliceTCPWithTimeouts(context.Background(), clientSide, upstreamSide, 150*time.Millisecond, 150*time.Millisecond)
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected idle timeout error, got nil")
		}
		var netErr net.Error
		if !errors.As(err, &netErr) || !netErr.Timeout() {
			t.Fatalf("expected timeout error, got %v", err)
		}
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("idle timeout took too long: %v", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("spliceTCP did not enforce idle timeout")
	}
}

func TestSpliceTCPHalfCloseDrainDeadline(t *testing.T) {
	clientSide, clientPeer := newPipePair(t)
	upstreamSide, upstreamPeer := newPipePair(t)

	done := make(chan error, 1)
	start := time.Now()
	go func() {
		done <- spliceTCPWithTimeouts(context.Background(), clientSide, upstreamSide, 5*time.Second, 150*time.Millisecond)
	}()

	// Half-close the client side (EOF into the splice) while the upstream peer
	// stays open and idle. The drain deadline must end the splice promptly.
	_ = clientPeer.Close()

	select {
	case <-done:
		if elapsed := time.Since(start); elapsed > 3*time.Second {
			t.Fatalf("half-close drain took too long: %v", elapsed)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("spliceTCP did not enforce half-close drain deadline")
	}
	_ = upstreamPeer.Close()
}
