//go:build windows

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unsafe"

	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/protocol/socks"
	"golang.org/x/sys/windows"
)

const (
	splitDNSCacheTTL       = 60 * time.Second
	splitDNSQueryTimeout   = 8 * time.Second
	splitDNSMaxJumps       = 16
	splitDNSHeaderLen      = 12
	splitDNSMaxNameLen     = 253
	splitDNSMaxLabelLen    = 63
	splitDNSMaxCachedHosts = 1024
	splitDNSTypeA          = 1
	splitDNSClassIN        = 1
	splitDNSFlagResponse   = 0x8000
	splitDNSFlagTruncated  = 0x0200
	splitDNSFlagRecursion  = 0x0100
	splitDNSRCodeMask      = 0x000F
)

var (
	errDNSSessionNotFound = errors.New("session not found")
	errDNSSessionBlocked  = errors.New("session blocked")
	errDNSInvalidHost     = errors.New("invalid host")

	splitDNSUpstreamServers = []string{"1.1.1.1:53", "8.8.8.8:53"}
)

type splitDNSRequest struct {
	Token     string `json:"token"`
	SessionID string `json:"sessionId"`
	Host      string `json:"host"`
}

type splitDNSReply struct {
	OK     bool     `json:"ok"`
	Action string   `json:"action"`
	IPs    []string `json:"ips,omitempty"`
	Code   string   `json:"code,omitempty"`
}

type splitDNSCacheKey struct {
	sessionID string
	host      string
}

type splitDNSCacheEntry struct {
	ips       []string
	expiresAt time.Time
}

type splitDNSDecision struct {
	host   string
	action string
	policy sessionPolicy
}

// splitDNSServer is a lightweight authenticated named-pipe endpoint that lets
// the privacy hook ask the daemon to either resolve a host locally through the
// host resolver (when direct rules apply) or through the session's SOCKS5
// proxy. It uses the same security descriptor as pipeServer so Medium-IL
// attached applications can connect while WFP blocks 127.0.0.0/8.
type splitDNSServer struct {
	name    string
	token   string
	sddl    string
	handler *jobSplitHandler
	resolve func(context.Context, socksRoute, string) ([]string, error)

	mu      sync.Mutex
	cache   map[splitDNSCacheKey]splitDNSCacheEntry
	pending windows.Handle
}

func newSplitDNSServer(pipeName, token, allowedSID string, handler *jobSplitHandler) (*splitDNSServer, error) {
	basePath := pipePathFromName(pipeName)
	if basePath == "" {
		return nil, errors.New("invalid pipe name")
	}
	normalized, ok := normalizePipeToken(token)
	if !ok {
		return nil, errors.New("invalid pipe token")
	}
	if handler == nil {
		return nil, errors.New("missing handler")
	}
	return &splitDNSServer{
		name:    basePath + "-dns",
		token:   normalized,
		sddl:    buildPipeSDDL(allowedSID),
		handler: handler,
		resolve: resolveDNSViaSOCKS,
		cache:   make(map[splitDNSCacheKey]splitDNSCacheEntry),
	}, nil
}

func (s *splitDNSServer) setPending(handle windows.Handle) {
	s.mu.Lock()
	s.pending = handle
	s.mu.Unlock()
}

func (s *splitDNSServer) takePending(handle windows.Handle) bool {
	s.mu.Lock()
	owned := s.pending == handle
	if owned {
		s.pending = 0
	}
	s.mu.Unlock()
	return owned
}

func (s *splitDNSServer) closePending() {
	s.mu.Lock()
	handle := s.pending
	s.pending = 0
	s.mu.Unlock()
	if handle != 0 {
		_ = windows.CloseHandle(handle)
	}
}

func (s *splitDNSServer) serve(ctx context.Context) error {
	descriptor, err := windows.SecurityDescriptorFromString(s.sddl)
	if err != nil {
		return err
	}
	attributes := windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: descriptor,
	}
	namePtr, err := windows.UTF16PtrFromString(s.name)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		s.closePending()
	}()
	first := true
	slots := make(chan struct{}, pipeMaxInstances)
	for {
		if ctx.Err() != nil {
			return nil
		}
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			return nil
		}
		flags := uint32(windows.PIPE_ACCESS_DUPLEX)
		if first {
			flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
		}
		handle, err := windows.CreateNamedPipe(namePtr, flags,
			windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
			pipeMaxInstances, pipeBufferSize, pipeBufferSize, 0, &attributes)
		if err != nil {
			<-slots
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		first = false
		s.setPending(handle)
		err = windows.ConnectNamedPipe(handle, nil)
		if !s.takePending(handle) {
			<-slots
			return nil
		}
		if err != nil && err != windows.ERROR_PIPE_CONNECTED {
			_ = windows.CloseHandle(handle)
			<-slots
			if ctx.Err() != nil {
				return nil
			}
			continue
		}
		go func(h windows.Handle) {
			defer func() { <-slots }()
			s.handleConn(ctx, h)
		}(handle)
	}
}

func (s *splitDNSServer) handleConn(ctx context.Context, handle windows.Handle) {
	file := os.NewFile(uintptr(handle), "envara-wintun-dns-pipe")
	if file == nil {
		_ = windows.CloseHandle(handle)
		return
	}
	conn := &pipeConn{file: file}
	defer func() { _ = file.Close() }()

	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 64*1024), pipeMaxLineSize)
	for scanner.Scan() {
		if ctx.Err() != nil {
			return
		}
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		var req splitDNSRequest
		if err := json.Unmarshal(line, &req); err != nil {
			_ = conn.send(splitDNSReply{OK: false, Action: "error", Code: "INVALID_REQUEST"})
			continue
		}
		if !pipeTokenValid(req.Token, s.token) {
			_ = conn.send(splitDNSReply{OK: false, Action: "error", Code: "UNAUTHORIZED"})
			return
		}
		_ = conn.send(s.process(ctx, req))
	}
}

func (s *splitDNSServer) process(ctx context.Context, req splitDNSRequest) splitDNSReply {
	decision, err := s.decideRoute(req.SessionID, req.Host)
	if err != nil {
		code := "DNS_RESOLVE_FAILED"
		switch {
		case errors.Is(err, errDNSSessionNotFound):
			code = "SESSION_NOT_FOUND"
		case errors.Is(err, errDNSSessionBlocked):
			code = "SESSION_BLOCKED"
		case errors.Is(err, errDNSInvalidHost):
			code = "INVALID_HOST"
		}
		return splitDNSReply{OK: false, Action: "error", Code: code}
	}
	if decision.action == "local" {
		return splitDNSReply{OK: true, Action: "local"}
	}
	ips, err := s.resolveHost(ctx, req.SessionID, decision.host, decision.policy.route)
	if err != nil || len(ips) == 0 {
		return splitDNSReply{OK: false, Action: "error", Code: "DNS_RESOLVE_FAILED"}
	}
	return splitDNSReply{OK: true, Action: "resolved", IPs: ips}
}

func (s *splitDNSServer) decideRoute(sessionID, host string) (splitDNSDecision, error) {
	policy, ok := s.handler.matchPolicy(sessionID)
	if !ok {
		return splitDNSDecision{}, errDNSSessionNotFound
	}
	if policy.blocked {
		return splitDNSDecision{}, errDNSSessionBlocked
	}
	normalized, err := normalizeDNSHost(host)
	if err != nil {
		return splitDNSDecision{}, err
	}
	if s.handler.direct != nil && !s.handler.direct.isStrictProxy() && s.handler.direct.matchHost(normalized) {
		return splitDNSDecision{host: normalized, action: "local", policy: policy}, nil
	}
	return splitDNSDecision{host: normalized, action: "proxy", policy: policy}, nil
}

func (s *splitDNSServer) resolveHost(ctx context.Context, sessionID, host string, route socksRoute) ([]string, error) {
	key := splitDNSCacheKey{sessionID: sessionID, host: host}
	now := time.Now()
	s.mu.Lock()
	if entry, ok := s.cache[key]; ok {
		if now.Before(entry.expiresAt) {
			ips := append([]string(nil), entry.ips...)
			s.mu.Unlock()
			return ips, nil
		}
		delete(s.cache, key)
	}
	s.mu.Unlock()

	resolve := s.resolve
	if resolve == nil {
		resolve = resolveDNSViaSOCKS
	}
	ips, err := resolve(ctx, route, host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, errors.New("dns resolution returned no addresses")
	}

	s.mu.Lock()
	if s.cache == nil {
		s.cache = make(map[splitDNSCacheKey]splitDNSCacheEntry)
	}
	if len(s.cache) >= splitDNSMaxCachedHosts {
		now = time.Now()
		for cachedKey, cached := range s.cache {
			if !now.Before(cached.expiresAt) {
				delete(s.cache, cachedKey)
			}
		}
		if len(s.cache) >= splitDNSMaxCachedHosts*2 {
			s.cache = make(map[splitDNSCacheKey]splitDNSCacheEntry)
		}
	}
	s.cache[key] = splitDNSCacheEntry{
		ips:       append([]string(nil), ips...),
		expiresAt: time.Now().Add(splitDNSCacheTTL),
	}
	s.mu.Unlock()
	return ips, nil
}

func resolveDNSViaSOCKS(ctx context.Context, route socksRoute, host string) ([]string, error) {
	var lastErr error
	for _, upstream := range splitDNSUpstreamServers {
		if ctx.Err() != nil {
			if lastErr == nil {
				lastErr = ctx.Err()
			}
			break
		}
		ips, err := queryDNSOverSOCKS(ctx, route, host, upstream)
		if err == nil && len(ips) > 0 {
			return ips, nil
		}
		if err == nil {
			err = errors.New("dns response contained no A records")
		}
		lastErr = fmt.Errorf("%s: %w", upstream, err)
	}
	if lastErr == nil {
		lastErr = errors.New("dns resolution failed")
	}
	return nil, lastErr
}

func queryDNSOverSOCKS(ctx context.Context, route socksRoute, host, upstream string) ([]string, error) {
	queryCtx, cancel := context.WithTimeout(ctx, splitDNSQueryTimeout)
	defer cancel()

	upstreamHost, upstreamPortText, err := net.SplitHostPort(upstream)
	if err != nil {
		return nil, fmt.Errorf("invalid dns upstream %q: %w", upstream, err)
	}
	upstreamPort, err := strconv.ParseUint(upstreamPortText, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("invalid dns upstream port %q: %w", upstreamPortText, err)
	}

	socksAddr := M.ParseSocksaddrHostPort(route.Host, route.Port)
	dialer := &net.Dialer{Timeout: splitDNSQueryTimeout, KeepAlive: 30 * time.Second}
	client := socks.NewClient(&stdDialer{dialer: dialer}, socksAddr, socks.Version5, route.Username, route.Password)
	target := M.ParseSocksaddrHostPort(upstreamHost, uint16(upstreamPort))
	type dialResult struct {
		conn net.Conn
		err  error
	}
	dialCh := make(chan dialResult, 1)
	go func() {
		conn, dialErr := client.DialContext(queryCtx, "tcp", target)
		dialCh <- dialResult{conn: conn, err: dialErr}
	}()
	var upstreamConn net.Conn
	select {
	case result := <-dialCh:
		if result.err != nil {
			return nil, fmt.Errorf("dial dns upstream %s: %w", upstream, result.err)
		}
		upstreamConn = result.conn
	case <-queryCtx.Done():
		// The SOCKS5 handshake does not observe the context; reclaim any late
		// connection so the 8-second bound still covers a stalled handshake.
		go func() {
			if result := <-dialCh; result.conn != nil {
				_ = result.conn.Close()
			}
		}()
		return nil, fmt.Errorf("dial dns upstream %s: %w", upstream, queryCtx.Err())
	}
	defer upstreamConn.Close()
	if deadline, ok := queryCtx.Deadline(); ok {
		_ = upstreamConn.SetDeadline(deadline)
	}

	id := randomDNSID()
	query, err := encodeDNSQuery(host, id)
	if err != nil {
		return nil, err
	}
	if err := writeFull(upstreamConn, frameDNSQuery(query)); err != nil {
		return nil, fmt.Errorf("write dns query: %w", err)
	}

	var lengthPrefix [2]byte
	if _, err := io.ReadFull(upstreamConn, lengthPrefix[:]); err != nil {
		return nil, fmt.Errorf("read dns response length: %w", err)
	}
	responseLen := int(binary.BigEndian.Uint16(lengthPrefix[:]))
	if responseLen < splitDNSHeaderLen {
		return nil, fmt.Errorf("dns response too short: %d", responseLen)
	}
	response := make([]byte, responseLen)
	if _, err := io.ReadFull(upstreamConn, response); err != nil {
		return nil, fmt.Errorf("read dns response: %w", err)
	}
	return parseDNSARecords(response, id)
}

func writeFull(conn net.Conn, data []byte) error {
	for len(data) > 0 {
		written, err := conn.Write(data)
		if err != nil {
			return err
		}
		if written == 0 {
			return io.ErrUnexpectedEOF
		}
		data = data[written:]
	}
	return nil
}

func randomDNSID() uint16 {
	var buf [2]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return uint16(time.Now().UnixNano())
	}
	return binary.BigEndian.Uint16(buf[:])
}

func normalizeDNSHost(raw string) (string, error) {
	host := strings.ToLower(strings.TrimSpace(raw))
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > splitDNSMaxNameLen {
		return "", errDNSInvalidHost
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return "", errDNSInvalidHost
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > splitDNSMaxLabelLen {
			return "", errDNSInvalidHost
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", errDNSInvalidHost
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
				continue
			}
			return "", errDNSInvalidHost
		}
	}
	return host, nil
}

func encodeDNSQuery(host string, id uint16) ([]byte, error) {
	normalized, err := normalizeDNSHost(host)
	if err != nil {
		return nil, err
	}
	name, err := encodeDNSName(normalized)
	if err != nil {
		return nil, err
	}
	msg := make([]byte, splitDNSHeaderLen, splitDNSHeaderLen+len(name)+4)
	binary.BigEndian.PutUint16(msg[0:2], id)
	binary.BigEndian.PutUint16(msg[2:4], splitDNSFlagRecursion)
	binary.BigEndian.PutUint16(msg[4:6], 1)
	msg = append(msg, name...)
	var question [4]byte
	binary.BigEndian.PutUint16(question[0:2], splitDNSTypeA)
	binary.BigEndian.PutUint16(question[2:4], splitDNSClassIN)
	msg = append(msg, question[:]...)
	return msg, nil
}

func encodeDNSName(host string) ([]byte, error) {
	if host == "" {
		return nil, errDNSInvalidHost
	}
	name := make([]byte, 0, len(host)+2)
	for _, label := range strings.Split(host, ".") {
		if len(label) == 0 || len(label) > splitDNSMaxLabelLen {
			return nil, errDNSInvalidHost
		}
		name = append(name, byte(len(label)))
		name = append(name, label...)
	}
	name = append(name, 0)
	if len(name) > 255 {
		return nil, errDNSInvalidHost
	}
	return name, nil
}

func frameDNSQuery(msg []byte) []byte {
	framed := make([]byte, 2+len(msg))
	binary.BigEndian.PutUint16(framed[0:2], uint16(len(msg)))
	copy(framed[2:], msg)
	return framed
}

func parseDNSName(msg []byte, start int) (string, int, error) {
	if start < 0 || start >= len(msg) {
		return "", 0, errors.New("dns name offset out of range")
	}
	labels := make([]string, 0, 4)
	offset := start
	nextOffset := -1
	jumps := 0
	totalLen := 0
	visited := make(map[int]struct{}, 4)
	for {
		if offset < 0 || offset >= len(msg) {
			return "", 0, errors.New("dns name offset out of range")
		}
		if _, seen := visited[offset]; seen {
			return "", 0, errors.New("dns name compression loop")
		}
		visited[offset] = struct{}{}
		length := msg[offset]
		switch length & 0xC0 {
		case 0x00:
			if length == 0 {
				if nextOffset < 0 {
					nextOffset = offset + 1
				}
				return strings.Join(labels, "."), nextOffset, nil
			}
			labelStart := offset + 1
			labelEnd := labelStart + int(length)
			if labelEnd > len(msg) {
				return "", 0, errors.New("dns label out of range")
			}
			totalLen += int(length) + 1
			if totalLen > 255 {
				return "", 0, errors.New("dns name too long")
			}
			labels = append(labels, string(msg[labelStart:labelEnd]))
			offset = labelEnd
		case 0xC0:
			if offset+2 > len(msg) {
				return "", 0, errors.New("dns compression pointer out of range")
			}
			pointer := int(binary.BigEndian.Uint16(msg[offset:offset+2]) & 0x3FFF)
			if nextOffset < 0 {
				nextOffset = offset + 2
			}
			jumps++
			if jumps > splitDNSMaxJumps {
				return "", 0, errors.New("dns compression pointer limit exceeded")
			}
			if pointer >= len(msg) {
				return "", 0, errors.New("dns compression pointer out of range")
			}
			offset = pointer
		default:
			return "", 0, errors.New("unsupported dns label type")
		}
	}
}

func parseDNSARecords(msg []byte, expectedID uint16) ([]string, error) {
	if len(msg) < splitDNSHeaderLen {
		return nil, errors.New("dns response is shorter than header")
	}
	id := binary.BigEndian.Uint16(msg[0:2])
	if id != expectedID {
		return nil, fmt.Errorf("dns response id %d does not match query id %d", id, expectedID)
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&splitDNSFlagResponse == 0 {
		return nil, errors.New("dns message is not a response")
	}
	if flags&splitDNSFlagTruncated != 0 {
		return nil, errors.New("dns response was truncated")
	}
	if rcode := flags & splitDNSRCodeMask; rcode != 0 {
		return nil, fmt.Errorf("dns response rcode %d", rcode)
	}
	qdcount := int(binary.BigEndian.Uint16(msg[4:6]))
	ancount := int(binary.BigEndian.Uint16(msg[6:8]))
	offset := splitDNSHeaderLen
	for i := 0; i < qdcount; i++ {
		_, next, err := parseDNSName(msg, offset)
		if err != nil {
			return nil, err
		}
		offset = next
		if offset+4 > len(msg) {
			return nil, errors.New("dns question is truncated")
		}
		offset += 4
	}
	capacity := ancount
	if capacity > 16 {
		capacity = 16
	}
	ips := make([]string, 0, capacity)
	for i := 0; i < ancount; i++ {
		_, next, err := parseDNSName(msg, offset)
		if err != nil {
			return nil, err
		}
		offset = next
		if offset+10 > len(msg) {
			return nil, errors.New("dns answer header is truncated")
		}
		rrType := binary.BigEndian.Uint16(msg[offset : offset+2])
		rrClass := binary.BigEndian.Uint16(msg[offset+2 : offset+4])
		rdLength := int(binary.BigEndian.Uint16(msg[offset+8 : offset+10]))
		offset += 10
		if offset+rdLength > len(msg) {
			return nil, errors.New("dns answer rdata is truncated")
		}
		if rrType == splitDNSTypeA && rrClass == splitDNSClassIN && rdLength == 4 {
			ips = append(ips, netip.AddrFrom4([4]byte{msg[offset], msg[offset+1], msg[offset+2], msg[offset+3]}).String())
		}
		offset += rdLength
	}
	if len(ips) == 0 {
		return nil, errors.New("dns response contained no A records")
	}
	return ips, nil
}
