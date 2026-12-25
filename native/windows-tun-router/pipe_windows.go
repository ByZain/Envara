//go:build windows

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"os"
	"strconv"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	pipeBufferSize   = 64 * 1024
	pipeMaxInstances = 16
	pipeMaxLineSize  = 1024 * 1024
)

// flexUint64 carries 64-bit FILETIME values as JSON strings (JavaScript cannot
// represent them exactly as numbers) while still accepting numeric input.
type flexUint64 uint64

func (v *flexUint64) UnmarshalJSON(data []byte) error {
	text := strings.TrimSpace(string(data))
	if text == "" || text == "null" {
		*v = 0
		return nil
	}
	if strings.HasPrefix(text, `"`) {
		unquoted, err := strconv.Unquote(text)
		if err != nil {
			return err
		}
		text = strings.TrimSpace(unquoted)
	}
	n, err := strconv.ParseUint(text, 10, 64)
	if err != nil {
		return err
	}
	*v = flexUint64(n)
	return nil
}

func (v flexUint64) MarshalJSON() ([]byte, error) {
	return []byte(`"` + strconv.FormatUint(uint64(v), 10) + `"`), nil
}

type pipeRequest struct {
	ID             any               `json:"id"`
	Token          string            `json:"token"`
	Op             string            `json:"op"`
	SessionID      string            `json:"sessionId"`
	PID            uint32            `json:"pid"`
	CreationTime   flexUint64        `json:"creationTime"`
	ExecutablePath string            `json:"executablePath"`
	Route          socksRoute        `json:"route"`
	DirectRules    directRulesConfig `json:"directRules"`
}

type pipeReply struct {
	Type    string `json:"type"`
	ID      any    `json:"id"`
	OK      bool   `json:"ok"`
	Result  any    `json:"result,omitempty"`
	Code    string `json:"code,omitempty"`
	Message string `json:"message,omitempty"`
}

type pipeConn struct {
	file *os.File
	mu   sync.Mutex
}

func (c *pipeConn) send(v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err = c.file.Write(data)
	return err
}

func (c *pipeConn) reply(req pipeRequest, ok bool, result any, code, message string) error {
	msg := pipeReply{Type: "reply", ID: req.ID, OK: ok}
	if ok {
		msg.Result = result
	} else {
		msg.Code = code
		msg.Message = message
	}
	return c.send(msg)
}

func normalizePipeToken(raw string) (string, bool) {
	token := strings.ToLower(strings.TrimSpace(raw))
	if len(token) != 64 {
		return "", false
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') {
			continue
		}
		return "", false
	}
	return token, true
}

func pipeTokenValid(provided, expected string) bool {
	if len(expected) != 64 {
		return false
	}
	candidate, ok := normalizePipeToken(provided)
	if !ok {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(candidate), []byte(expected)) == 1
}

func normalizeSIDString(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	sid, err := windows.StringToSid(value)
	if err != nil {
		return ""
	}
	defer windows.FreeSid(sid)
	return sid.String()
}

func buildPipeSDDL(allowedSID string) string {
	// SYSTEM and Administrators get full control. An explicitly supplied user
	// SID also gets full control. Interactive users may connect and exchange
	// data (READ_DATA | WRITE_DATA | SYNCHRONIZE) but cannot create a pipe
	// instance, and every request must still carry the 64-hex token.
	sddl := "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
	if sid := normalizeSIDString(allowedSID); sid != "" {
		sddl += "(A;;GA;;;" + sid + ")"
	}
	sddl += "(A;;0x00100003;;;IU)"
	return sddl
}

func pipePathFromName(name string) string {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 200 || strings.ContainsAny(name, "/\x00") {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(name), `\\.\pipe\`) {
		rest := name[len(`\\.\pipe\`):]
		if rest == "" || strings.Contains(rest, `\`) {
			return ""
		}
		return name
	}
	if strings.Contains(name, `\`) {
		return ""
	}
	return `\\.\pipe\` + name
}

type pipeServer struct {
	name      string
	token     string
	sddl      string
	onRequest func(conn *pipeConn, req pipeRequest)

	mu      sync.Mutex
	clients map[*pipeConn]struct{}
	pending windows.Handle
	wg      sync.WaitGroup
}

func newPipeServer(pipeName, token, allowedSID string, onRequest func(conn *pipeConn, req pipeRequest)) (*pipeServer, error) {
	path := pipePathFromName(pipeName)
	if path == "" {
		return nil, errors.New("invalid pipe name")
	}
	normalized, ok := normalizePipeToken(token)
	if !ok {
		return nil, errors.New("invalid pipe token")
	}
	if onRequest == nil {
		return nil, errors.New("missing request handler")
	}
	return &pipeServer{
		name:      path,
		token:     normalized,
		sddl:      buildPipeSDDL(allowedSID),
		onRequest: onRequest,
		clients:   make(map[*pipeConn]struct{}),
	}, nil
}

func (s *pipeServer) setPending(handle windows.Handle) {
	s.mu.Lock()
	s.pending = handle
	s.mu.Unlock()
}

func (s *pipeServer) takePending(handle windows.Handle) bool {
	s.mu.Lock()
	owned := s.pending == handle
	if owned {
		s.pending = 0
	}
	s.mu.Unlock()
	return owned
}

func (s *pipeServer) closePending() {
	s.mu.Lock()
	handle := s.pending
	s.pending = 0
	s.mu.Unlock()
	if handle != 0 {
		_ = windows.CloseHandle(handle)
	}
}

func (s *pipeServer) addClient(conn *pipeConn) {
	s.mu.Lock()
	s.clients[conn] = struct{}{}
	s.mu.Unlock()
}

func (s *pipeServer) removeClient(conn *pipeConn) {
	s.mu.Lock()
	delete(s.clients, conn)
	s.mu.Unlock()
}

func (s *pipeServer) broadcast(v any) {
	s.mu.Lock()
	clients := make([]*pipeConn, 0, len(s.clients))
	for client := range s.clients {
		clients = append(clients, client)
	}
	s.mu.Unlock()
	for _, client := range clients {
		go func(c *pipeConn) {
			_ = c.send(v)
		}(client)
	}
}

func (s *pipeServer) serve(ctx context.Context) error {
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
		s.wg.Add(1)
		go func(h windows.Handle) {
			defer s.wg.Done()
			defer func() { <-slots }()
			s.handleConn(ctx, h)
		}(handle)
	}
}

func (s *pipeServer) handleConn(ctx context.Context, handle windows.Handle) {
	file := os.NewFile(uintptr(handle), "envara-wintun-pipe")
	if file == nil {
		_ = windows.CloseHandle(handle)
		return
	}
	conn := &pipeConn{file: file}
	s.addClient(conn)
	defer func() {
		s.removeClient(conn)
		_ = file.Close()
	}()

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
		var req pipeRequest
		if err := json.Unmarshal(line, &req); err != nil {
			_ = conn.send(pipeReply{Type: "reply", OK: false, Code: "INVALID_REQUEST", Message: "invalid JSON request"})
			continue
		}
		if !pipeTokenValid(req.Token, s.token) {
			_ = conn.reply(req, false, nil, "UNAUTHORIZED", "invalid or missing token")
			return
		}
		s.onRequest(conn, req)
	}
}

