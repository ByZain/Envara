//go:build windows

package main

import (
	"encoding/json"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

type attachPIDTestProcess struct {
	pid          uint32
	creationTime uint64
	process      windows.Handle
	thread       windows.Handle
}

func spawnAttachPIDTestProcess(t *testing.T) *attachPIDTestProcess {
	t.Helper()
	comspec := os.Getenv("COMSPEC")
	if comspec == "" {
		comspec = `C:\Windows\System32\cmd.exe`
	}
	applicationName, err := windows.UTF16PtrFromString(comspec)
	if err != nil {
		t.Fatalf("UTF16PtrFromString(application): %v", err)
	}
	commandLine, err := windows.UTF16PtrFromString(buildCommandLine(comspec, []string{"/c", "exit", "0"}))
	if err != nil {
		t.Fatalf("UTF16PtrFromString(commandLine): %v", err)
	}
	var startup windows.StartupInfo
	startup.Cb = uint32(unsafe.Sizeof(startup))
	var processInfo windows.ProcessInformation
	if err := windows.CreateProcess(applicationName, commandLine, nil, nil, false, windows.CREATE_SUSPENDED, nil, nil, &startup, &processInfo); err != nil {
		t.Fatalf("CreateProcess failed: %v", err)
	}
	var creation, exit, kernel, user windows.Filetime
	if err := windows.GetProcessTimes(processInfo.Process, &creation, &exit, &kernel, &user); err != nil {
		_ = windows.TerminateProcess(processInfo.Process, 1)
		_ = windows.CloseHandle(processInfo.Thread)
		_ = windows.CloseHandle(processInfo.Process)
		t.Fatalf("GetProcessTimes failed: %v", err)
	}
	creationTime := uint64(creation.HighDateTime)<<32 | uint64(creation.LowDateTime)
	if processInfo.ProcessId == 0 || creationTime == 0 {
		_ = windows.TerminateProcess(processInfo.Process, 1)
		_ = windows.CloseHandle(processInfo.Thread)
		_ = windows.CloseHandle(processInfo.Process)
		t.Fatalf("invalid spawned process identity: pid=%d creationTime=%d", processInfo.ProcessId, creationTime)
	}
	return &attachPIDTestProcess{
		pid:          processInfo.ProcessId,
		creationTime: creationTime,
		process:      processInfo.Process,
		thread:       processInfo.Thread,
	}
}

func (p *attachPIDTestProcess) cleanup() {
	if p == nil {
		return
	}
	_ = windows.TerminateProcess(p.process, 1)
	_, _ = windows.WaitForSingleObject(p.process, 2000)
	_ = windows.CloseHandle(p.thread)
	_ = windows.CloseHandle(p.process)
}

func (p *attachPIDTestProcess) waitExited(t *testing.T) {
	t.Helper()
	event, err := windows.WaitForSingleObject(p.process, 2000)
	if err != nil {
		t.Fatalf("WaitForSingleObject(%d): %v", p.pid, err)
	}
	if event != windows.WAIT_OBJECT_0 {
		t.Fatalf("expected process %d to be terminated by job cleanup, wait result %d", p.pid, event)
	}
}

func TestWindowsJobManagerAttachPIDRejectsMissingSession(t *testing.T) {
	mgr := newWindowsJobManager()
	proc := spawnAttachPIDTestProcess(t)
	defer proc.cleanup()

	err := mgr.attachPID("missing-session", proc.pid, proc.creationTime)
	if err == nil || !strings.Contains(err.Error(), "session job not found") {
		t.Fatalf("expected session job not found error, got %v", err)
	}

	if err := mgr.attachPID("bad session!", proc.pid, proc.creationTime); err == nil || !strings.Contains(err.Error(), "session job not found") {
		t.Fatalf("expected invalid session id to miss job lookup, got %v", err)
	}

	job, err := createSessionJob()
	if err != nil {
		t.Fatalf("createSessionJob failed: %v", err)
	}
	if err := mgr.add("terminated-session", job); err != nil {
		_ = windows.CloseHandle(job)
		t.Fatalf("mgr.add failed: %v", err)
	}
	if !mgr.terminate("terminated-session") {
		t.Fatal("expected terminate to close registered session")
	}
	err = mgr.attachPID("terminated-session", proc.pid, proc.creationTime)
	if err == nil || !strings.Contains(err.Error(), "session job not found") {
		t.Fatalf("expected session job not found after terminate, got %v", err)
	}
}

func TestWindowsJobManagerAttachPIDRealJobHandle(t *testing.T) {
	proc1 := spawnAttachPIDTestProcess(t)
	defer proc1.cleanup()
	proc2 := spawnAttachPIDTestProcess(t)
	defer proc2.cleanup()

	mgr := newWindowsJobManager()
	job, err := createSessionJob()
	if err != nil {
		t.Fatalf("createSessionJob failed: %v", err)
	}
	const sessionID = "attach-real-job_1"
	if err := mgr.add(sessionID, job); err != nil {
		_ = windows.CloseHandle(job)
		t.Fatalf("mgr.add failed: %v", err)
	}

	// Prime the negative pid cache before attaching; a successful attach must
	// invalidate cached membership so routing sees the helper immediately.
	if got, ok := mgr.isPIDInJobs(proc1.pid); ok {
		t.Fatalf("expected process %d outside the job before attach, got session %q", proc1.pid, got)
	}
	if err := mgr.attachPID(sessionID, proc1.pid, proc1.creationTime); err != nil {
		t.Fatalf("attachPID failed: %v", err)
	}
	if got, ok := mgr.isPIDInJobs(proc1.pid); !ok || got != sessionID {
		t.Fatalf("expected PID %d in session %q, got (%q, %v)", proc1.pid, sessionID, got, ok)
	}
	if count, err := jobActiveProcessCount(job); err != nil || count != 1 {
		t.Fatalf("expected 1 active process in job, got (%d, %v)", count, err)
	}

	// A wrong creation time must be rejected without touching the job.
	if err := mgr.attachPID(sessionID, proc2.pid, proc2.creationTime+1); err == nil {
		t.Fatal("expected creation time mismatch to be rejected")
	}
	if _, ok := mgr.isPIDInJobs(proc2.pid); ok {
		t.Fatal("expected mismatched process to remain outside the job")
	}

	// Invalid process identities must be rejected while the session exists.
	if err := mgr.attachPID(sessionID, 0, proc2.creationTime); err == nil {
		t.Fatal("expected zero pid to be rejected for an active session")
	}
	if err := mgr.attachPID(sessionID, proc2.pid, 0); err == nil {
		t.Fatal("expected zero creation time to be rejected for an active session")
	}

	if err := mgr.attachPID(sessionID, proc2.pid, proc2.creationTime); err != nil {
		t.Fatalf("second attachPID failed: %v", err)
	}
	if count, err := jobActiveProcessCount(job); err != nil || count != 2 {
		t.Fatalf("expected 2 active processes in job, got (%d, %v)", count, err)
	}
	if got, ok := mgr.isPIDInJobs(proc2.pid); !ok || got != sessionID {
		t.Fatalf("expected PID %d in session %q, got (%q, %v)", proc2.pid, sessionID, got, ok)
	}

	// terminate kills the whole process family and closes the Job Object handle.
	if !mgr.terminate(sessionID) {
		t.Fatal("expected terminate to close registered session")
	}
	proc1.waitExited(t)
	proc2.waitExited(t)
	if err := mgr.attachPID(sessionID, proc1.pid, proc1.creationTime); err == nil || !strings.Contains(err.Error(), "session job not found") {
		t.Fatalf("expected session job not found after terminate, got %v", err)
	}
}

func TestWindowsJobManagerAttachPIDConcurrentTerminate(t *testing.T) {
	const (
		rounds      = 10
		workerCount = 4
	)
	for round := 0; round < rounds; round++ {
		procs := make([]*attachPIDTestProcess, 0, workerCount)
		for i := 0; i < workerCount; i++ {
			procs = append(procs, spawnAttachPIDTestProcess(t))
		}

		mgr := newWindowsJobManager()
		job, err := createSessionJob()
		if err != nil {
			for _, proc := range procs {
				proc.cleanup()
			}
			t.Fatalf("round %d: createSessionJob failed: %v", round, err)
		}
		const sessionID = "attach-race_1"
		if err := mgr.add(sessionID, job); err != nil {
			_ = windows.CloseHandle(job)
			for _, proc := range procs {
				proc.cleanup()
			}
			t.Fatalf("round %d: mgr.add failed: %v", round, err)
		}

		start := make(chan struct{})
		results := make(chan error, workerCount)
		var wg sync.WaitGroup
		for _, proc := range procs {
			wg.Add(1)
			go func(proc *attachPIDTestProcess) {
				defer wg.Done()
				<-start
				results <- mgr.attachPID(sessionID, proc.pid, proc.creationTime)
			}(proc)
		}
		close(start)
		time.Sleep(time.Millisecond)
		if !mgr.terminate(sessionID) {
			t.Fatalf("round %d: expected terminate to close registered session", round)
		}
		wg.Wait()
		close(results)
		for err := range results {
			if err != nil && !strings.Contains(err.Error(), "session job not found") {
				t.Fatalf("round %d: unexpected attach error during terminate race: %v", round, err)
			}
		}
		if err := mgr.attachPID(sessionID, procs[0].pid, procs[0].creationTime); err == nil || !strings.Contains(err.Error(), "session job not found") {
			t.Fatalf("round %d: expected session job not found after terminate, got %v", round, err)
		}
		for _, proc := range procs {
			proc.cleanup()
		}
	}
}

func TestJobSplitHandlerAttachPIDToSession(t *testing.T) {
	proc1 := spawnAttachPIDTestProcess(t)
	defer proc1.cleanup()
	proc2 := spawnAttachPIDTestProcess(t)
	defer proc2.cleanup()

	h := newJobSplitHandler(nil, nil)
	defer h.close()

	route := socksRoute{Host: "127.0.0.1", Port: 10808, Username: "u", Password: "p"}
	job, err := createSessionJob()
	if err != nil {
		t.Fatalf("createSessionJob failed: %v", err)
	}
	const sessionID = "sess-handler_1"
	if err := h.addSession(sessionID, job, route); err != nil {
		_ = windows.CloseHandle(job)
		t.Fatalf("addSession failed: %v", err)
	}
	defer h.stopSession(sessionID)
	defer h.stopSession(sessionID)

	if err := h.attachPIDToSession("missing-session", proc2.pid, proc2.creationTime); err == nil || !strings.Contains(err.Error(), "session not found") {
		t.Fatalf("expected missing session to be rejected, got %v", err)
	}
	if err := h.attachPIDToSession(sessionID, 0, proc2.creationTime); err == nil {
		t.Fatal("expected zero pid to be rejected")
	}
	if err := h.attachPIDToSession(sessionID, proc2.pid, 0); err == nil {
		t.Fatal("expected zero creation time to be rejected")
	}
	if err := h.attachPIDToSession(sessionID, proc1.pid, proc1.creationTime); err != nil {
		t.Fatalf("attachPIDToSession failed: %v", err)
	}
	if got, ok := h.jobs.isPIDInJobs(proc1.pid); !ok || got != sessionID {
		t.Fatalf("expected PID %d in session %q, got (%q, %v)", proc1.pid, sessionID, got, ok)
	}
	if count, err := jobActiveProcessCount(job); err != nil || count != 1 {
		t.Fatalf("expected 1 active process in job, got (%d, %v)", count, err)
	}

	if err := h.blockSession(sessionID); err != nil {
		t.Fatalf("blockSession failed: %v", err)
	}
	if err := h.attachPIDToSession(sessionID, proc2.pid, proc2.creationTime); err == nil || !strings.Contains(err.Error(), "blocked") {
		t.Fatalf("expected blocked session to reject attach, got %v", err)
	}
	if _, ok := h.jobs.isPIDInJobs(proc2.pid); ok {
		t.Fatal("expected blocked attach to leave process outside the job")
	}
	if count, err := jobActiveProcessCount(job); err != nil || count != 1 {
		t.Fatalf("expected job to retain 1 process after blocked attach, got (%d, %v)", count, err)
	}

	// stopSession blocks the route, terminates the job family and forgets the session.
	h.stopSession(sessionID)
	proc1.waitExited(t)
	if err := h.attachPIDToSession(sessionID, proc2.pid, proc2.creationTime); err == nil {
		t.Fatal("expected stopped session to reject attach")
	}
}

type attachPIDPipeReply struct {
	OK      bool           `json:"ok"`
	Code    string         `json:"code"`
	Message string         `json:"message"`
	Result  map[string]any `json:"result"`
}

func sendAttachPIDPipeRequest(t *testing.T, d *daemonState, req pipeRequest) attachPIDPipeReply {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	d.handlePipeRequest(&pipeConn{file: w}, req)
	if err := w.Close(); err != nil {
		_ = r.Close()
		t.Fatalf("close pipe writer: %v", err)
	}
	data, err := io.ReadAll(r)
	_ = r.Close()
	if err != nil {
		t.Fatalf("read pipe reply: %v", err)
	}
	var reply attachPIDPipeReply
	if err := json.Unmarshal(data, &reply); err != nil {
		t.Fatalf("decode pipe reply %q: %v", string(data), err)
	}
	return reply
}

func TestHandlePipeRequestAttachPID(t *testing.T) {
	proc := spawnAttachPIDTestProcess(t)
	defer proc.cleanup()

	h := newJobSplitHandler(nil, nil)
	defer h.close()
	state := &daemonState{
		handler:        h,
		isFamilyMarked: func(uint32) (bool, error) { return true, nil },
	}

	// Validation failures must report INVALID_REQUEST before touching jobs.
	invalidRequests := map[string]pipeRequest{
		"zero pid":           {Op: "attach-pid", SessionID: "sess-pipe_1", PID: 0, CreationTime: flexUint64(proc.creationTime)},
		"zero creation time": {Op: "attach-pid", SessionID: "sess-pipe_1", PID: proc.pid, CreationTime: 0},
		"invalid session id": {Op: "attach-pid", SessionID: "bad session!", PID: proc.pid, CreationTime: flexUint64(proc.creationTime)},
	}
	for name, req := range invalidRequests {
		reply := sendAttachPIDPipeRequest(t, state, req)
		if reply.OK || reply.Code != "INVALID_REQUEST" {
			t.Fatalf("%s: expected INVALID_REQUEST, got %+v", name, reply)
		}
	}

	// A valid request for an unknown session must report ATTACH_FAILED.
	reply := sendAttachPIDPipeRequest(t, state, pipeRequest{
		Op:           "attach-pid",
		SessionID:    "sess-pipe_1",
		PID:          proc.pid,
		CreationTime: flexUint64(proc.creationTime),
	})
	if reply.OK || reply.Code != "ATTACH_FAILED" || !strings.Contains(reply.Message, "session not found") {
		t.Fatalf("expected ATTACH_FAILED for missing session, got %+v", reply)
	}

	job, err := createSessionJob()
	if err != nil {
		t.Fatalf("createSessionJob failed: %v", err)
	}
	route := socksRoute{Host: "127.0.0.1", Port: 10808, Username: "u", Password: "p"}
	const sessionID = "sess-pipe_1"
	if err := h.addSession(sessionID, job, route); err != nil {
		_ = windows.CloseHandle(job)
		t.Fatalf("addSession failed: %v", err)
	}

	reply = sendAttachPIDPipeRequest(t, state, pipeRequest{
		Op:           "attach-pid",
		SessionID:    sessionID,
		PID:          proc.pid,
		CreationTime: flexUint64(proc.creationTime),
	})
	if !reply.OK {
		t.Fatalf("expected ok reply, got %+v", reply)
	}
	if reply.Result["ok"] != true || reply.Result["attached"] != true || reply.Result["sessionId"] != sessionID || reply.Result["pid"] != float64(proc.pid) {
		t.Fatalf("unexpected attach-pid result: %+v", reply.Result)
	}
	if got, ok := h.jobs.isPIDInJobs(proc.pid); !ok || got != sessionID {
		t.Fatalf("expected PID %d in session %q, got (%q, %v)", proc.pid, sessionID, got, ok)
	}

	// Blocking the session must reject further attaches through the pipe.
	if err := h.blockSession(sessionID); err != nil {
		t.Fatalf("blockSession failed: %v", err)
	}
	reply = sendAttachPIDPipeRequest(t, state, pipeRequest{
		Op:           "attach-pid",
		SessionID:    sessionID,
		PID:          proc.pid,
		CreationTime: flexUint64(proc.creationTime),
	})
	if reply.OK || reply.Code != "ATTACH_FAILED" || !strings.Contains(reply.Message, "blocked") {
		t.Fatalf("expected ATTACH_FAILED for blocked session, got %+v", reply)
	}

	h.stopSession(sessionID)
	proc.waitExited(t)
}

func TestHandlePipeRequestAttachPIDRejectsUnmarkedProcess(t *testing.T) {
	proc := spawnAttachPIDTestProcess(t)
	defer proc.cleanup()

	h := newJobSplitHandler(nil, nil)
	defer h.close()
	route := socksRoute{Host: "127.0.0.1", Port: 10808, Username: "u", Password: "p"}
	job, err := createSessionJob()
	if err != nil {
		t.Fatalf("createSessionJob failed: %v", err)
	}
	const sessionID = "sess-pipe-unmarked_1"
	if err := h.addSession(sessionID, job, route); err != nil {
		_ = windows.CloseHandle(job)
		t.Fatalf("addSession failed: %v", err)
	}
	defer h.stopSession(sessionID)

	state := &daemonState{
		handler:        h,
		isFamilyMarked: func(uint32) (bool, error) { return false, nil },
	}
	reply := sendAttachPIDPipeRequest(t, state, pipeRequest{
		Op:           "attach-pid",
		SessionID:    sessionID,
		PID:          proc.pid,
		CreationTime: flexUint64(proc.creationTime),
	})
	if reply.OK || reply.Code != "FAMILY_MARK_MISSING" {
		t.Fatalf("expected FAMILY_MARK_MISSING, got %+v", reply)
	}
	if _, ok := h.jobs.isPIDInJobs(proc.pid); ok {
		t.Fatal("unmarked attach must leave the process outside the job")
	}
	if count, err := jobActiveProcessCount(job); err != nil || count != 0 {
		t.Fatalf("expected job to remain empty, got (%d, %v)", count, err)
	}
	event, err := windows.WaitForSingleObject(proc.process, 0)
	if err != nil {
		t.Fatalf("WaitForSingleObject: %v", err)
	}
	if event != uint32(windows.WAIT_TIMEOUT) {
		t.Fatalf("expected rejected unmarked process to remain alive (WAIT_TIMEOUT), got %d", event)
	}
}
