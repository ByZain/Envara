//go:build windows

package main

import "errors"

// attachPID adds a process (for example a suspended protocol callback relay)
// to the Job Object that already backs an active session. The handle is used
// while holding m.mu: terminate and terminateAll mutate the session map under
// the same lock, so a concurrent terminate either misses the session or waits
// until this attach has finished using the handle.
func (m *windowsJobManager) attachPID(sessionID string, pid uint32, creationTime uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	job, ok := m.sessions[sessionID]
	if !ok || job == 0 {
		return errors.New("session job not found")
	}
	if err := verifyAndAttachProcess(pid, creationTime, job); err != nil {
		return err
	}
	clear(m.cache)
	return nil
}
