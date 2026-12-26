import test from 'node:test';
import assert from 'node:assert/strict';
import { backgroundWork, lastWindowCloseDialog } from '../electron/last-window-close.mjs';

test('last-window close message names only terminals when only terminals are running', () => {
  assert.equal(lastWindowCloseDialog('zh-CN', { terminals: 2, applications: 0, any: true }).message, '仍有 2 个终端在运行。');
});

test('last-window close message names only attached applications when only applications are running', () => {
  assert.equal(lastWindowCloseDialog('zh-CN', { terminals: 0, applications: 1, any: true }).message, '仍有 1 个附加软件在运行。');
});

test('last-window close message names both terminals and attached applications when both are running', () => {
  assert.equal(lastWindowCloseDialog('zh-CN', { terminals: 2, applications: 3, any: true }).message, '仍有 2 个终端和 3 个附加软件在运行。');
});

test('background work counts only active terminal sessions and attached applications', () => {
  const work = backgroundWork({
    terminals: { profiles: [{ sessions: [{ status: 'running' }, { status: 'stopped' }, { status: 'closing' }] }] },
    applications: { applications: [{ status: 'running' }, { status: 'stopping' }, { status: 'stopped' }, { status: 'error' }] },
  });
  assert.deepEqual(work, { terminals: 2, applications: 2, any: true });
});
