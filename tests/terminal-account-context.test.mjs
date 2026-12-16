import test from 'node:test';
import assert from 'node:assert/strict';
import { accountTone, sessionAccounts, terminalAccountChip, terminalAccountName, terminalFolderName, terminalSessionName, terminalsForAccount } from '../src/terminal-account-context.mjs';

test('terminal account associations require both environment and account identity and an active dedicated session', () => {
  const session = { sessionId: 'owned', profileId: 'environment_a', kind: 'claude-code', claudeAccountId: 'account_a', status: 'running' };
  const snapshot = [{ profileId: 'environment_a', sessions: [session,
    { ...session, sessionId: 'starting', status: 'starting' }, { ...session, sessionId: 'closing', status: 'closing' },
    { ...session, sessionId: 'ended', status: 'closed' }, { ...session, sessionId: 'shell', kind: 'shell' },
    { ...session, sessionId: 'same-name', claudeAccountId: 'account_b' }, { ...session, sessionId: 'wrong-owner', profileId: 'environment_b' }] },
  { profileId: 'environment_b', sessions: [{ ...session, sessionId: 'foreign', profileId: 'environment_b' }] }];
  assert.deepEqual(terminalsForAccount(snapshot, 'environment_a', 'account_a').map(item => item.sessionId), ['owned', 'starting', 'closing']);
  assert.deepEqual(terminalsForAccount(snapshot, 'environment_a', ''), []);
});

test('terminal account labels preserve renamed default names and never infer authentication', () => {
  const t = value => `translated:${value}`;
  assert.equal(terminalAccountName({ kind: 'claude-code', claudeAccountId: 'default', claudeAccountName: '默认' }, t), 'translated:默认档案');
  assert.equal(terminalAccountName({ kind: 'claude-code', claudeAccountId: 'default', claudeAccountName: 'My named profile' }, t), 'My named profile');
  assert.equal(terminalAccountName({ kind: 'claude-code', claudeAccountId: 'unknown' }, t), 'translated:登录档案不可用');
  assert.equal(terminalAccountName({ kind: 'shell', claudeAccountName: 'ignored' }, t), null);
});

test('unsaved terminal names follow the starting folder, environment home or fallback label', () => {
  const t = value => `translated:${value}`;
  const project = { sessionId: 'shell_project', profileId: 'env_a', kind: 'shell', cwd: '/synthetic/project' };
  const home = { ...project, sessionId: 'shell_home', cwd: '/synthetic/env_a/home' };
  const foreignHome = { ...project, sessionId: 'shell_foreign_home', cwd: '/synthetic/env_b/home' };
  const missing = { ...project, sessionId: 'shell_missing', cwd: '' };
  assert.equal(terminalFolderName(project, t), 'project');
  assert.equal(terminalFolderName(home, t), 'translated:主目录');
  assert.equal(terminalFolderName(foreignHome, t), 'home', 'only the environment’s own home is labelled as 主目录');
  assert.equal(terminalFolderName(missing, t), 'translated:终端');
  assert.equal(terminalSessionName(project, [project], t), 'project');
  assert.equal(terminalSessionName(home, [home], t), 'translated:主目录');
  assert.equal(terminalSessionName(missing, [missing], t), 'translated:终端');
});

test('same-folder terminals are numbered only within the same account', () => {
  const t = value => `translated:${value}`;
  const first = { sessionId: 'work_one', profileId: 'env_a', kind: 'claude-code', cwd: '/synthetic/project', claudeAccountId: 'work' };
  const second = { ...first, sessionId: 'work_two' };
  const otherAccount = { ...first, sessionId: 'personal_one', claudeAccountId: 'personal' };
  const otherFolder = { ...first, sessionId: 'work_elsewhere', cwd: '/synthetic/other' };
  const shell = { ...first, sessionId: 'shell_one', kind: 'shell', claudeAccountId: null };
  const shellPeer = { ...shell, sessionId: 'shell_two' };
  const sessions = [first, second, otherAccount, otherFolder, shell, shellPeer];
  assert.deepEqual(sessions.map(session => terminalSessionName(session, sessions, t)),
    ['project 1', 'project 2', 'project', 'other', 'project 1', 'project 2']);
});

test('saved terminal names stay unchanged and keep duplicate numbering', () => {
  const t = value => `translated:${value}`;
  const saved = { sessionId: 'saved_one', profileId: 'env_a', kind: 'shell', cwd: '/synthetic/project', savedTerminalName: 'Custom task' };
  const savedPeer = { ...saved, sessionId: 'saved_two' };
  const unsaved = { sessionId: 'unsaved', profileId: 'env_a', kind: 'shell', cwd: '/synthetic/project' };
  assert.equal(terminalSessionName(saved, [saved, unsaved], t), 'Custom task');
  assert.equal(terminalSessionName(saved, [saved, savedPeer], t), 'Custom task · 1');
  assert.equal(terminalSessionName(savedPeer, [saved, savedPeer], t), 'Custom task · 2');
});

test('account tones are stable, bounded and reserve zero for the default account', () => {
  for (const id of ['default', '', null, undefined]) assert.equal(accountTone(id), 0);
  for (const id of ['work', 'personal', 'synthetic_account_a', 'synthetic_account_b', 'x'.repeat(96),
    ...Array.from({ length: 24 }, (_, index) => `synthetic_account_${index}`)]) {
    const tone = accountTone(id);
    assert.equal(Number.isInteger(tone), true);
    assert.ok(tone >= 1 && tone <= 5, `${id}: ${tone}`);
    assert.equal(accountTone(id), tone, 'the same account keeps the same colour slot');
  }
});

test('account chips label Claude sessions and fall back for missing names', () => {
  const t = value => `translated:${value}`;
  assert.equal(terminalAccountChip({ kind: 'shell', claudeAccountId: 'work', claudeAccountName: 'Work' }, t), null);
  assert.deepEqual(terminalAccountChip({ kind: 'claude-code', claudeAccountId: 'work', claudeAccountName: 'Work' }, t),
    { id: 'work', label: 'Work', tone: accountTone('work') });
  assert.deepEqual(terminalAccountChip({ kind: 'claude-code', claudeAccountId: 'default', claudeAccountName: '默认' }, t),
    { id: 'default', label: 'translated:默认', tone: 0 });
  assert.deepEqual(terminalAccountChip({ kind: 'claude-code', claudeAccountId: 'default', claudeAccountName: 'Renamed default' }, t),
    { id: 'default', label: 'Renamed default', tone: 0 });
  assert.deepEqual(terminalAccountChip({ kind: 'claude-code' }, t),
    { id: 'default', label: 'translated:档案不可用', tone: 0 });
  assert.deepEqual(terminalAccountChip({ kind: 'claude-code', claudeAccountId: 'work' }, t),
    { id: 'work', label: 'translated:档案不可用', tone: accountTone('work') });
});

test('session accounts list distinct Claude accounts in first-seen order', () => {
  const t = value => `translated:${value}`;
  const shell = { sessionId: 'shell', kind: 'shell' };
  const workA = { sessionId: 'work_a', kind: 'claude-code', claudeAccountId: 'work', claudeAccountName: 'Work' };
  const personal = { sessionId: 'personal', kind: 'claude-code', claudeAccountId: 'personal', claudeAccountName: 'Personal' };
  const defaultRenamed = { sessionId: 'default_a', kind: 'claude-code', claudeAccountId: 'default', claudeAccountName: 'Renamed default' };
  const workB = { sessionId: 'work_b', kind: 'claude-code', claudeAccountId: 'work', claudeAccountName: 'Work' };
  const otherWork = { sessionId: 'work_other', kind: 'claude-code', claudeAccountId: 'work_b', claudeAccountName: 'Work' };
  assert.deepEqual(sessionAccounts([shell, workA, personal, defaultRenamed, workB, otherWork], t), [
    { id: 'work', label: 'Work', tone: accountTone('work') },
    { id: 'personal', label: 'Personal', tone: accountTone('personal') },
    { id: 'default', label: 'Renamed default', tone: 0 },
    { id: 'work_b', label: 'Work', tone: accountTone('work_b') },
  ]);
  assert.deepEqual(sessionAccounts([shell], t), []);
  assert.deepEqual(sessionAccounts([], t), []);
});
