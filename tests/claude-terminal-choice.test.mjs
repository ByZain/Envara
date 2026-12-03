import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { terminalNetworks, SYSTEM_BROWSER } from '../src/link-browser.mjs';
import { CLAUDE_SESSION, sessionNetworks, sessionChoiceHost, changeSessionKind, terminalSessionOptions } from '../src/terminal-session-choice.mjs';
import { terminalSessionName } from '../src/terminal-account-context.mjs';
import { translate } from '../src/i18n.mjs';

const profiles = [
  { id: 'local', name: 'Local' },
  { id: 'ph_one', name: 'PH One', proxyId: 'ph' },
  { id: 'ph_two', name: 'PH Two', proxyId: 'ph' },
  { id: 'us_one', name: 'US One', proxyId: 'us' },
];
const networks = terminalNetworks(profiles);

test('Claude choices require a proxy network and exact browser on that network', () => {
  assert.deepEqual(sessionNetworks(networks, CLAUDE_SESSION).map(item => item.id), ['ph', 'us']);
  assert.equal(sessionChoiceHost(networks, { kind: CLAUDE_SESSION, networkId: 'ph', browserId: 'ph_two' }, 'ph_one').id, 'ph_two');
  for (const choice of [
    { networkId: 'direct', browserId: 'local' },
    { networkId: 'ph', browserId: SYSTEM_BROWSER },
    { networkId: 'ph', browserId: 'us_one' },
    { networkId: 'ph', browserId: 'deleted' },
  ]) assert.equal(sessionChoiceHost(networks, { ...choice, kind: CLAUDE_SESSION }, 'ph_one'), null, 'invalid or removed choice cannot silently select another browser');
});

test('switching to Claude replaces host-network and system-browser choices with a valid explicit choice', () => {
  const shell = { kind: 'shell', networkId: 'direct', browserId: SYSTEM_BROWSER, directory: { token: 'picked-token', path: '/work' } };
  const claude = changeSessionKind(networks, shell, CLAUDE_SESSION, 'ph_two');
  assert.equal(claude.networkId, 'ph');
  assert.equal(claude.browserId, 'ph_two');
  assert.equal(claude.directory.token, 'picked-token', 'changing the type keeps the independently selected folder');
  assert.equal(sessionChoiceHost(networks, claude, 'local').id, 'ph_two');
  assert.equal(changeSessionKind(terminalNetworks([profiles[0]]), shell, CLAUDE_SESSION, 'local').networkId, null, 'without a managed browser the session stays unavailable');
});

test('ordinary terminal preserves its existing direct and system-browser options', () => {
  assert.equal(sessionNetworks(networks, 'shell'), networks);
  assert.equal(sessionChoiceHost(networks, { kind: 'shell', networkId: 'direct', browserId: SYSTEM_BROWSER }, 'local').id, 'local');
  assert.deepEqual(terminalSessionOptions('shell', SYSTEM_BROWSER), {});
  const shell = { kind: 'shell', networkId: 'ph', browserId: SYSTEM_BROWSER };
  assert.equal(changeSessionKind(networks, shell, 'shell', 'ph_one').browserId, SYSTEM_BROWSER);
});

test('the desktop launch request carries the exact Claude browser, never a renderer executable or folder path', () => {
  assert.deepEqual(terminalSessionOptions(CLAUDE_SESSION, 'ph_two'), { kind: 'claude-code', browserProfileId: 'ph_two' });
  for (const id of [null, SYSTEM_BROWSER, '../host', '', 'x'.repeat(97)]) assert.throws(() => terminalSessionOptions(CLAUDE_SESSION, id));
  assert.throws(() => terminalSessionOptions('arbitrary-command', 'ph_one'));
});

test('the terminal chooser wires its tested constraints and keeps ordinary link preferences separate', async () => {
  const pane = await readFile(new URL('../src/TerminalPane.jsx', import.meta.url), 'utf8');
  const chooser = await readFile(new URL('../src/terminal-session-chooser.jsx', import.meta.url), 'utf8');
  assert.match(pane, /sessionChoiceHost\(networks, choice, activeProfileId\)/);
  assert.match(pane, /<TerminalSessionChooser[\s\S]*?host=\{chooserHost\(newSession\)\}/);
  assert.match(chooser, /sessionNetworks\(networks, newSession\.kind\)/);
  assert.match(pane, /newSession\.kind !== CLAUDE_SESSION &&/);
  assert.match(pane, /kind: newSession\.kind, browserProfileId: newSession\.browserId/);
  assert.match(pane, /\.\.\.terminalSessionOptions\(kind, browserProfileId, claudeAccountId\)/);
  assert.match(chooser, /\{!claude && <option value=\{SYSTEM_BROWSER\}/);
  assert.match(pane, /selectedSession\?\.kind === CLAUDE_SESSION/);
  assert.match(pane, /terminalSessionName\(session, sessions, t\)/);
  const shell = { sessionId: 'synthetic_shell', kind: 'shell' };
  const claude = { sessionId: 'synthetic_claude', kind: CLAUDE_SESSION, claudeAccountId: 'synthetic_work', claudeAccountName: 'Synthetic work profile' };
  const label = (text, values) => translate(text, 'zh-CN', values);
  assert.equal(terminalSessionName(shell, [shell, claude], label), '会话 1');
  assert.equal(terminalSessionName(claude, [shell, claude], label), 'Claude Code · Synthetic work profile 2');
  assert.match(chooser, /className="terminal-claude-settings"><summary>\{t\('会话设置'\)\}/);
  assert.match(chooser, /只复制程序，登录档案仍独立。/);
  assert.match(chooser, /const privacyMode = host\?\.privacy\?\.mode \?\? 'standard'/);
  assert.match(chooser, /privacyMode !== 'off' && <small className="terminal-claude-privacy-note">\{t\('关闭遥测可能影响 Remote Control 等功能。'\)\}/);
  assert.match(chooser, /账号登录；启动前检查 API 配置冲突/);
  assert.match(chooser, /进入终端后运行 claude。/);
  assert.doesNotMatch(pane + chooser, /'启动 Claude Code'/, 'creation opens the prepared terminal, not Claude itself');
  assert.match(pane, /if \(event\.type === 'status' \|\| event\.type === 'exit'\) retainFailure\(event\)/);
  assert.match(pane, /retainFailure\(session\)/);
  assert.match(pane, /dockError && dockErrorCode && <code/);
  assert.match(pane, /dockError && dockCleanupError && <span/);
  assert.match(pane, /notice\.updateOnly && \(currentFailureRef\.current\?\.sessionId !== notice\.sessionId/);
});
