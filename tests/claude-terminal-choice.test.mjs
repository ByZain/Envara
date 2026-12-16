import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import { terminalNetworks, SYSTEM_BROWSER } from '../src/link-browser.mjs';
import { CLAUDE_SESSION, sessionNetworks, sessionChoiceHost, sessionKindFor, withSessionKind, changeSessionKind, terminalSessionOptions } from '../src/terminal-session-choice.mjs';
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

test('session kind is derived from the selected proxy network and environment browser', () => {
  assert.equal(sessionKindFor(networks, { networkId: 'ph', browserId: 'ph_one' }), CLAUDE_SESSION);
  assert.equal(sessionKindFor(networks, { networkId: 'us', browserId: 'us_one' }), CLAUDE_SESSION);
  assert.equal(sessionKindFor(networks, { networkId: 'direct', browserId: 'local' }), 'shell');
  assert.equal(sessionKindFor(networks, { networkId: 'ph', browserId: SYSTEM_BROWSER }), 'shell');
  assert.equal(sessionKindFor(networks, { networkId: 'ph', browserId: 'us_one' }), 'shell', 'a browser from another network stays a plain shell');
  assert.equal(sessionKindFor(networks, { networkId: 'ph', browserId: 'deleted' }), 'shell');
  assert.equal(sessionKindFor(networks, null), 'shell');
});

test('session kind requires a proxy binding on the exact environment browser', () => {
  const mixed = [
    { id: 'direct', profiles: [{ id: 'local', name: 'Local' }] },
    { id: 'ph', profiles: [{ id: 'ph_one', name: 'PH One', proxyId: 'ph' }, { id: 'plain', name: 'Plain browser' }] },
  ];
  assert.equal(sessionKindFor(mixed, { networkId: 'ph', browserId: 'plain' }), 'shell', 'a browser without proxyId cannot carry Claude');
  assert.equal(sessionKindFor(mixed, { networkId: 'ph', browserId: 'ph_one' }), CLAUDE_SESSION);
  assert.equal(sessionKindFor(mixed, { networkId: 'missing', browserId: 'ph_one' }), 'shell');
});

test('withSessionKind derives the kind without discarding the rest of the choice', () => {
  const choice = { networkId: 'ph', browserId: 'ph_two', directory: { token: 'picked-token', path: '/work' }, error: '' };
  assert.deepEqual(withSessionKind(networks, choice), { ...choice, kind: CLAUDE_SESSION });
  assert.deepEqual(withSessionKind(networks, { networkId: 'direct', browserId: 'local' }), { networkId: 'direct', browserId: 'local', kind: 'shell' });
  assert.deepEqual(withSessionKind(networks, null), { kind: 'shell' });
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
  assert.match(chooser, /const availableNetworks = networks;/);
  assert.match(chooser, /withSessionKind\(networks, \{ \.\.\.newSession, networkId: next\.id/);
  assert.match(chooser, /withSessionKind\(networks, \{ \.\.\.newSession, browserId: event\.target\.value/);
  assert.match(pane, /setNewSession\(withSessionKind\(networks, \{ networkId: network\.id/);
  assert.match(pane, /newSession\.kind !== CLAUDE_SESSION &&/);
  assert.match(pane, /kind: newSession\.kind, browserProfileId: newSession\.browserId/);
  assert.match(pane, /\.\.\.terminalSessionOptions\(kind, browserProfileId, claudeAccountId\)/);
  assert.match(chooser, /<option value=\{SYSTEM_BROWSER\}>\{`\$\{t\('系统默认浏览器'\)\} · \$\{t\('不经过境舱网络'\)\}`\}<\/option>/);
  assert.doesNotMatch(chooser, /\{!claude && <option value=\{SYSTEM_BROWSER\}/);
  assert.doesNotMatch(chooser, /terminal-session-kind/);
  assert.doesNotMatch(chooser, /普通终端/);
  assert.match(pane, /selectedSession\?\.kind === CLAUDE_SESSION/);
  assert.match(pane, /terminalSessionName\(session, sessions, t\)/);
  const shell = { sessionId: 'synthetic_shell', kind: 'shell', cwd: '/synthetic/project' };
  const claude = { sessionId: 'synthetic_claude', kind: CLAUDE_SESSION, cwd: '/synthetic/project', claudeAccountId: 'synthetic_work', claudeAccountName: 'Synthetic work profile' };
  const claudePeer = { ...claude, sessionId: 'synthetic_claude_peer' };
  const label = (text, values) => translate(text, 'zh-CN', values);
  assert.equal(terminalSessionName(shell, [shell, claude], label), 'project');
  assert.equal(terminalSessionName(claude, [shell, claude], label), 'project', 'different accounts in the same folder stay unnumbered');
  assert.equal(terminalSessionName(claude, [claude, claudePeer], label), 'project 1');
  assert.equal(terminalSessionName(claudePeer, [claude, claudePeer], label), 'project 2');
  assert.match(chooser, /className="terminal-claude-settings"><summary>\{t\('会话设置'\)\}/);
  assert.match(chooser, /只复制程序，登录档案仍独立。/);
  assert.match(chooser, /const privacyMode = host\?\.privacy\?\.mode \?\? 'standard'/);
  assert.match(chooser, /privacyMode !== 'off' && <small className="terminal-claude-privacy-note">\{t\('关闭遥测可能影响 Remote Control 等功能。'\)\}/);
  assert.match(chooser, /账号登录；启动前检查 API 配置冲突/);
  assert.match(chooser, /terminal-claude-note/);
  assert.match(chooser, /已包含 Claude：进入终端后输入 claude 即可开始。/);
  assert.match(chooser, /本机网络的终端不含 Claude。需要 Claude 时，请选择一个代理网络出口。/);
  assert.match(chooser, /使用系统浏览器的终端不含 Claude。需要 Claude 时，请选择境舱浏览器。/);
  assert.doesNotMatch(chooser, /进入终端后运行 claude。/);
  assert.match(chooser, /首次安装 Claude/);
  assert.match(chooser, /Claude 账号/);
  assert.match(chooser, /＋ 新建账号档案…/);
  assert.match(chooser, /例如：小号/);
  assert.doesNotMatch(chooser, /新建登录档案/);
  assert.doesNotMatch(chooser, /例如：工作账号/);
  assert.doesNotMatch(pane + chooser, /'启动 Claude Code'/, 'creation opens the prepared terminal, not Claude itself');
  assert.match(pane, /if \(event\.type === 'status' \|\| event\.type === 'exit'\) retainFailure\(event\)/);
  assert.match(pane, /retainFailure\(session\)/);
  assert.match(pane, /dockError && dockErrorCode && <code/);
  assert.match(pane, /dockError && dockCleanupError && <span/);
  assert.match(pane, /notice\.updateOnly && \(currentFailureRef\.current\?\.sessionId !== notice\.sessionId/);
});
