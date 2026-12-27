import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { randomUUID } from 'node:crypto';
import { WindowsAppLinkPipe } from '../electron/windows-app-link-pipe.mjs';
import { LinkRouter } from '../electron/link-router.mjs';
import { platformTest } from './support/platform-test.mjs';

const windowsOnly = platformTest(['win32'], 'Windows named pipes exist only on Windows');
const PIPE_NAME_PREFIX = '\\\\.\\pipe\\envara-applink-test-';

function sendLine(pipePath, line) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection(pipePath);
    let buffer = '';
    const timer = setTimeout(() => { socket.destroy(); reject(new Error('pipe response timed out')); }, 5000);
    socket.setEncoding('utf8');
    socket.once('connect', () => { socket.write(line + '\n'); });
    socket.on('data', chunk => { buffer += chunk; });
    socket.once('error', error => { clearTimeout(timer); reject(error); });
    socket.once('end', () => {
      clearTimeout(timer);
      try { resolve(JSON.parse(buffer.trim())); } catch (error) { reject(error); }
    });
  });
}

async function listenPipe(t, { resolveApplication, onLink, onProtocolCallback } = {}) {
  const pipe = new WindowsAppLinkPipe({
    pipeName: PIPE_NAME_PREFIX + randomUUID(),
    resolveApplication: resolveApplication ?? (async () => ({ id: 'app_1', name: 'Notion', profileId: 'prof_1' })),
    onLink: onLink ?? (async () => ({ opened: 'environment' })),
    onProtocolCallback,
  });
  const config = await pipe.listen();
  t.after(() => pipe.close());
  return { pipe, config };
}

windowsOnly('an authenticated link for a running application is handled inside its environment', async t => {
  const seen = [];
  const { pipe, config } = await listenPipe(t, {
    onLink: async request => { seen.push(request); return { opened: 'environment' }; },
  });
  assert.deepEqual(pipe.config(), config);
  assert.ok(config.pipePath.startsWith(PIPE_NAME_PREFIX));
  assert.match(config.token, /^[0-9a-f]{64}$/);
  const response = await sendLine(config.pipePath, JSON.stringify({ token: config.token, applicationId: 'app_1', url: 'https://accounts.google.com/signin' }));
  assert.deepEqual(response, { ok: true, action: 'handled' });
  assert.equal(seen.length, 1);
  assert.equal(seen[0].application.id, 'app_1');
  assert.equal(seen[0].url, 'https://accounts.google.com/signin');
});

windowsOnly('a link the router sends to the host browser is reported as passthrough', async t => {
  const { config } = await listenPipe(t, { onLink: async () => ({ opened: 'default' }) });
  const response = await sendLine(config.pipePath, JSON.stringify({ token: config.token, applicationId: 'app_1', url: 'https://example.com/' }));
  assert.deepEqual(response, { ok: true, action: 'passthrough' });
});

windowsOnly('a request with the wrong token is refused without resolving or opening anything', async t => {
  let resolved = 0;
  let linked = 0;
  const { config } = await listenPipe(t, {
    resolveApplication: async () => { resolved += 1; return { id: 'app_1', name: 'Notion', profileId: 'prof_1' }; },
    onLink: async () => { linked += 1; return { opened: 'environment' }; },
  });
  const response = await sendLine(config.pipePath, JSON.stringify({ token: '0'.repeat(64), applicationId: 'app_1', url: 'https://example.com/' }));
  assert.deepEqual(response, { ok: false, action: 'refused' });
  assert.equal(resolved, 0);
  assert.equal(linked, 0);
});

windowsOnly('an invalid URL is refused even with the valid token', async t => {
  let linked = 0;
  const { config } = await listenPipe(t, { onLink: async () => { linked += 1; return { opened: 'environment' }; } });
  for (const url of ['ftp://example.com/file', 'javascript:alert(1)', 'https://user:pass@example.com/', '', 'not a url']) {
    const response = await sendLine(config.pipePath, JSON.stringify({ token: config.token, applicationId: 'app_1', url }));
    assert.deepEqual(response, { ok: false, action: 'refused' }, 'should refuse ' + JSON.stringify(url));
  }
  assert.equal(linked, 0);
});

windowsOnly('an application that is not running in an environment is refused', async t => {
  let linked = 0;
  const { config } = await listenPipe(t, {
    resolveApplication: async () => null,
    onLink: async () => { linked += 1; return { opened: 'environment' }; },
  });
  const response = await sendLine(config.pipePath, JSON.stringify({ token: config.token, applicationId: 'app_gone', url: 'https://example.com/' }));
  assert.deepEqual(response, { ok: false, action: 'refused' });
  assert.equal(linked, 0);
});

windowsOnly('a protocol callback for a running application is handed to its handler', async t => {
  const callbacks = [];
  let linked = 0;
  const { config } = await listenPipe(t, {
    onProtocolCallback: async request => { callbacks.push(request); },
    onLink: async () => { linked += 1; return { opened: 'environment' }; },
  });
  const response = await sendLine(config.pipePath, JSON.stringify({ token: config.token, kind: 'protocol-callback', profileId: 'prof_1', url: 'claude://login/google-auth?code=123' }));
  assert.deepEqual(response, { ok: true, action: 'handled' });
  assert.equal(callbacks.length, 1);
  assert.deepEqual(callbacks[0], { profileId: 'prof_1', url: 'claude://login/google-auth?code=123' });
  assert.equal(linked, 0, 'protocol callbacks never reach the http(s) link flow');
  for (const url of ['javascript://alert(1)', 'https://example.com/callback', 'claude://bad url', '']) {
    const refused = await sendLine(config.pipePath, JSON.stringify({ token: config.token, kind: 'protocol-callback', profileId: 'prof_1', url }));
    assert.deepEqual(refused, { ok: false, action: 'refused' }, 'should refuse ' + JSON.stringify(url));
  }
  const wrongToken = await sendLine(config.pipePath, JSON.stringify({ token: '0'.repeat(64), kind: 'protocol-callback', profileId: 'prof_1', url: 'claude://login/google-auth?code=123' }));
  assert.deepEqual(wrongToken, { ok: false, action: 'refused' });
  assert.equal(callbacks.length, 1, 'refused callbacks never reach the handler');
});

windowsOnly('a malformed request is refused and a closed pipe no longer answers', async t => {
  const { pipe, config } = await listenPipe(t);
  assert.deepEqual(await sendLine(config.pipePath, 'not-json'), { ok: false, action: 'refused' });
  await pipe.close();
  assert.equal(pipe.config(), null);
  const next = await pipe.listen();
  assert.notEqual(next.token, config.token);
  assert.equal(next.pipePath, config.pipePath, 'a pinned pipe name is reused with a fresh token');
  assert.deepEqual(pipe.config(), next);
});

const profiles = [
  { id: 'prof_ph', name: '菲律宾 · 工作', proxyId: 'node_ph', group: '菲律宾' },
  { id: 'prof_ph2', name: '菲律宾 · 二号', proxyId: 'node_ph', group: '菲律宾' },
  { id: 'prof_us', name: '美国 · 测试', proxyId: 'node_us', group: '美国' },
];

function linkRouter({ seen = [], openDefault = async () => {} } = {}) {
  const opened = [];
  const defaults = [];
  const value = new LinkRouter({
    service: {
      snapshot: async () => ({ profiles, proxies: [{ id: 'node_ph' }, { id: 'node_us' }] }),
      openProfileLink: async request => { opened.push(request); return { opened: 'tab' }; },
    },
    applications: { snapshot: async () => ({ applications: [] }) },
    terminal: null,
    openDefault: async url => { defaults.push(url); await openDefault(url); },
    notify: event => seen.push(event),
    registrationRoot: '/Library/PrivilegedHelperTools/io.envara.pf-apps',
  });
  return { value, opened, defaults };
}

test('an attached application link opens in its saved browser inside the environment', async () => {
  const seen = [];
  const { value, opened, defaults } = linkRouter({ seen });
  const application = { id: 'app_notion', name: 'Notion', profileId: 'prof_ph', browserProfileId: 'prof_ph2' };
  const result = await value.openFromApplication({ application, url: 'https://accounts.google.com/signin' });
  assert.equal(result.opened, 'environment');
  assert.equal(result.browser, '菲律宾 · 二号');
  assert.equal(result.profileId, 'prof_ph2');
  assert.equal(result.outside, undefined);
  await value.settled();
  assert.equal(opened.length, 1);
  assert.equal(opened[0].id, 'prof_ph2');
  assert.equal(opened[0].sourceProfileId, 'prof_ph');
  assert.equal(opened[0].url, 'https://accounts.google.com/signin');
  assert.deepEqual(opened[0].expectedNetwork, { group: '菲律宾', proxyId: 'node_ph' });
  assert.equal(defaults.length, 0, 'an attached application link never falls back to the host browser');
  assert.equal(seen.length, 1);
  assert.equal(seen[0].type, 'link');
  assert.match(seen[0].message, /菲律宾 · 二号/);
});

test('an attached application link falls back to its own browser when the saved choice left the network', async () => {
  const { value, opened, defaults } = linkRouter();
  const application = { id: 'app_notion', name: 'Notion', profileId: 'prof_ph', browserProfileId: 'prof_us' };
  const result = await value.openFromApplication({ application, url: 'https://example.com/' });
  assert.equal(result.opened, 'environment');
  assert.equal(result.profileId, 'prof_ph');
  assert.equal(result.replaced, true);
  await value.settled();
  assert.equal(opened[0].id, 'prof_ph');
  assert.equal(defaults.length, 0);
});

test('an attached application link without a resolved environment is reported, not opened on the host', async () => {
  const seen = [];
  const { value, opened, defaults } = linkRouter({ seen });
  const missing = await value.openFromApplication({ application: { id: 'app_notion', name: 'Notion', profileId: 'prof_gone' }, url: 'https://example.com/' });
  assert.equal(missing.opened, 'default');
  assert.equal(missing.outside, true);
  assert.equal(opened.length, 0);
  assert.equal(defaults.length, 0, 'openOutsideHere is false for attached applications');
  const unbound = await value.openFromApplication({ application: { id: 'app_plain', name: 'Plain' }, url: 'https://example.com/' });
  assert.equal(unbound.opened, 'default');
  assert.equal(opened.length, 0);
  assert.equal(defaults.length, 0);
  await value.settled();
  assert.equal(seen.filter(event => event.type === 'warning').length, 2);
  assert.match(seen[0].message, /Notion/);
});

test('an explicit system-browser choice sends an attached application link outside the environment', async () => {
  const seen = [];
  const { value, opened, defaults } = linkRouter({ seen });
  const application = { id: 'app_notion', name: 'Notion', profileId: 'prof_ph', browserProfileId: 'system' };
  const result = await value.openFromApplication({ application, url: 'https://example.com/' });
  assert.equal(result.opened, 'default');
  assert.equal(result.outside, true);
  assert.equal(opened.length, 0);
  assert.equal(defaults.length, 0);
  await value.settled();
  assert.equal(seen.filter(event => event.type === 'warning').length, 1);
});

test('an invalid link from an attached application is rejected', async () => {
  const { value } = linkRouter();
  for (const url of ['javascript:alert(1)', 'file:///etc/passwd', 'https://user:pass@example.com/']) {
    await assert.rejects(() => value.openFromApplication({ application: { id: 'app_notion', name: 'Notion', profileId: 'prof_ph' }, url }),
      error => error?.code === 'LINK_INVALID');
  }
});
