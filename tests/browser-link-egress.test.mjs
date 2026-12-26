import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { BrowseForgeService } from '../electron/browseforge-service.mjs';
import { LinkRouter } from '../electron/link-router.mjs';

const deferred = () => { let resolve; const promise = new Promise(done => { resolve = done; }); return { promise, resolve }; };
const routeDigest = proxy => {
  const digest = createHash('sha256').update('envara-browser-route-v1\0');
  const fields = proxy
    ? [proxy.protocol.toLowerCase(), proxy.host.replace(/^\[|\]$/g, '').replace(/[A-Z]/g, letter => letter.toLowerCase()), String(proxy.port), proxy.username ?? '', proxy.password ?? '']
    : ['direct', '', '0', '', ''];
  for (const field of fields) digest.update(`${Buffer.byteLength(field)}:`).update(field);
  return digest.digest('hex');
};

async function fixture(t, { proxied = true } = {}) {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'envara-link-egress-'));
  const proxy = { id: 'node_a', name: 'Owned fixture A', protocol: 'http', host: '127.0.0.1', port: 18452, username: 'fixture-user', password: 'fixture-password', region: '' };
  const state = {
    proxied,
    profiles: ['source', 'target'].map(id => ({ id, name: id, group: 'group_a', runtime_id: 'cloakbrowser' })),
    proxies: proxied ? [proxy] : [],
    sessions: [], identities: new Map(), generation: 0, requests: [], navigations: [], hooks: {},
    egressCalls: 0, directCalls: 0,
    network: { ok: true, ip: '8.8.8.8', countryCode: 'PH' },
    egress: { ip: '8.8.8.8', country_code: 'PH', proxied },
  };
  const client = { async request(method, route, body) {
    state.requests.push({ method, route, body: structuredClone(body) });
    if (route === '/api/profiles') return { data: structuredClone(state.profiles) };
    if (route === '/api/groups') return { data: [] };
    if (route === '/api/runtimes') return { data: [{ id: 'cloakbrowser' }] };
    if (route === '/api/sessions' && method === 'GET') return { data: structuredClone(state.sessions) };
    if (route === '/api/sessions' && method === 'POST') {
      const instance_id = (++state.generation).toString(16).padStart(32, '0');
      const session = { profile_id: body.profile_id, session_id: `sess_${body.profile_id}`, runtime_id: 'cloakbrowser', instance_id };
      const actualProxy = state.hooks.launchProxy ? await state.hooks.launchProxy() : (state.proxied ? state.proxies[0] : null);
      state.sessions.push(session); state.identities.set(session.session_id, { instance_id, route_digest: routeDigest(actualProxy) });
      return { data: structuredClone(session) };
    }
    if (route === '/api/playwright/endpoint') return { data: state.sessions.map(session => ({ ...session, endpoint: `ws://127.0.0.1:18460/${session.instance_id}` })) };
    const match = route.match(/^\/api\/sessions\/([^/]+)(?:\/(.+))?$/);
    if (match?.[2] === 'identity') return { data: structuredClone(state.identities.get(match[1])) };
    if (match?.[2] === 'eval') return { data: { url: 'about:blank' } };
    if (match?.[2] === 'link-egress') {
      state.egressCalls++;
      await state.hooks.beforeEgress?.(match[1], body);
      const actual = state.identities.get(match[1]);
      if (actual?.instance_id !== body.instance_id || actual?.route_digest !== body.route_digest) throw Object.assign(new Error('Selected browser changed'), { code: 'LINK_BROWSER_CHANGED' });
      const result = state.hooks.egress ? await state.hooks.egress(match[1], body) : state.egress;
      return { data: structuredClone(result) };
    }
    if (match?.[2] === 'open-link') {
      await state.hooks.beforeOpen?.();
      const actual = state.identities.get(match[1]);
      if (actual?.instance_id !== body.instance_id || actual?.route_digest !== body.route_digest) throw Object.assign(new Error('Selected browser changed'), { code: 'LINK_BROWSER_CHANGED' });
      state.navigations.push({ url: body.url, ...actual }); return { data: { opened: 'tab' } };
    }
    if (match && method === 'DELETE') { state.sessions = state.sessions.filter(session => session.session_id !== match[1]); state.identities.delete(match[1]); return { data: 'closed' }; }
    throw new Error(`Unexpected fixture request ${method} ${route}`);
  } };
  const service = new BrowseForgeService(directory, client, {}, () => {}, {
    shutdown: async () => {},
    directEgressProbe: async () => {
      state.directCalls++;
      return state.hooks.direct ? await state.hooks.direct() : { ip: '1.1.1.1', country: 'United States' };
    },
  });
  await service.ready;
  await service.store.transaction(next => {
    next.proxies = structuredClone(state.proxies);
    next.profiles = state.profiles.map(profile => ({ id: profile.id, ...(state.proxied ? { proxyId: 'node_a' } : {}) }));
  });
  service.engines = async () => [{ id: 'cloakbrowser', installed: true, enabled: true }];
  service.capture = async () => {};
  service.resolveWorkspaceContext = async id => ({ id, profileId: id, proxyId: state.proxied ? 'node_a' : null,
    proxy: state.proxied ? structuredClone(state.proxies[0]) : null, managedProxy: false,
    timezone: 'Asia/Manila', locale: 'en-PH', privacy: { mode: 'standard' }, network: structuredClone(state.network) });
  service.snapshot = async () => ({
    profiles: state.profiles.map(profile => ({ ...structuredClone(profile), proxyId: state.proxied ? 'node_a' : null })),
    proxies: structuredClone(state.proxies),
    linkEgressDiagnostics: service.linkEgressDiagnostics.map(item => ({ ...item })),
  });
  t.after(async () => { await service.shutdown(); await rm(directory, { recursive: true, force: true }); });
  const selected = () => service.snapshot().then(snapshot => service.linkNetworkSelection(snapshot.profiles[0], snapshot));
  return { service, state, selected, proxy };
}

test('matching browser egress opens the link and caches the pass by instance, route and network revision', async t => {
  const { service, state, selected } = await fixture(t);
  await service.openProfileLink({ id: 'target', sourceProfileId: 'source', expectedNetwork: await selected(), url: 'https://example.test/one' });
  assert.equal(state.egressCalls, 1);
  assert.equal(state.directCalls, 0);
  assert.equal(state.navigations.length, 1);
  const egressRequest = state.requests.find(item => item.route.endsWith('/link-egress'));
  assert.deepEqual(egressRequest.body, { instance_id: state.sessions[0].instance_id, route_digest: routeDigest(state.proxies[0]) });
  assert.doesNotMatch(JSON.stringify(egressRequest.body), /127\.0\.0\.1|fixture-user|fixture-password/);
  const cached = [...service.linkEgressCache.values()][0];
  assert.ok(cached.expiresAt - Date.now() <= 60_000 && cached.expiresAt - Date.now() > 58_000, 'cache lifetime is 60 seconds');

  await service.openProfileLink({ id: 'target', sourceProfileId: 'source', expectedNetwork: await selected(), url: 'https://example.test/two' });
  assert.equal(state.egressCalls, 1, 'a passing result is reused within 60 seconds');
  assert.equal(state.navigations.length, 2);
  const diagnostics = service.linkEgressDiagnostics;
  assert.equal(diagnostics.length, 2);
  assert.equal(diagnostics.at(-1).outcome, 'match');
  assert.equal(diagnostics.at(-1).cached, true);
  assert.equal(diagnostics.at(-1).proxied, true);
  assert.equal(diagnostics.at(-1).engineId, 'cloakbrowser');
  assert.doesNotMatch(JSON.stringify(diagnostics), /8\.8\.8\.8|1\.1\.1\.1|127\.0\.0\.1|fixture-user|fixture-password/);
});

test('the egress cache is invalidated by a new launch, a network revision and expiry', async t => {
  const { service, state, selected } = await fixture(t);
  const expectedNetwork = await selected();
  const open = index => service.openProfileLink({ id: 'target', sourceProfileId: 'source', expectedNetwork, url: `https://example.test/${index}` });
  await open(1);
  assert.equal(state.egressCalls, 1);
  await service.call('stopProfile', { id: 'target' });
  await open(2);
  assert.equal(state.egressCalls, 2, 'a new launch instance must be measured again');
  service.networkRevision++;
  await open(3);
  assert.equal(state.egressCalls, 3, 'a new network revision must be measured again');
  for (const entry of service.linkEgressCache.values()) entry.expiresAt = Date.now() - 1;
  await open(4);
  assert.equal(state.egressCalls, 4, 'an expired result must be measured again');
  assert.equal(state.navigations.length, 4);
});

test('browser egress matching the host direct egress is refused as a mismatch', async t => {
  const { service, state, selected } = await fixture(t);
  state.egress = { ip: '9.9.9.9', country_code: 'PH', proxied: true };
  state.hooks.direct = async () => ({ ip: '9.9.9.9', country: 'Philippines' });
  const error = await service.openProfileLink({ id: 'target', sourceProfileId: 'source', expectedNetwork: await selected(), url: 'https://example.test/' }).catch(value => value);
  assert.equal(error.code, 'LINK_BROWSER_EGRESS_MISMATCH');
  assert.match(error.message, /链接未打开/);
  assert.match(error.message, /停止该浏览器后重新启动/);
  assert.doesNotMatch(error.message, /9\.9\.9\.9|8\.8\.8\.8/);
  assert.equal(state.navigations.length, 0);
  assert.equal(state.directCalls, 1);
  const diagnostic = service.linkEgressDiagnostics.at(-1);
  assert.equal(diagnostic.outcome, 'host-egress');
  assert.equal(diagnostic.code, 'LINK_BROWSER_EGRESS_MISMATCH');
  assert.equal(diagnostic.proxied, true);
  assert.equal(diagnostic.engineId, 'cloakbrowser');
  assert.doesNotMatch(JSON.stringify(service.linkEgressDiagnostics), /9\.9\.9\.9|8\.8\.8\.8|1\.1\.1\.1|127\.0\.0\.1|fixture-user|fixture-password/);
});

test('a rotated browser egress in the expected country is accepted and cached', async t => {
  const { service, state, selected } = await fixture(t);
  state.egress = { ip: '7.7.7.7', country_code: 'PH', proxied: true };
  const expectedNetwork = await selected();
  await service.openProfileLink({ id: 'target', sourceProfileId: 'source', expectedNetwork, url: 'https://example.test/one' });
  assert.equal(state.directCalls, 1, 'rotated egress is compared with the host direct egress');
  assert.equal(state.navigations.length, 1);
  assert.equal(service.linkEgressDiagnostics.at(-1).outcome, 'match');
  await service.openProfileLink({ id: 'target', sourceProfileId: 'source', expectedNetwork, url: 'https://example.test/two' });
  assert.equal(state.egressCalls, 1);
  assert.equal(state.directCalls, 1);
  assert.equal(state.navigations.length, 2);
});

test('a browser egress in another country is refused as a mismatch', async t => {
  const { service, state, selected } = await fixture(t);
  state.egress = { ip: '7.7.7.7', country_code: 'US', proxied: true };
  const error = await service.openProfileLink({ id: 'target', sourceProfileId: 'source', expectedNetwork: await selected(), url: 'https://example.test/' }).catch(value => value);
  assert.equal(error.code, 'LINK_BROWSER_EGRESS_MISMATCH');
  assert.match(error.message, /链接未打开/);
  assert.doesNotMatch(error.message, /7\.7\.7\.7|8\.8\.8\.8|1\.1\.1\.1/);
  assert.equal(state.navigations.length, 0);
  const diagnostic = service.linkEgressDiagnostics.at(-1);
  assert.equal(diagnostic.outcome, 'country-mismatch');
  assert.equal(diagnostic.code, 'LINK_BROWSER_EGRESS_MISMATCH');
  assert.equal(diagnostic.proxied, true);
});

test('browser egress probe failures fail closed without opening the link', async t => {
  const cases = [
    { name: 'backend request error', arrange: state => { state.hooks.egress = () => { throw new Error('connection reset 8.8.8.8'); }; }, proxied: true, outcome: 'probe-failed' },
    { name: 'non-public egress IP', arrange: state => { state.egress = { ip: '10.0.0.1', country_code: 'PH', proxied: true }; }, proxied: true, outcome: 'probe-failed' },
    { name: 'launch reported without proxy', arrange: state => { state.egress = { ip: '8.8.8.8', country_code: 'PH', proxied: false }; }, proxied: false, outcome: 'probe-failed' },
    { name: 'invalid country code', arrange: state => { state.egress = { ip: '8.8.8.8', country_code: 'PHL', proxied: true }; }, proxied: true, outcome: 'probe-failed' },
    { name: 'host direct probe unavailable', arrange: state => { state.egress = { ip: '7.7.7.7', country_code: 'PH', proxied: true }; state.hooks.direct = async () => null; }, proxied: true, outcome: 'probe-failed' },
    { name: 'host direct probe threw', arrange: state => { state.egress = { ip: '7.7.7.7', country_code: 'PH', proxied: true }; state.hooks.direct = async () => { throw new Error('timeout 7.7.7.7'); }; }, proxied: true, outcome: 'probe-failed' },
  ];
  for (const item of cases) await t.test(item.name, async t => {
    const { service, state, selected } = await fixture(t);
    item.arrange(state);
    const error = await service.openProfileLink({ id: 'target', sourceProfileId: 'source', expectedNetwork: await selected(), url: 'https://example.test/' }).catch(value => value);
    assert.equal(error.code, 'LINK_BROWSER_EGRESS_UNVERIFIED');
    assert.match(error.message, /链接未打开/);
    assert.match(error.message, /停止该浏览器后重新启动/);
    assert.doesNotMatch(error.message, /\d+\.\d+\.\d+\.\d+/);
    assert.equal(state.navigations.length, 0);
    const diagnostic = service.linkEgressDiagnostics.at(-1);
    assert.equal(diagnostic.outcome, item.outcome);
    assert.equal(diagnostic.proxied, item.proxied);
    assert.equal(diagnostic.code, 'LINK_BROWSER_EGRESS_UNVERIFIED');
    assert.equal(diagnostic.engineId, 'cloakbrowser');
    assert.doesNotMatch(JSON.stringify(service.linkEgressDiagnostics), /10\.0\.0\.1|7\.7\.7\.7|8\.8\.8\.8|1\.1\.1\.1|127\.0\.0\.1|fixture-user|fixture-password/);
  });
});

test('equivalent IPv6 spellings match the expected egress', async t => {
  const { service, state, selected } = await fixture(t);
  state.network = { ok: true, ip: '2606:4700:4700::1111', countryCode: 'US' };
  state.egress = { ip: '2606:4700:4700:0:0:0:0:1111', country_code: 'US', proxied: true };
  await service.openProfileLink({ id: 'target', sourceProfileId: 'source', expectedNetwork: await selected(), url: 'https://example.test/' });
  assert.equal(state.navigations.length, 1);
  assert.equal(state.directCalls, 0);
});

test('egress verification runs outside serializeMutation and never blocks Stop', async t => {
  const { service, state, selected } = await fixture(t);
  const entered = deferred(), release = deferred();
  state.hooks.beforeEgress = async () => { entered.resolve(); await release.promise; };
  const outcome = service.openProfileLink({ id: 'target', sourceProfileId: 'source', expectedNetwork: await selected(), url: 'https://example.test/' }).catch(value => value);
  await entered.promise;
  await Promise.race([
    service.call('stopProfile', { id: 'target' }),
    new Promise((_, reject) => setTimeout(() => reject(new Error('Stop blocked behind egress verification')), 1000)),
  ]);
  await service.serializeMutation(() => service.saveSettings({ settings: { language: 'en' } }));
  release.resolve();
  assert.equal((await outcome).code, 'LINK_BROWSER_EGRESS_UNVERIFIED');
  assert.equal(state.navigations.length, 0);
});

test('the link router still returns immediately while egress verification is pending', async t => {
  const { service, state } = await fixture(t);
  const entered = deferred(), release = deferred(), notifications = [];
  state.hooks.beforeEgress = async () => { entered.resolve(); await release.promise; };
  const router = new LinkRouter({ service, terminal: { linkBrowser: () => 'target' }, notify: item => notifications.push(item), openDefault: async () => assert.fail('must not fall back to host') });
  const decision = await router.openFromProfile({ profileId: 'source', url: 'https://example.test/' });
  assert.equal(decision.opened, 'environment');
  assert.equal(decision.profileId, 'target');
  await entered.promise;
  assert.equal(notifications.length, 0);
  assert.equal(state.navigations.length, 0);
  release.resolve();
  await router.settled();
  assert.equal(notifications.at(-1).type, 'link');
  assert.equal(state.navigations.length, 1);
});

test('environments without a proxy keep the existing link path and never probe egress', async t => {
  const { service, state, selected } = await fixture(t, { proxied: false });
  await service.openProfileLink({ id: 'target', sourceProfileId: 'source', expectedNetwork: await selected(), url: 'https://example.test/' });
  assert.equal(state.requests.some(item => item.route.endsWith('/link-egress')), false);
  assert.equal(state.navigations.length, 1);
  assert.equal(state.directCalls, 0);
  assert.equal(service.linkEgressDiagnostics.length, 0);
});

test('snapshot exposes sanitized link egress diagnostics without addresses or credentials', async t => {
  const { service, state, selected } = await fixture(t);
  await service.openProfileLink({ id: 'target', sourceProfileId: 'source', expectedNetwork: await selected(), url: 'https://example.test/' });
  const snapshot = await service.snapshot();
  assert.equal(snapshot.linkEgressDiagnostics.length, 1);
  assert.deepEqual(Object.keys(snapshot.linkEgressDiagnostics[0]).sort(), ['cached', 'code', 'engineId', 'outcome', 'profileId', 'proxied', 'time']);
  assert.doesNotMatch(JSON.stringify(snapshot.linkEgressDiagnostics), /8\.8\.8\.8|127\.0\.0\.1|fixture-user|fixture-password/);
});
