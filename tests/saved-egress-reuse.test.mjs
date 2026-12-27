import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { BrowseForgeService, savedNetworkFromProxyLocation } from '../electron/browseforge-service.mjs';
import { ProxyNetworkProbe } from '../electron/proxy-network.mjs';
import { applicationWorkspaceContext } from '../electron/workspace-context.mjs';

const confirmedAt = '2026-12-01T00:00:00.000Z';
const savedLocation = {
  mode: 'ip', confirmed: true, label: 'Manila, Philippines',
  mapsUrl: 'https://www.google.com/maps/search/?api=1&query=14.5995,120.9842',
  latitude: 14.5995, longitude: 120.9842, accuracy: 50000,
  accuracyKind: 'ip-estimate', source: 'ip-estimate', coordinateSource: 'ip-estimate', addressResolved: false,
  confirmedAt, detectedAt: confirmedAt,
  egressIP: '8.8.8.8', egressTimezone: 'Asia/Manila', timezone: 'Asia/Manila', countryCode: 'PH',
};
const measuredGeo = {
  success: true, ip: '8.8.8.8', country: 'Philippines', country_code: 'PH',
  region: 'Metro Manila', city: 'Manila', timezone: { id: 'Asia/Manila' },
  latitude: 14.5995, longitude: 120.9842,
};

function managedCore() {
  const stats = { ensures: 0, releases: 0 };
  const proxyCore = {
    async ensure() {
      stats.ensures += 1;
      return { protocol: 'http', host: '127.0.0.1', port: 19000 + stats.ensures,
        username: 'owned-user', password: 'owned-password' };
    },
    async release() { stats.releases += 1; },
    async close() {},
    routingIdentity(proxyId) { return { routeId: proxyId, kind: 'fixture' }; },
  };
  return { proxyCore, stats };
}

function countingProbe() {
  const stats = { probeCalls: 0, transportCalls: 0 };
  const probe = new ProxyNetworkProbe({ transport: async () => {
    stats.transportCalls += 1;
    return structuredClone(measuredGeo);
  } });
  const original = probe.probe.bind(probe);
  probe.probe = (...args) => {
    stats.probeCalls += 1;
    return original(...args);
  };
  return { probe, stats };
}

function fakeClient(state) {
  return {
    async request(method, route, body) {
      state.requests.push({ method, route, body: structuredClone(body) });
      if (route === '/api/profiles' && method === 'GET') return { data: structuredClone(state.profiles) };
      if (route === '/api/sessions' && method === 'GET') return { data: structuredClone(state.sessions) };
      if (route === '/api/runtimes' && method === 'GET') return { data: [] };
      if (route === '/api/groups' && method === 'GET') return { data: [] };
      if (route === '/api/sessions' && method === 'POST') {
        const session = { session_id: `sess_${body.profile_id}`, profile_id: body.profile_id,
          runtime_id: 'cloakbrowser', instance_id: 'a'.repeat(32) };
        state.sessions.push(session);
        return { data: structuredClone(session) };
      }
      if (route === '/api/playwright/endpoint' && method === 'GET') throw new Error('fixture endpoint unavailable');
      const session = route.match(/^\/api\/sessions\/([^/]+)\/(identity|eval|navigate|focus)$/);
      if (session && method === 'GET' && session[2] === 'identity') throw new Error('fixture identity unavailable');
      if (session && session[2] === 'eval') return { data: { url: 'about:blank' } };
      if (session && ['navigate', 'focus'].includes(session[2])) return { data: 'ok' };
      throw new Error(`Unexpected fixture request ${method} ${route}`);
    },
  };
}

async function fixture(t, { unsaved = false } = {}) {
  const directory = await mkdtemp(path.join(os.tmpdir(), 'envara-saved-egress-'));
  const savedProxy = { id: 'proxy_saved', name: 'Saved route', protocol: 'http', host: 'proxy.example',
    port: 8080, username: 'fixture-user', password: 'fixture-password', region: '',
    location: structuredClone(savedLocation) };
  const unsavedProxy = { ...savedProxy, id: 'proxy_unsaved', name: 'Unsaved route',
    host: 'proxy-unsaved.example', port: 8081, location: null };
  const proxies = unsaved ? [savedProxy, unsavedProxy] : [savedProxy];
  const profiles = [{ id: 'profile_a', name: 'Saved egress', group: '', runtime_id: 'cloakbrowser' },
    ...(unsaved ? [{ id: 'profile_b', name: 'Unsaved egress', group: '', runtime_id: 'cloakbrowser' }] : [])];
  const state = { profiles, sessions: [], requests: [] };
  const { proxyCore, stats: coreStats } = managedCore();
  const { probe, stats: probeStats } = countingProbe();
  const service = new BrowseForgeService(directory, fakeClient(state), {}, () => {}, {
    proxyCore, networkProbe: probe, shutdown: async () => {}, addressGeocoder: { close() {} },
  });
  await service.ready;
  await service.store.transaction(next => {
    next.proxies = structuredClone(proxies);
    next.profiles = [
      { id: 'profile_a', proxyId: 'proxy_saved' },
      ...(unsaved ? [{ id: 'profile_b', proxyId: 'proxy_unsaved' }] : []),
    ];
  });
  t.after(async () => { await service.shutdown(); await rm(directory, { recursive: true, force: true }); });
  return { directory, service, state, probeStats, coreStats };
}

test('savedNetworkFromProxyLocation returns the confirmed baseline only for complete saved locations', () => {
  assert.equal(savedNetworkFromProxyLocation(null), null);
  assert.equal(savedNetworkFromProxyLocation({ ...savedLocation, confirmed: false }), null);
  assert.equal(savedNetworkFromProxyLocation({ ...savedLocation, egressIP: '   ' }), null);
  assert.equal(savedNetworkFromProxyLocation({ ...savedLocation, timezone: '', egressTimezone: '' }), null);
  assert.deepEqual(savedNetworkFromProxyLocation(savedLocation), {
    ok: true, ip: '8.8.8.8', country: 'Manila, Philippines', countryCode: 'PH', timezone: 'Asia/Manila',
    latitude: 14.5995, longitude: 120.9842, accuracy: 50000, checkedAt: confirmedAt,
    source: 'saved-config', stale: false,
  });
  const fallback = savedNetworkFromProxyLocation({ ...savedLocation, countryCode: ' ph ', label: '' });
  assert.equal(fallback.country, 'PH');
  assert.equal(fallback.countryCode, 'PH');
});

test('resolveWorkspaceContext reuses a confirmed saved proxy location without probing unless forced', async t => {
  const { service, probeStats, coreStats } = await fixture(t);
  const context = await service.resolveWorkspaceContext('profile_a');
  assert.equal(probeStats.probeCalls, 0);
  assert.equal(probeStats.transportCalls, 0);
  assert.equal(coreStats.ensures, 1, 'the managed proxy route is still prepared');
  assert.equal(context.network.ok, true);
  assert.equal(context.network.source, 'saved-config');
  assert.equal(context.network.stale, false);
  assert.equal(context.network.ip, '8.8.8.8');
  assert.equal(context.network.country, 'Manila, Philippines');
  assert.equal(context.network.countryCode, 'PH');
  assert.equal(context.network.timezone, 'Asia/Manila');
  assert.equal(context.network.latitude, 14.5995);
  assert.equal(context.network.longitude, 120.9842);
  assert.equal(context.network.accuracy, 50000);
  assert.equal(context.network.checkedAt, confirmedAt);
  assert.equal(context.timezone, 'Asia/Manila');
  assert.equal(context.timezoneSource, 'proxy-egress');
  assert.equal(context.locale, 'en-PH');
  assert.deepEqual(context.geolocation, { latitude: 14.5995, longitude: 120.9842, accuracy: 50000 });

  const refreshed = await service.resolveWorkspaceContext('profile_a', { force: true });
  assert.equal(probeStats.probeCalls, 1);
  assert.equal(probeStats.transportCalls, 1);
  assert.equal(coreStats.ensures, 2);
  assert.equal(refreshed.network.source, 'ipwho.is');
  assert.equal(refreshed.network.scope, 'egress');

  await service.resolveWorkspaceContext('profile_a', { force: true });
  assert.equal(probeStats.probeCalls, 2, 'explicit refresh bypasses the fresh probe cache');
  assert.equal(probeStats.transportCalls, 2);
});

test('applicationWorkspaceContext uses saved egress by default and forwards explicit force', async t => {
  const { directory, service, probeStats, coreStats } = await fixture(t);
  const terminal = {
    snapshot: async () => ({ profiles: [{ profileId: 'profile_a', cwd: directory }] }),
    directories: async () => ({ home: directory }),
    languageFor: locale => ({ requested: locale, effective: locale, posix: 'C', fallback: false }),
    childEnvironment: (directories, timezone, _hosts, _privacy, _proxy, locale) => ({ LANG: locale, TZ: timezone }),
  };
  const directoryUsable = async cwd => cwd === directory;

  const context = await applicationWorkspaceContext('profile_a', { service, terminal, directoryUsable });
  assert.equal(probeStats.probeCalls, 0);
  assert.equal(probeStats.transportCalls, 0);
  assert.equal(coreStats.ensures, 1);
  assert.equal(context.network.source, 'saved-config');
  assert.equal(context.network.ip, '8.8.8.8');
  assert.equal(context.profileId, 'profile_a');
  assert.equal(context.cwd, directory);
  assert.equal(context.language.effective, 'en-PH');
  assert.deepEqual(context.environment, { LANG: 'en-PH', TZ: 'Asia/Manila' });

  const refreshed = await applicationWorkspaceContext('profile_a', { service, terminal, directoryUsable, force: true });
  assert.equal(probeStats.probeCalls, 1);
  assert.equal(probeStats.transportCalls, 1);
  assert.equal(coreStats.ensures, 2);
  assert.equal(refreshed.network.source, 'ipwho.is');
});

test('snapshot exposes the saved proxy baseline while startup probing skips it', async t => {
  const { service, probeStats } = await fixture(t, { unsaved: true });
  const snapshot = await service.snapshot();
  const saved = snapshot.proxies.find(proxy => proxy.id === 'proxy_saved');
  const unsaved = snapshot.proxies.find(proxy => proxy.id === 'proxy_unsaved');
  assert.equal(saved.network.source, 'saved-config');
  assert.equal(saved.network.ip, '8.8.8.8');
  assert.equal(saved.network.countryCode, 'PH');
  assert.equal(saved.network.latitude, 14.5995);
  assert.equal(unsaved.network, null);

  await service.checkStartupEgress();
  assert.equal(probeStats.probeCalls, 1, 'only the proxy without a saved confirmed location is probed');
  assert.equal(probeStats.transportCalls, 1);
  assert.equal(service.checkedProxyIds.has('proxy_saved'), false);
  assert.equal(service.checkedProxyIds.has('proxy_unsaved'), true);
});

test('browser launch reuses saved egress without an external network probe', async t => {
  const { service, state, probeStats, coreStats } = await fixture(t);
  service.capture = async () => {};
  const remote = { profiles: structuredClone(state.profiles), groups: [], sessions: [], descriptors: [], defaultEngine: null };
  await service.launchReservedProfile({ profile: structuredClone(state.profiles[0]), remote });
  assert.equal(probeStats.probeCalls, 0);
  assert.equal(probeStats.transportCalls, 0);
  assert.equal(coreStats.ensures, 1);
  assert.equal(service.workspaceContexts.get('profile_a').network.source, 'saved-config');
  assert.ok(state.requests.some(request => request.method === 'POST' && request.route === '/api/sessions'));
});
