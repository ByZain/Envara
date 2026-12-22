import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawn } from 'node:child_process';
import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import {
  mergeRootPFRuleset,
  buildRunAnchorRules,
  buildMihomoTunConfig,
  parsePFEnableToken,
} from '../native/macos-transparent-pf/root-daemon.mjs';
import {
  MacOSTransparentPFRouting,
  buildTransparentPrivacySeatbeltProfile,
  buildTransparentAppLaunchArguments,
  buildTransparentAppEnvironment,
} from '../electron/macos-transparent-pf-routing.mjs';
import { LinkRouter } from '../electron/link-router.mjs';
import { notionTrialErrorHint, safeNotionTrial } from '../src/notion-trial-state.mjs';
import { pfApplicationRegistrationId } from '../native/macos-pf-routing/policy.mjs';

const onlyMac = { skip: process.platform !== 'darwin' };
const helperBin = fileURLToPath(new URL('../build/app-routing/macos-transparent-pf/EnvaraTransparentPF', import.meta.url));
const daemonScript = fileURLToPath(new URL('../build/app-routing/macos-transparent-pf/root-daemon.mjs', import.meta.url));
const mihomoBin = fileURLToPath(new URL('../build/proxy-core/mihomo', import.meta.url));

test('mergeRootPFRuleset preserves lo0 (skip) and host anchors, validates with real pfctl -n, and rejects ALL/en/utun skip', onlyMac, () => {
  const merged = mergeRootPFRuleset({
    filterText: 'scrub-anchor "com.apple/*" all\ndummynet-anchor "com.apple/*" all\nanchor "com.apple/*" all\n',
    natText: 'nat-anchor "com.apple/*" all\nrdr-anchor "com.apple/*" all\n',
    interfacesText: 'ALL\nen0\nlo0 (skip)\nutun0\nutun8\n',
  });
  assert.equal(merged.ok, true);
  assert.equal(merged.changed, true);
  assert.ok(merged.ruleset.includes('set skip on lo0\n'));
  assert.ok(merged.ruleset.includes('anchor "io.envara.app/*"\nanchor "com.apple/*" all'));

  // Dry-run validate with actual macOS /sbin/pfctl -n -f -
  execFileSync('/sbin/pfctl', ['-n', '-f', '-'], { input: merged.ruleset, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] });

  // Idempotent when anchor is already present.
  const second = mergeRootPFRuleset({
    filterText: 'scrub-anchor "com.apple/*" all\nanchor "io.envara.app/*" all\nanchor "com.apple/*" all\n',
    natText: '',
    interfacesText: 'ALL\nen0\nlo0 (skip)\n',
  });
  assert.deepEqual(second, { ok: true, changed: false, ruleset: null });

  // Rejects ALL/en/utun skip.
  for (const skipped of ['ALL (skip)\nen0\nlo0\n', 'en (skip)\nlo0\n', 'utun (skip)\nlo0\n']) {
    const res = mergeRootPFRuleset({ filterText: 'anchor "com.apple/*" all\n', natText: '', interfacesText: skipped });
    assert.equal(res.ok, false);
  }
});

test('buildRunAnchorRules produces valid pfctl syntax for live route-to and deny-only modes', onlyMac, () => {
  const liveRules = buildRunAnchorRules({ gid: 7105, utun: 'utun9', ipv4: '198.18.10.1' });
  const parsed = execFileSync('/sbin/pfctl', ['-v', '-n', '-f', '-'], { input: liveRules, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] });
  assert.ok(parsed.includes('route-to (utun9 198.18.10.1)'));
  assert.ok(parsed.includes('group = 7105'));
  assert.ok(parsed.includes('inet6 proto tcp'));

  const denyRules = buildRunAnchorRules({ gid: 7105, denyOnly: true });
  execFileSync('/sbin/pfctl', ['-n', '-f', '-'], { input: denyRules, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] });

  assert.equal(parsePFEnableToken('pf enabled\nToken : 1234567890123456\n'), '1234567890123456');
});

test('buildMihomoTunConfig passes real mihomo -t validation with SNI sniffer enabled', onlyMac, async t => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'envara-tpf-mihomo-'));
  t.after(() => rm(tmp, { recursive: true, force: true }));
  const cfgPath = path.join(tmp, 'config.json');
  const cfg = buildMihomoTunConfig({
    utun: 'utun99',
    ipv4: '198.18.22.1',
    route: { host: '127.0.0.1', port: 10808, username: 'u', password: 'p' },
  });
  assert.equal(cfg.sniffer.enable, true);
  assert.equal(cfg.sniffer['parse-pure-ip'], true);
  assert.equal(cfg.sniffer['override-destination'], true);
  await writeFile(cfgPath, `${JSON.stringify(cfg)}\n`);
  const out = execFileSync(mihomoBin, ['-t', '-d', tmp, '-f', cfgPath], { encoding: 'utf8' });
  assert.ok(out.includes('test is successful'));
});

test('transparent launch emits zero proxy flags/env vars and privacy Seatbelt blocks hardware UUIDs', onlyMac, async () => {
  const paths = {
    home: '/tmp/data/Home',
    userData: '/tmp/data/UserData',
    userDataAlias: '/tmp/a/u',
    cache: '/tmp/data/Cache',
    tempAlias: '/tmp/a/t',
    extensions: '/tmp/data/Extensions',
    sharedData: '/tmp/data/Home/.vscode-shared',
  };
  const claudeArgs = buildTransparentAppLaunchArguments({
    executablePath: '/Applications/Claude.app/Contents/MacOS/Claude',
    bundleIdentifier: 'com.anthropic.claudefordesktop',
    paths,
  });
  assert.ok(!claudeArgs.some(a => /^--(?:proxy-server|proxy-bypass-list|host-resolver-rules)=/.test(a)));
  assert.ok(claudeArgs.includes('--user-data-dir=/tmp/data/UserData'));
  assert.ok(claudeArgs.includes('--force-webrtc-ip-handling-policy=disable_non_proxied_udp'));

  const env = buildTransparentAppEnvironment({
    paths,
    timezone: 'Pacific/Honolulu',
    locale: 'en-US',
    profileId: 'prof_hawaii',
    applicationId: 'app_claude',
    username: 'tester',
  });
  for (const forbidden of ['HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy', 'NO_PROXY', 'no_proxy']) {
    assert.equal(Object.hasOwn(env, forbidden), false, `must not expose ${forbidden}`);
  }
  assert.equal(env.TZ, 'Pacific/Honolulu');

  // Verify real sandbox-exec blocks hardware UUID/serial under the privacy profile.
  const profile = buildTransparentPrivacySeatbeltProfile();
  const uuidOut = execFileSync('/usr/bin/sandbox-exec', ['-p', profile, '/usr/sbin/sysctl', '-n', 'kern.uuid'], { encoding: 'utf8' }).trim();
  const ioregOut = execFileSync('/usr/bin/sandbox-exec', ['-p', profile, '/usr/sbin/ioreg', '-rd1', '-c', 'IOPlatformExpertDevice'], { encoding: 'utf8' });
  assert.equal(uuidOut, '');
  assert.ok(!ioregOut.includes('IOPlatformUUID') && !ioregOut.includes('IOPlatformSerialNumber'));

  // Verify compiled EnvaraTransparentPF --kill-gid 7999 0 works unprivileged.
  const killOut = JSON.parse(execFileSync(helperBin, ['--kill-gid', '7999', '0'], { encoding: 'utf8' }).trim());
  assert.equal(killOut.count, 0);
});

test('MacOSTransparentPFRouting runs clean start/stop lifecycle, prepares Keychain, routes links, and handles auth cancellation', onlyMac, async t => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'envara-tpf-mgr-'));
  t.after(() => rm(tmp, { recursive: true, force: true }));
  const dataRoot = path.join(tmp, 'attached-app-data');
  const aliasRoot = path.join(tmp, 'aliases');
  const fakeApp = path.join(tmp, 'Claude.app');
  const fakeExec = path.join(fakeApp, 'Contents/MacOS/Claude');
  await mkdir(path.dirname(fakeExec), { recursive: true });
  await writeFile(fakeExec, '#!/bin/sh\nexit 0\n', { mode: 0o755 });

  let simulateAuthCancel = true;
  const daemonRequests = [];
  const preparedHomes = [];
  const mockDaemon = {
    alive: false,
    isAlive() { return this.alive; },
    async ensureConnected() {
      if (simulateAuthCancel) throw Object.assign(new Error('canceled'), { code: 'APPLICATION_ROUTING_AUTHORIZATION_CANCELED' });
      this.alive = true;
    },
    async request(payload) {
      daemonRequests.push(payload);
      if (payload.op === 'start') return { ok: true, runId: payload.runId, pid: 44444, gid: 7100, utun: 'utun9', ipv4: '198.18.1.1' };
      if (payload.op === 'stop') return { ok: true, cleaned: true };
      return { ok: true };
    },
    async close() { this.alive = false; },
  };

  const routing = new MacOSTransparentPFRouting({
    dataRoot,
    aliasRoot,
    helperPath: helperBin,
    daemonScript,
    nodePath: process.execPath,
    mihomoPath: mihomoBin,
    daemonClient: mockDaemon,
    prepareKeychain: async ({ home }) => { preparedHomes.push(home); return { status: 'ready', changed: true }; },
    inspectApplication: async () => ({ path: fakeApp, executablePath: fakeExec, identity: 'bundle:com.anthropic.claudefordesktop', name: 'Claude' }),
    inspectCompatibility: async () => ({ supported: true, adapter: 'chromium-front' }),
    verifyUpstream: async () => {},
    exec: (_file, _args, _opts, cb) => cb(null, ''),
  });
  t.after(() => routing.shutdown());

  assert.deepEqual(await routing.controlledNotionTrialAvailability(), { controlledNotionTrialAvailable: true, errorCode: null });

  const req = {
    application: { id: 'app_claude', profileId: 'prof_hawaii', path: fakeApp, executablePath: fakeExec, identity: 'bundle:com.anthropic.claudefordesktop', args: [] },
    context: {
      profileId: 'prof_hawaii',
      cwd: tmp,
      timezone: 'Pacific/Honolulu',
      locale: 'en-US',
      network: { ok: true, ip: '198.51.100.2' },
      proxyEndpoint: { protocol: 'socks5', host: '127.0.0.1', port: 10808, username: 'u', password: 'p' },
    },
    activationAuthorized: true,
  };

  // 1. Auth cancellation fails cleanly with clear hint and zero uncertain cleanup.
  await assert.rejects(() => routing.controlledNotionTrial(req), { code: 'APPLICATION_ROUTING_AUTHORIZATION_CANCELED' });
  assert.ok(notionTrialErrorHint('APPLICATION_ROUTING_AUTHORIZATION_CANCELED')?.includes('取消'));
  const canceledSnap = safeNotionTrial({ id: 'app_claude', notionTrial: routing.controlledNotionTrialSnapshot({ applicationId: 'app_claude' }) });
  assert.equal(canceledSnap?.errorCode, 'APPLICATION_ROUTING_AUTHORIZATION_CANCELED');
  assert.equal(canceledSnap?.cleanupUncertain, false);

  // 2. Authorized launch reaches running with zero proxy env/flags, maps LinkRouter, and cleans up on stop.
  simulateAuthCancel = false;
  const runPromise = routing.controlledNotionTrial(req);
  for (let i = 0; i < 40; i++) {
    if (routing.controlledNotionTrialSnapshot({ applicationId: 'app_claude' }).phase === 'running') break;
    await new Promise(r => setTimeout(r, 25));
  }
  assert.equal(routing.controlledNotionTrialSnapshot({ applicationId: 'app_claude' }).phase, 'running');
  assert.ok(preparedHomes.length >= 1 && preparedHomes.at(-1).endsWith('/Home'));
  const startReq = daemonRequests.find(r => r.op === 'start');
  assert.ok(startReq);
  assert.equal(startReq.env.HTTP_PROXY, undefined);
  assert.equal(startReq.env.HTTPS_PROXY, undefined);
  assert.ok(!startReq.args.some(a => a.includes('--proxy-server')));

  const regId = pfApplicationRegistrationId(fakeApp);
  assert.equal(routing.activePidForRegistration(regId), 44444);

  const opened = [];
  const router = new LinkRouter({
    service: {
      snapshot: async () => ({ profiles: [{ id: 'prof_hawaii', name: '夏威夷1', proxyId: 'px1' }], proxies: [{ id: 'px1' }] }),
      openProfileLink: async ({ id, url }) => { opened.push({ profileId: id, url }); },
    },
    applications: { snapshot: async () => ({ applications: [req.application] }) },
    terminal: { linkBrowser: () => null },
    openDefault: async () => { throw new Error('must not open outside'); },
    registrationRoot: '/Library/PrivilegedHelperTools/io.envara.pf-apps',
    activeManagedRegistrations: () => routing.activeManagedRegistrations(),
    ps: async () => ({ stdout: `44444 1 ${fakeExec}\n44445 44444 ${fakeExec} Helper\n` }),
  });
  await router.openFromProcess({ pid: 44445, url: 'https://claude.ai/login' });
  assert.deepEqual(opened, [{ profileId: 'prof_hawaii', url: 'https://claude.ai/login' }]);

  const stopped = await routing.stopControlledNotionTrial({ applicationId: 'app_claude' });
  const finished = await runPromise;
  assert.equal(stopped.phase, 'cleaned');
  assert.equal(finished.cleanupComplete, true);
  assert.equal(routing.activePidForRegistration(regId), null);
});
