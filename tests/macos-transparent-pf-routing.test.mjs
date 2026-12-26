import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { EventEmitter } from 'node:events';
import { PassThrough } from 'node:stream';
import { execFileSync } from 'node:child_process';
import { mkdtemp, mkdir, readFile, writeFile, rm } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { TransparentTunRootDaemon } from '../native/macos-transparent-pf/root-daemon.mjs';
import {
  MacOSTransparentPFRouting,
  buildTransparentPrivacySeatbeltProfile,
  buildTransparentAppLaunchArguments,
  buildTransparentAppEnvironment,
} from '../electron/macos-transparent-pf-routing.mjs';
import { LinkRouter } from '../electron/link-router.mjs';
import { publicApplicationRoutingStatus } from '../electron/application-routing.mjs';
import { notionTrialErrorHint, safeNotionTrial } from '../src/notion-trial-state.mjs';
import { pfApplicationRegistrationId } from '../native/macos-pf-routing/policy.mjs';

const onlyMac = { skip: process.platform !== 'darwin' };
const helperBin = fileURLToPath(new URL('../build/app-routing/macos-transparent-pf/EnvaraTransparentPF', import.meta.url));
const tunRouterBin = fileURLToPath(new URL('../build/app-routing/macos-transparent-pf/EnvaraTunRouter', import.meta.url));
const daemonScript = fileURLToPath(new URL('../build/app-routing/macos-transparent-pf/root-daemon.mjs', import.meta.url));
const daemonSource = fileURLToPath(new URL('../native/macos-transparent-pf/root-daemon.mjs', import.meta.url));
const tunRouterSourceDir = fileURLToPath(new URL('../native/macos-transparent-pf/tun-router', import.meta.url));

test('zero-PF daemon never invokes pfctl or installs PF group rules', async () => {
  const src = await readFile(daemonSource, 'utf8');
  assert.equal(src.includes('/sbin/pfctl'), false, 'must not call pfctl');
  assert.equal(src.includes('route-to ('), false, 'must not construct PF route-to rules');
});

test('EnvaraTunRouter Go test suite passes and unprivileged invocation fails closed with ROOT_REQUIRED', onlyMac, () => {
  execFileSync('go', ['test', '-tags', 'with_gvisor', './...'], { cwd: tunRouterSourceDir, encoding: 'utf8' });
  let failed = false;
  try {
    execFileSync(tunRouterBin, [], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
  } catch (err) {
    failed = true;
    assert.equal(err.status, 126);
    const parsed = JSON.parse(String(err.stdout || '').trim());
    assert.equal(parsed.code, 'ROOT_REQUIRED');
  }
  assert.equal(failed, true);
});

test('TransparentTunRootDaemon orders add-gid -> spawn -> block-gid -> kill -> remove-gid -> router shutdown', async () => {
  const ops = [];
  const emitted = [];
  let appChild = null;
  let routerChild = null;
  const killedSignals = [];

  const fakeSpawn = (cmd, args) => {
    const child = new EventEmitter();
    child.pid = cmd === '/fake/EnvaraTunRouter' ? 50001 : 50002;
    child.exitCode = null;
    child.signalCode = null;
    child.killed = false;
    child.kill = sig => {
      child.killed = true;
      child.signalCode = sig;
      child.emit('exit', null, sig);
      child.emit('close', null, sig);
    };

    if (cmd === '/fake/EnvaraTunRouter') {
      routerChild = child;
      child.stdin = new PassThrough();
      child.stdout = new PassThrough();
      let buf = '';
      child.stdin.on('data', chunk => {
        buf += chunk.toString('utf8');
        let idx;
        while ((idx = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, idx).trim();
          buf = buf.slice(idx + 1);
          if (!line) continue;
          const msg = JSON.parse(line);
          ops.push(msg.op);
          child.stdout.write(`${JSON.stringify({ type: 'reply', id: msg.id, ok: true, result: { ok: true } })}\n`);
          if (msg.op === 'shutdown') {
            child.exitCode = 0;
            child.emit('exit', 0, null);
            child.emit('close', 0, null);
          }
        }
      });
      queueMicrotask(() => {
        child.stdout.write(`${JSON.stringify({ type: 'ready', utun: 'utun12', defaultIf: 'en0' })}\n`);
      });
    } else {
      appChild = child;
      ops.push(`spawn:${args[0]}`);
    }
    return child;
  };

  const fakeRun = async (file, args) => {
    if (file === '/usr/bin/dscl') return { ok: true, code: 0, stdout: 'staff 20\n', stderr: '' };
    if (args[0] === '--kill-gid') {
      const sig = args[2];
      if (sig !== '0') {
        killedSignals.push(sig);
        ops.push(`kill:${sig}`);
      }
      return { ok: true, code: 0, stdout: JSON.stringify({ count: 0 }), stderr: '' };
    }
    return { ok: true, code: 0, stdout: '', stderr: '' };
  };

  const daemon = new TransparentTunRootDaemon('/fake/EnvaraTransparentPF', {
    spawn: fakeSpawn,
    run: fakeRun,
    emit: msg => emitted.push(msg),
    defaultTunRouter: '/fake/EnvaraTunRouter',
  });

  const started = await daemon.handleStart({
    runId: 'run-1',
    uid: 501,
    cwd: '/tmp',
    executable: '/usr/bin/sandbox-exec',
    args: ['-p', '(version 1)(allow default)', '/Applications/Claude.app/Contents/MacOS/Claude'],
    env: { HOME: '/tmp/home' },
    tunRouterPath: '/fake/EnvaraTunRouter',
    route: { host: '127.0.0.1', port: 10808, username: 'u', password: 'p' },
  });
  assert.equal(started.ok, true);
  assert.equal(started.gid, 7100);
  assert.equal(started.utun, 'utun12');
  assert.ok(appChild && routerChild);

  const stopped = await daemon.cleanupRun('run-1', 'stopped', null, { notify: false });
  assert.deepEqual(stopped, { ok: true, cleaned: true });
  assert.deepEqual(ops, ['add-gid', 'spawn:--spawn-gid', 'block-gid', 'kill:SIGTERM', 'remove-gid', 'shutdown']);
  assert.deepEqual(killedSignals, ['SIGTERM']);
  assert.equal(daemon.router.isAlive(), false);
  assert.equal(emitted.length, 0);

  // Unexpected TUN router crash must SIGKILL the managed GID immediately (zero SIGTERM grace window).
  ops.length = 0;
  killedSignals.length = 0;
  await daemon.handleStart({
    runId: 'run-2',
    uid: 501,
    cwd: '/tmp',
    executable: '/usr/bin/sandbox-exec',
    args: ['-p', '(version 1)(allow default)', '/Applications/Claude.app/Contents/MacOS/Claude'],
    env: { HOME: '/tmp/home' },
    tunRouterPath: '/fake/EnvaraTunRouter',
    route: { host: '127.0.0.1', port: 10808, username: 'u', password: 'p' },
  });
  routerChild.exitCode = 1;
  routerChild.emit('close', 1, null);
  for (let i = 0; i < 40 && emitted.length === 0; i++) {
    await new Promise(r => setTimeout(r, 15));
  }
  assert.equal(emitted.length, 1);
  assert.equal(emitted[0].reason, 'tun-router-exited');
  assert.deepEqual(killedSignals, ['SIGKILL']);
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
  assert.ok(claudeArgs.includes('--no-sandbox'));
  assert.ok(claudeArgs.includes('--disable-features=AsyncDns'));
  assert.ok(claudeArgs.includes('--disable-quic'));
  assert.ok(claudeArgs.includes('--deny-permission-prompts'));
  assert.ok(claudeArgs.includes('--lang=en-US'));
  assert.equal(claudeArgs[claudeArgs.indexOf('-AppleLanguages') + 1], '(en-US)');
  assert.equal(claudeArgs[claudeArgs.indexOf('-AppleLocale') + 1], 'en_US');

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

test('transparent launch hardening denies hardware, Wi-Fi, Bluetooth and location channels and normalizes locale', () => {
  const profile = buildTransparentPrivacySeatbeltProfile();
  for (const expected of [
    '(deny mach-lookup (global-name "com.apple.nsurlsessiond") (global-name "com.apple.nsurlsessiond-launchondemand"))',
    '(deny iokit-get-properties (iokit-property "IOPlatformSerialNumber" "IOPlatformUUID"))',
    '(deny iokit-get-properties (iokit-property "IOMACAddress"))',
    '(deny iokit-get-properties (iokit-property "local-mac-address"))',
    '(deny syscall-unix (syscall-number SYS_gethostuuid))',
    '(deny sysctl-read (sysctl-name "kern.uuid"))',
    '(global-name "com.apple.CoreLocation.agent")',
    '(global-name "com.apple.locationd.desktop.registration")',
    '(global-name "com.apple.locationd.desktop.synchronous")',
    '(global-name "com.apple.locationd.desktop.agent")',
    '(global-name "com.apple.locationd.desktop.spi")',
    '(global-name "com.apple.locationd.registration")',
    '(global-name "com.apple.locationd.synchronous")',
    '(global-name "com.apple.airportd")',
    '(global-name "com.apple.wifi.WiFiAgent")',
    '(global-name "com.apple.wifip2pd")',
    '(global-name "com.apple.WiFiVelocityAgent")',
    '(global-name "com.apple.bluetoothd")',
    '(global-name "com.apple.server.bluetooth.classic.xpc")',
    '(global-name "com.apple.server.bluetooth.le.att.xpc")',
    '(global-name "com.apple.geod")',
    '(global-name "com.apple.routined.registration")',
    '(global-name "com.apple.CoreRoutine.registration")',
  ]) {
    assert.ok(profile.includes(expected), `missing profile rule ${expected}`);
  }

  const paths = {
    home: '/tmp/data/Home',
    userData: '/tmp/data/UserData',
    userDataAlias: '/tmp/a/u',
    cache: '/tmp/data/Cache',
    tempAlias: '/tmp/a/t',
    extensions: '/tmp/data/Extensions',
    sharedData: '/tmp/data/Home/.vscode-shared',
  };
  const baseArgs = {
    executablePath: '/Applications/Claude.app/Contents/MacOS/Claude',
    bundleIdentifier: 'com.anthropic.claudefordesktop',
    paths,
  };
  const assertLocaleArgs = (args, bcp47, underscore) => {
    for (const required of ['--no-proxy-server', '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
      '--no-sandbox', '--disable-features=AsyncDns', '--disable-quic', '--deny-permission-prompts',
      '--user-data-dir=/tmp/data/UserData', '--disk-cache-dir=/tmp/data/Cache', `--lang=${bcp47}`]) {
      assert.ok(args.includes(required), `missing launch arg ${required}`);
    }
    assert.equal(args[args.indexOf('-AppleLanguages') + 1], `(${bcp47})`);
    assert.equal(args[args.indexOf('-AppleLocale') + 1], underscore);
    assert.ok(!args.some(arg => /^--(?:proxy-server|proxy-bypass-list|host-resolver-rules)=/.test(arg)));
  };

  assertLocaleArgs(buildTransparentAppLaunchArguments(baseArgs), 'en-US', 'en_US');
  assertLocaleArgs(buildTransparentAppLaunchArguments({ ...baseArgs, locale: 'ja-JP' }), 'ja-JP', 'ja_JP');
  assertLocaleArgs(buildTransparentAppLaunchArguments({ ...baseArgs, locale: 'en-GB' }), 'en-GB', 'en_GB');
  assertLocaleArgs(buildTransparentAppLaunchArguments({ ...baseArgs, locale: 'zh-hant-tw' }), 'zh-Hant-TW', 'zh_Hant_TW');
  assertLocaleArgs(buildTransparentAppLaunchArguments({ ...baseArgs, locale: 'en_us' }), 'en-US', 'en_US');
  for (const invalid of [null, undefined, '', 'not a locale', 'en-US; rm -rf /', 'en-US"', '../en-US', 'en_US/../../x']) {
    assertLocaleArgs(buildTransparentAppLaunchArguments({ ...baseArgs, locale: invalid }), 'en-US', 'en_US');
  }

  const vscodeArgs = buildTransparentAppLaunchArguments({
    executablePath: '/Applications/Visual Studio Code.app/Contents/MacOS/Electron',
    bundleIdentifier: 'com.microsoft.VSCode',
    paths,
    locale: 'en-GB',
  });
  assert.ok(vscodeArgs.includes('--user-data-dir=/tmp/a/u'));
  assert.ok(vscodeArgs.includes('--extensions-dir=/tmp/data/Extensions'));
  assert.ok(vscodeArgs.includes('--shared-data-dir=/tmp/data/Home/.vscode-shared'));
  assert.ok(vscodeArgs.includes('--lang=en-GB'));

  const env = buildTransparentAppEnvironment({ paths, timezone: 'Asia/Tokyo', locale: 'ja-JP', profileId: 'prof_1', applicationId: 'app_1', username: 'tester' });
  assert.equal(env.LANG, 'ja_JP.UTF-8');
  assert.equal(env.LC_CTYPE, 'ja_JP.UTF-8');
  assert.equal(env.LC_ALL, 'ja_JP.UTF-8');

  const scriptLocaleEnv = buildTransparentAppEnvironment({
    paths,
    timezone: 'Asia/Shanghai',
    locale: 'zh-Hans-CN',
    profileId: 'prof_2',
    applicationId: 'app_2',
    username: 'demo',
  });
  assert.equal(scriptLocaleEnv.LANG, 'zh_CN.UTF-8');

  const bareLangEnv = buildTransparentAppEnvironment({
    paths,
    timezone: 'UTC',
    locale: 'en',
    profileId: 'prof_3',
    applicationId: 'app_3',
    username: 'demo',
  });
  assert.equal(bareLangEnv.LANG, 'en_US.UTF-8');
  assert.equal(env.ENVARA_BROWSER_LOCALE, 'ja-JP');

  const fallbackEnv = buildTransparentAppEnvironment({ paths, timezone: 'UTC', locale: null, profileId: 'prof_1', applicationId: 'app_1', username: 'tester' });
  assert.equal(fallbackEnv.LANG, 'en_US.UTF-8');
  assert.equal(fallbackEnv.LC_CTYPE, 'en_US.UTF-8');
  assert.equal(fallbackEnv.LC_ALL, 'en_US.UTF-8');
  assert.equal(Object.hasOwn(fallbackEnv, 'ENVARA_BROWSER_LOCALE'), false);

  const invalidEnv = buildTransparentAppEnvironment({ paths, timezone: 'UTC', locale: 'en-US; id', profileId: 'prof_1', applicationId: 'app_1', username: 'tester' });
  assert.equal(invalidEnv.LANG, 'en_US.UTF-8');
  assert.equal(invalidEnv.LC_ALL, 'en_US.UTF-8');
});

test('MacOSTransparentPFRouting snapshot clears stale active and uncertain cleanup after the daemon exits', async t => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'envara-tpf-snapshot-'));
  t.after(() => rm(tmp, { recursive: true, force: true }));
  let daemonAlive = true;
  const routing = new MacOSTransparentPFRouting({
    dataRoot: tmp,
    daemonClient: { isAlive: () => daemonAlive, close: async () => {} },
  });
  t.after(() => routing.shutdown());

  const archived = {
    applicationId: 'app_cleanup',
    profileId: 'prof_1',
    runId: 'run_cleanup',
    environmentId: 'env_1',
    active: true,
    phase: 'cleanup-required',
    staged: true,
    resumed: true,
    cleanupComplete: false,
    cleanupUncertain: true,
    cleanupRetryable: true,
    lifecyclePassed: false,
    errorCode: 'APPLICATION_APP_CLEANUP_UNCONFIRMED',
    initialFailure: null,
    cleanupFailure: { stage: 'cleanup', code: 'APPLICATION_APP_CLEANUP_UNCONFIRMED' },
    events: [],
    ready: false, protected: false, productionReady: false, genericApplicationRouting: false, udpSupported: false,
  };
  routing.lastStateByApp.set('app_cleanup', archived);
  routing.latestApplicationId = 'app_cleanup';

  // An archived entry never reports active outside this.runs, even while the daemon is alive.
  const whileAlive = routing.controlledNotionTrialSnapshot({ applicationId: 'app_cleanup' });
  assert.equal(whileAlive.active, false);
  assert.equal(whileAlive.cleanupUncertain, true);
  assert.deepEqual(whileAlive.cleanupFailure, { stage: 'cleanup', code: 'APPLICATION_APP_CLEANUP_UNCONFIRMED' });
  assert.equal(archived.active, true, 'snapshot must not mutate the archived state');
  assert.equal(archived.cleanupUncertain, true, 'snapshot must not mutate the archived state');

  const primaryWhileAlive = routing.controlledNotionTrialSnapshot();
  assert.equal(primaryWhileAlive.applicationId, 'app_cleanup');
  assert.equal(primaryWhileAlive.active, false);
  assert.equal(primaryWhileAlive.cleanupUncertain, true);

  // A live run reports its stored state until it leaves this.runs.
  routing.runs.set('app_live', { state: { ...archived, applicationId: 'app_live', active: true, cleanupUncertain: true } });
  const liveWhileAlive = routing.controlledNotionTrialSnapshot({ applicationId: 'app_live' });
  assert.equal(liveWhileAlive.active, true);
  assert.equal(liveWhileAlive.cleanupUncertain, true);
  routing.runs.delete('app_live');

  // Once the elevated daemon exits, stale quit-blocking uncertainty clears while diagnostics stay.
  daemonAlive = false;
  const afterExit = routing.controlledNotionTrialSnapshot({ applicationId: 'app_cleanup' });
  assert.equal(afterExit.active, false);
  assert.equal(afterExit.cleanupUncertain, false);
  assert.equal(afterExit.phase, 'cleanup-required');
  assert.deepEqual(afterExit.cleanupFailure, { stage: 'cleanup', code: 'APPLICATION_APP_CLEANUP_UNCONFIRMED' });

  const primaryAfterExit = routing.controlledNotionTrialSnapshot();
  assert.equal(primaryAfterExit.applicationId, 'app_cleanup');
  assert.equal(primaryAfterExit.active, false);
  assert.equal(primaryAfterExit.cleanupUncertain, false);
  assert.equal(archived.cleanupUncertain, true, 'snapshot must not mutate the archived state');
});

test('MacOSTransparentPFRouting keeps lastStateByApp bounded while preserving running entries', async t => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'envara-tpf-state-cap-'));
  t.after(() => rm(tmp, { recursive: true, force: true }));
  const routing = new MacOSTransparentPFRouting({
    dataRoot: tmp,
    daemonClient: { isAlive: () => false, close: async () => {} },
  });
  t.after(() => routing.shutdown());
  const stateFor = applicationId => ({ applicationId, active: false, phase: 'cleaned', events: [] });

  const runningState = stateFor('app_running');
  routing.runs.set('app_running', { state: runningState });
  routing.rememberLastState('app_running', runningState);

  for (let i = 0; i < 100; i += 1) {
    routing.rememberLastState(`app_${i}`, stateFor(`app_${i}`));
  }

  assert.equal(routing.lastStateByApp.size, 64);
  assert.equal(routing.lastStateByApp.has('app_running'), true);
  assert.equal(routing.lastStateByApp.has('app_99'), true);
  assert.equal(routing.lastStateByApp.has('app_0'), false);
  assert.equal(routing.lastStateByApp.has('app_36'), false);
  assert.equal(routing.lastStateByApp.has('app_37'), true);

  // Re-setting an existing application refreshes its recency instead of keeping it oldest.
  routing.rememberLastState('app_40', stateFor('app_40'));
  routing.rememberLastState('app_100', stateFor('app_100'));
  assert.equal(routing.lastStateByApp.size, 64);
  assert.equal(routing.lastStateByApp.has('app_40'), true);
  assert.equal(routing.lastStateByApp.has('app_37'), false);
  assert.equal(routing.lastStateByApp.has('app_100'), true);
  assert.equal(routing.lastStateByApp.has('app_running'), true);
});

test('MacOSTransparentPFRouting runs clean start/stop lifecycle with EnvaraTunRouter, prepares Keychain, routes links, and handles auth cancellation', onlyMac, async t => {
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
      if (payload.op === 'start') return { ok: true, runId: payload.runId, pid: 44444, gid: 7100, utun: 'utun9', defaultIf: 'en0' };
      if (payload.op === 'stop') return { ok: true, cleaned: true };
      return { ok: true };
    },
    async close() { this.alive = false; },
  };

  const routing = new MacOSTransparentPFRouting({
    dataRoot,
    aliasRoot,
    helperPath: helperBin,
    tunRouterPath: tunRouterBin,
    daemonScript,
    nodePath: process.execPath,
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
  assert.equal(startReq.tunRouterPath, tunRouterBin);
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

test('competing global TUN VPN is surfaced in status, blocks pre-launch, and SIGKILLs immediately on runtime conflict', onlyMac, async t => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'envara-tun-conflict-'));
  t.after(() => rm(tmp, { recursive: true, force: true }));
  const dataRoot = path.join(tmp, 'attached-app-data');
  const aliasRoot = path.join(tmp, 'aliases');
  const fakeApp = path.join(tmp, 'Claude.app');
  const fakeExec = path.join(fakeApp, 'Contents/MacOS/Claude');
  await mkdir(path.dirname(fakeExec), { recursive: true });
  await writeFile(fakeExec, '#!/bin/sh\nexit 0\n', { mode: 0o755 });

  let conflictResult = { conflict: true, interface: 'utun9', destination: '0.0.0.0/1', reason: 'competing-tun-vpn' };
  let connectedCalls = 0;
  let daemonOnRunEnded = null;
  const mockDaemon = {
    isAlive() { return true; },
    async ensureConnected() { connectedCalls++; },
    async request(payload) {
      if (payload.op === 'start') return { ok: true, runId: payload.runId, pid: 55555, gid: 7100, utun: 'utun12', defaultIf: 'en0' };
      return { ok: true, cleaned: true };
    },
    async close() {},
  };

  const routing = new MacOSTransparentPFRouting({
    dataRoot,
    aliasRoot,
    helperPath: helperBin,
    tunRouterPath: tunRouterBin,
    daemonScript,
    nodePath: process.execPath,
    daemonClient: mockDaemon,
    checkTunConflict: async () => conflictResult,
    inspectApplication: async () => ({ path: fakeApp, executablePath: fakeExec, identity: 'bundle:com.anthropic.claudefordesktop', name: 'Claude' }),
    inspectCompatibility: async () => ({ supported: true, adapter: 'chromium-front' }),
    verifyUpstream: async () => {},
    exec: (_file, _args, _opts, cb) => cb(null, ''),
  });
  daemonOnRunEnded = event => routing.handleDaemonRunEnded(event);
  t.after(() => routing.shutdown());

  // 1. status() + publicApplicationRoutingStatus preserve tunConflict for UI banner.
  const rawStatus = await routing.status();
  assert.deepEqual(rawStatus.tunConflict, { detected: true, interface: 'utun9', destination: '0.0.0.0/1', reason: 'competing-tun-vpn' });
  const pub = publicApplicationRoutingStatus(rawStatus, 'darwin');
  assert.deepEqual(pub.tunConflict, rawStatus.tunConflict);
  assert.ok(notionTrialErrorHint('APPLICATION_TUN_CONFLICT')?.includes('全局 TUN VPN'));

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

  // 2. Pre-launch check refuses before requesting admin authorization.
  await assert.rejects(() => routing.controlledNotionTrial(req), { code: 'APPLICATION_TUN_CONFLICT' });
  assert.equal(connectedCalls, 0);

  // 3. Runtime route-conflict ends the run in failed state with APPLICATION_TUN_CONFLICT.
  conflictResult = { conflict: false };
  const runPromise = routing.controlledNotionTrial(req);
  for (let i = 0; i < 40; i++) {
    if (routing.controlledNotionTrialSnapshot({ applicationId: 'app_claude' }).phase === 'running') break;
    await new Promise(r => setTimeout(r, 25));
  }
  const activeSnap = routing.controlledNotionTrialSnapshot({ applicationId: 'app_claude' });
  assert.equal(activeSnap.phase, 'running');
  daemonOnRunEnded({ runId: activeSnap.runId, reason: 'route-conflict', code: 'APPLICATION_TUN_CONFLICT', cleaned: true, conflictInterface: 'utun9' });
  const finished = await runPromise;
  assert.equal(finished.phase, 'failed');
  assert.equal(finished.errorCode, 'APPLICATION_TUN_CONFLICT');
  assert.equal(finished.cleanupComplete, true);
  const safe = safeNotionTrial({ id: 'app_claude', notionTrial: finished });
  assert.equal(safe?.errorCode, 'APPLICATION_TUN_CONFLICT');
});

test('TransparentTunRootDaemon pushes set-direct-rules before add-gid and supports live updates', async () => {
  const routerMessages = [];
  const ops = [];

  const fakeSpawn = (cmd, args) => {
    const child = new EventEmitter();
    child.pid = cmd === '/fake/EnvaraTunRouter' ? 60001 : 60002;
    child.exitCode = null;
    child.signalCode = null;
    child.killed = false;
    child.kill = sig => {
      child.killed = true;
      child.signalCode = sig;
      child.emit('exit', null, sig);
      child.emit('close', null, sig);
    };

    if (cmd === '/fake/EnvaraTunRouter') {
      child.stdin = new PassThrough();
      child.stdout = new PassThrough();
      let buf = '';
      child.stdin.on('data', chunk => {
        buf += chunk.toString('utf8');
        let idx;
        while ((idx = buf.indexOf('\n')) >= 0) {
          const line = buf.slice(0, idx).trim();
          buf = buf.slice(idx + 1);
          if (!line) continue;
          const msg = JSON.parse(line);
          routerMessages.push(msg);
          ops.push(msg.op);
          child.stdout.write(`${JSON.stringify({ type: 'reply', id: msg.id, ok: true, result: { ok: true } })}\n`);
          if (msg.op === 'shutdown') {
            child.exitCode = 0;
            child.emit('exit', 0, null);
            child.emit('close', 0, null);
          }
        }
      });
      queueMicrotask(() => {
        child.stdout.write(`${JSON.stringify({ type: 'ready', utun: 'utun14', defaultIf: 'en0' })}\n`);
      });
    } else {
      ops.push(`spawn:${args[0]}`);
    }
    return child;
  };

  const fakeRun = async (file, args) => {
    if (file === '/usr/bin/dscl') return { ok: true, code: 0, stdout: 'staff 20\n', stderr: '' };
    if (args[0] === '--kill-gid') return { ok: true, code: 0, stdout: JSON.stringify({ count: 0 }), stderr: '' };
    return { ok: true, code: 0, stdout: '', stderr: '' };
  };

  const daemon = new TransparentTunRootDaemon('/fake/EnvaraTransparentPF', {
    spawn: fakeSpawn,
    run: fakeRun,
    emit: () => {},
    defaultTunRouter: '/fake/EnvaraTunRouter',
  });

  const initialRules = {
    chinaEnabled: true,
    cidrs: ['114.114.114.0/24'],
    domains: ['baidu.com'],
    customHosts: ['corp.internal'],
  };

  await daemon.handleStart({
    runId: 'run-direct-1',
    uid: 501,
    cwd: '/tmp',
    executable: '/usr/bin/sandbox-exec',
    args: ['-p', '(version 1)(allow default)', '/Applications/Claude.app/Contents/MacOS/Claude'],
    env: { HOME: '/tmp/home' },
    tunRouterPath: '/fake/EnvaraTunRouter',
    route: { host: '127.0.0.1', port: 10808, username: 'u', password: 'p' },
    directRules: initialRules,
  });

  assert.deepEqual(ops, ['set-direct-rules', 'add-gid', 'spawn:--spawn-gid']);
  assert.deepEqual(routerMessages[0].directRules, initialRules);

  const updatedRules = {
    chinaEnabled: true,
    cidrs: ['114.114.114.0/24', '223.5.5.0/24'],
    domains: ['baidu.com', 'qq.com'],
    customHosts: ['corp.internal', '10.8.0.1'],
  };
  await daemon.handleSetDirectRules(updatedRules);
  assert.equal(routerMessages[routerMessages.length - 1].op, 'set-direct-rules');
  assert.deepEqual(routerMessages[routerMessages.length - 1].directRules, updatedRules);

  await daemon.cleanupRun('run-direct-1', 'stopped', null, { notify: false });
});

test('MacOSTransparentPFRouting.beginShutdown requests stop on every active run immediately', async t => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'envara-tpf-begin-shutdown-'));
  t.after(() => rm(tmp, { recursive: true, force: true }));
  const routing = new MacOSTransparentPFRouting({
    dataRoot: path.join(tmp, 'attached-app-data'),
    helperPath: helperBin,
    tunRouterPath: tunRouterBin,
    daemonScript,
    nodePath: process.execPath,
  });
  let stopped = false;
  routing.runs.set('app_1', {
    applicationId: 'app_1',
    stopRequested: false,
    stopResolve: () => { stopped = true; },
    state: { active: true, phase: 'running' },
  });
  routing.beginShutdown();
  assert.equal(routing.closing, true);
  assert.equal(routing.runs.get('app_1').stopRequested, true);
  assert.equal(stopped, true);
});

test('beginShutdown immediately stops a running attached application so quitting Envara does not deadlock', onlyMac, async t => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'envara-quit-stop-'));
  t.after(() => rm(tmp, { recursive: true, force: true }));
  const dataRoot = path.join(tmp, 'data');
  const aliasRoot = path.join(tmp, 'aliases');
  const helperBin = path.join(tmp, 'EnvaraTransparentPF');
  const tunRouterBin = path.join(tmp, 'EnvaraTunRouter');
  const daemonScript = path.join(tmp, 'root-daemon.mjs');
  const fakeApp = path.join(tmp, 'Claude.app');
  const fakeExec = path.join(fakeApp, 'Contents/MacOS/Claude');
  await mkdir(path.dirname(fakeExec), { recursive: true });
  await writeFile(helperBin, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  await writeFile(tunRouterBin, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  await writeFile(daemonScript, '// stub\n');
  await writeFile(fakeExec, '#!/bin/sh\nexit 0\n', { mode: 0o755 });

  const ops = [];
  const mockDaemon = {
    isAlive() { return true; },
    async ensureConnected() {},
    async request(payload) {
      ops.push(payload.op);
      if (payload.op === 'start') return { ok: true, runId: payload.runId, pid: 55556, gid: 7101, utun: 'utun12', defaultIf: 'en0' };
      return { ok: true, cleaned: true };
    },
    async close() { ops.push('daemon-close'); },
  };

  const routing = new MacOSTransparentPFRouting({
    dataRoot,
    aliasRoot,
    helperPath: helperBin,
    tunRouterPath: tunRouterBin,
    daemonScript,
    nodePath: process.execPath,
    daemonClient: mockDaemon,
    checkTunConflict: async () => ({ conflict: false }),
    inspectApplication: async () => ({ path: fakeApp, executablePath: fakeExec, identity: 'bundle:com.anthropic.claudefordesktop', name: 'Claude' }),
    inspectCompatibility: async () => ({ supported: true, adapter: 'chromium-front' }),
    verifyUpstream: async () => {},
    exec: (_file, _args, _opts, cb) => cb(null, ''),
  });

  const runPromise = routing.controlledNotionTrial({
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
  });

  for (let i = 0; i < 40; i++) {
    if (routing.controlledNotionTrialSnapshot({ applicationId: 'app_claude' }).phase === 'running') break;
    await new Promise(r => setTimeout(r, 25));
  }
  assert.equal(routing.controlledNotionTrialSnapshot({ applicationId: 'app_claude' }).phase, 'running');

  // Mirror ApplicationService.shutdown(): call beginShutdown() BEFORE awaiting the active run's queue.
  routing.beginShutdown();
  const stopped = await runPromise;
  assert.equal(stopped.phase, 'cleaned');
  assert.equal(stopped.cleanupComplete, true);
  await routing.shutdown();
  assert.deepEqual(ops, ['start', 'stop', 'daemon-close']);
});

test('beginShutdown during startup authorization refuses to start and shutdown completes cleanly', onlyMac, async t => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'envara-quit-pre-start-'));
  t.after(() => rm(tmp, { recursive: true, force: true }));
  const dataRoot = path.join(tmp, 'data');
  const aliasRoot = path.join(tmp, 'aliases');
  const helperBin = path.join(tmp, 'EnvaraTransparentPF');
  const tunRouterBin = path.join(tmp, 'EnvaraTunRouter');
  const daemonScript = path.join(tmp, 'root-daemon.mjs');
  const fakeApp = path.join(tmp, 'Claude.app');
  const fakeExec = path.join(fakeApp, 'Contents/MacOS/Claude');
  await mkdir(path.dirname(fakeExec), { recursive: true });
  await writeFile(helperBin, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  await writeFile(tunRouterBin, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
  await writeFile(daemonScript, '// stub\n');
  await writeFile(fakeExec, '#!/bin/sh\nexit 0\n', { mode: 0o755 });

  const ops = [];
  let enteredConnect;
  const connectEntered = new Promise(resolve => { enteredConnect = resolve; });
  let releaseConnect;
  const connectGate = new Promise(resolve => { releaseConnect = resolve; });
  const mockDaemon = {
    isAlive() { return true; },
    async ensureConnected() { ops.push('ensure-connected'); enteredConnect(); await connectGate; },
    async request(payload) {
      ops.push(payload.op);
      return { ok: true, cleaned: true };
    },
    async close() { ops.push('daemon-close'); },
  };

  const routing = new MacOSTransparentPFRouting({
    dataRoot,
    aliasRoot,
    helperPath: helperBin,
    tunRouterPath: tunRouterBin,
    daemonScript,
    nodePath: process.execPath,
    daemonClient: mockDaemon,
    checkTunConflict: async () => ({ conflict: false }),
    inspectApplication: async () => ({ path: fakeApp, executablePath: fakeExec, identity: 'bundle:com.anthropic.claudefordesktop', name: 'Claude' }),
    inspectCompatibility: async () => ({ supported: true, adapter: 'chromium-front' }),
    verifyUpstream: async () => {},
    exec: (_file, _args, _opts, cb) => cb(null, ''),
  });

  const runPromise = routing.controlledNotionTrial({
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
  });
  await connectEntered;
  routing.beginShutdown();
  const shutdownPromise = routing.shutdown();
  releaseConnect();
  await assert.rejects(runPromise, { code: 'APPLICATION_ROUTING_CLOSED' });
  await shutdownPromise;
  assert.deepEqual(ops, ['ensure-connected', 'daemon-close']);
});

test('shutdown does not throw for a historical cleanupUncertain state while the daemon is still alive', async t => {
  t.mock.method(console, 'warn', () => {});
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'envara-quit-uncertain-'));
  t.after(() => rm(tmp, { recursive: true, force: true }));
  const ops = [];
  const routing = new MacOSTransparentPFRouting({
    dataRoot: tmp,
    daemonClient: {
      isAlive: () => true,
      async close() { ops.push('daemon-close'); },
    },
  });
  routing.lastStateByApp.set('app_cleanup', {
    applicationId: 'app_cleanup',
    profileId: 'prof_1',
    runId: 'run_cleanup',
    environmentId: 'env_1',
    active: false,
    phase: 'cleanup-required',
    staged: true,
    resumed: true,
    cleanupComplete: false,
    cleanupUncertain: true,
    cleanupRetryable: true,
    lifecyclePassed: false,
    errorCode: 'APPLICATION_APP_CLEANUP_UNCONFIRMED',
    initialFailure: null,
    cleanupFailure: { stage: 'cleanup', code: 'APPLICATION_APP_CLEANUP_UNCONFIRMED' },
    events: [],
    ready: false, protected: false, productionReady: false, genericApplicationRouting: false, udpSupported: false,
  });
  routing.latestApplicationId = 'app_cleanup';

  await routing.shutdown();
  assert.deepEqual(ops, ['daemon-close']);
  assert.equal(routing.closed, true);
});
