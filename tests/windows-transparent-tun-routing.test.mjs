import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import { existsSync } from 'node:fs';
import { mkdtemp, mkdir, readFile, rm, stat, writeFile } from 'node:fs/promises';
import { inspectApplicationCompatibility } from '../electron/application-compatibility.mjs';
import {
  ElevatedWinTunDaemonClient,
  WindowsTransparentTunRouting,
  WINDOWS_TRANSPARENT_TUN_BACKEND,
  buildWindowsEnvironmentIdentity,
  buildWindowsTransparentAppArgs,
  buildWindowsTransparentAppEnv,
  buildWindowsTunDaemonLaunchCommand,
  prepareWindowsAttachedAppDataPaths,
  validateProtocolCallbackUrl,
} from '../electron/windows-transparent-tun-routing.mjs';

function parsePowerShellArg(command, flag) {
  const match = command.match(new RegExp(`'${flag}','((?:[^']|'')*)'`));
  return match ? match[1].replaceAll("''", "'") : null;
}

function makeMinimalPE(subsystem) {
  const buf = Buffer.alloc(256, 0);
  buf.writeUInt16LE(0x5a4d, 0); // MZ
  buf.writeUInt32LE(0x40, 0x3c); // PE header offset
  buf.writeUInt32LE(0x00004550, 0x40); // PE\0\0
  buf.writeUInt16LE(0x020b, 0x40 + 24); // PE32+
  buf.writeUInt16LE(subsystem, 0x40 + 24 + 68); // 2 = GUI, 3 = CUI
  return buf;
}

test('inspectApplicationCompatibility accepts Windows Electron and Squirrel Claude Desktop layouts, rejects console/non-Chromium', async t => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'envara-win-compat-'));
  t.after(() => rm(root, { recursive: true, force: true }));

  // 1. Direct Electron app (e.g., VS Code / unpacked Claude)
  const electronDir = path.join(root, 'ElectronApp');
  await mkdir(path.join(electronDir, 'resources'), { recursive: true });
  const electronExe = path.join(electronDir, 'Claude.exe');
  await writeFile(electronExe, makeMinimalPE(2));
  await writeFile(path.join(electronDir, 'resources', 'app.asar'), 'asar');
  await writeFile(path.join(electronDir, 'icudtl.dat'), 'icu');
  const direct = await inspectApplicationCompatibility(electronExe, { platform: 'win32', verifySignature: false });
  assert.equal(direct.supported, true);
  assert.equal(direct.adapter, 'chromium-front');

  // 2. Squirrel outer stub layout (%LOCALAPPDATA%\AnthropicClaude\claude.exe + app-0.9.0\resources\app.asar)
  const squirrelDir = path.join(root, 'AnthropicClaude');
  await mkdir(path.join(squirrelDir, 'app-0.9.0', 'resources'), { recursive: true });
  const squirrelExe = path.join(squirrelDir, 'claude.exe');
  await writeFile(squirrelExe, makeMinimalPE(2));
  await writeFile(path.join(squirrelDir, 'app-0.9.0', 'resources', 'app.asar'), 'asar');
  await writeFile(path.join(squirrelDir, 'app-0.9.0', 'ffmpeg.dll'), 'dll');
  const squirrel = await inspectApplicationCompatibility(squirrelExe, { platform: 'win32', verifySignature: false });
  assert.equal(squirrel.supported, true);

  // 3. Console PE (subsystem 3) is refused
  const consoleExe = path.join(electronDir, 'helper-cli.exe');
  await writeFile(consoleExe, makeMinimalPE(3));
  const consoleRes = await inspectApplicationCompatibility(consoleExe, { platform: 'win32', verifySignature: false });
  assert.equal(consoleRes.supported, false);

  // 4. Plain non-Chromium GUI app is refused
  const plainDir = path.join(root, 'PlainGui');
  await mkdir(plainDir, { recursive: true });
  const plainExe = path.join(plainDir, 'notepad.exe');
  await writeFile(plainExe, makeMinimalPE(2));
  const plainRes = await inspectApplicationCompatibility(plainExe, { platform: 'win32', verifySignature: false });
  assert.equal(plainRes.supported, false);
});

test('Windows attached-app Home provides the known folders used by system file dialogs', async t => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'envara-win-home-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const ids = {
    dataRoot: root,
    environmentId: '11111111-1111-4111-8111-111111111111',
    registrationId: '22222222-2222-4222-8222-222222222222',
  };
  const { home } = await prepareWindowsAttachedAppDataPaths(ids);
  for (const name of ['Desktop', 'Documents', 'Downloads', 'Favorites', 'Music', 'Pictures', 'Videos']) {
    assert.ok((await stat(path.join(home, name))).isDirectory(), name);
  }
  // A later launch keeps whatever the user saved there.
  const saved = path.join(home, 'Desktop', 'saved.txt');
  await writeFile(saved, 'keep');
  await prepareWindowsAttachedAppDataPaths(ids);
  assert.equal(await readFile(saved, 'utf8'), 'keep');
});

test('Windows transparent app launch args & env stay proxy-unaware and isolate user directories', async t => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'envara-win-data-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const paths = await prepareWindowsAttachedAppDataPaths({
    dataRoot: root,
    environmentId: '11111111-1111-4111-8111-111111111111',
    registrationId: '22222222-2222-4222-8222-222222222222',
  });

  const claudeArgs = buildWindowsTransparentAppArgs({ executablePath: 'C:\\Apps\\Claude\\claude.exe', paths });
  assert.ok(claudeArgs.includes('--no-proxy-server'));
  assert.ok(claudeArgs.includes('--force-webrtc-ip-handling-policy=disable_non_proxied_udp'));
  assert.ok(claudeArgs.includes('--disable-features=WinrtGeolocationImplementation'));
  assert.ok(claudeArgs.includes('--deny-permission-prompts'));
  assert.ok(claudeArgs.includes(`--user-data-dir=${paths.userData}`));
  assert.ok(claudeArgs.includes('--lang=en-US'));
  assert.ok(!claudeArgs.includes('--no-sandbox'));
  assert.ok(!claudeArgs.some(arg => arg.startsWith('--proxy-server') || arg.startsWith('--host-resolver-rules')));

  const hookArgs = buildWindowsTransparentAppArgs({
    executablePath: 'C:\\Apps\\Claude\\claude.exe',
    paths,
    privacyHookActive: true,
  });
  assert.ok(hookArgs.includes('--no-sandbox'));
  assert.ok(hookArgs.includes('--disable-features=AsyncDns'));
  assert.ok(hookArgs.includes('--no-proxy-server'));
  assert.ok(hookArgs.includes('--force-webrtc-ip-handling-policy=disable_non_proxied_udp'));
  assert.ok(!hookArgs.includes('--disable-features=WinrtGeolocationImplementation'));
  assert.ok(!hookArgs.includes('--deny-permission-prompts'));

  const vscodeArgs = buildWindowsTransparentAppArgs({ executablePath: 'C:\\Apps\\VSCode\\Code.exe', paths });
  assert.ok(vscodeArgs.includes(`--extensions-dir=${paths.extensions}`));
  assert.ok(vscodeArgs.includes(`--shared-data-dir=${paths.sharedData}`));

  const env = buildWindowsTransparentAppEnv({
    paths,
    timezone: 'America/New_York',
    locale: 'en-US',
    profileId: 'prof_1',
    applicationId: 'app_1',
    baseEnv: { SystemRoot: 'C:\\Windows', Path: 'C:\\Windows\\System32', HTTP_PROXY: 'http://127.0.0.1:7890', HTTPS_PROXY: 'http://127.0.0.1:7890' },
  });
  assert.equal(env.USERPROFILE, paths.home);
  assert.equal(env.APPDATA, paths.appData);
  assert.equal(env.LOCALAPPDATA, paths.localAppData);
  assert.equal(env.TZ, 'America/New_York');
  assert.equal(env.LANG, 'en_US.UTF-8');
  assert.ok(env.PATH.startsWith(`${paths.privacyBin};`));
  assert.equal(env.DO_NOT_TRACK, '1');
  assert.equal(env.HTTP_PROXY, undefined);
  assert.equal(env.HTTPS_PROXY, undefined);
  assert.equal(env.ENVARA_PRIVACY_HOOK_DLL, undefined);
  assert.equal(env.ENVARA_FAKE_TZ, undefined);
  assert.equal(env.ENVARA_FAKE_MACHINE_GUID, undefined);
  assert.equal(env.ENVARA_DNS_PIPE, undefined);

  const hookDll = path.join(root, 'EnvaraPrivacyHook.dll');
  const identity = buildWindowsEnvironmentIdentity('prof_1');
  assert.deepEqual(buildWindowsEnvironmentIdentity('prof_1'), identity);
  assert.notDeepEqual(buildWindowsEnvironmentIdentity('prof_2'), identity);
  assert.match(identity.machineGuid, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.match(identity.mac, /^02(:[0-9a-f]{2}){5}$/);
  assert.match(identity.computerName, /^DESKTOP-[A-Z0-9]{7}$/);
  assert.match(identity.userName, /^user_[0-9a-f]{8}$/);
  const dnsPipe = '\\\\.\\pipe\\envara-wintun-test-dns';
  const dnsToken = 'a'.repeat(64);
  const hookEnv = buildWindowsTransparentAppEnv({
    paths,
    timezone: 'Asia/Tokyo',
    locale: 'ja-JP',
    geolocation: { latitude: 35.6762, longitude: 139.6503 },
    countryCode: 'jp',
    privacyHookDllPath: hookDll,
    profileId: 'prof_1',
    applicationId: 'app_1',
    dnsPipe,
    dnsToken,
    dnsSessionId: 'session-1',
    baseEnv: { SystemRoot: 'C:\\Windows', USERNAME: 'host-user', COMPUTERNAME: 'HOST-PC' },
  });
  assert.equal(hookEnv.ENVARA_PRIVACY_HOOK_DLL, hookDll);
  assert.equal(hookEnv.ENVARA_FAKE_TZ, 'Asia/Tokyo');
  assert.equal(hookEnv.ENVARA_FAKE_LOCALE, 'ja-JP');
  assert.equal(hookEnv.ENVARA_FAKE_COUNTRY, 'JP');
  assert.equal(hookEnv.ENVARA_FAKE_LAT, '35.6762');
  assert.equal(hookEnv.ENVARA_FAKE_LON, '139.6503');
  assert.equal(hookEnv.ENVARA_FAKE_ACC, '50000');
  assert.equal(hookEnv.ENVARA_FAKE_MACHINE_GUID, identity.machineGuid);
  assert.equal(hookEnv.ENVARA_FAKE_MAC, identity.mac);
  assert.equal(hookEnv.ENVARA_FAKE_COMPUTERNAME, identity.computerName);
  assert.equal(hookEnv.ENVARA_FAKE_USERNAME, identity.userName);
  assert.equal(hookEnv.COMPUTERNAME, identity.computerName);
  assert.equal(hookEnv.USERNAME, identity.userName);
  assert.equal(hookEnv.ENVARA_DNS_PIPE, dnsPipe);
  assert.equal(hookEnv.ENVARA_DNS_TOKEN, dnsToken);
  assert.equal(hookEnv.ENVARA_DNS_SESSION, 'session-1');

  const defaultsEnv = buildWindowsTransparentAppEnv({
    paths,
    timezone: '',
    locale: null,
    geolocation: { latitude: 1, longitude: 2, accuracy: 2500 },
    countryCode: 'Japan',
    privacyHookDllPath: hookDll,
    profileId: 'prof_1',
    applicationId: 'app_1',
    baseEnv: {},
  });
  assert.equal(defaultsEnv.ENVARA_FAKE_TZ, 'UTC');
  assert.equal(defaultsEnv.ENVARA_FAKE_LOCALE, 'en-US');
  assert.equal(defaultsEnv.ENVARA_FAKE_COUNTRY, undefined);
  assert.equal(defaultsEnv.ENVARA_FAKE_ACC, '2500');
});

test('spawnSuspendedProcess forwards privacyHookDll only when provided', () => {
  const requests = [];
  const routing = new WindowsTransparentTunRouting({
    dataRoot: path.join(os.tmpdir(), 'envara-win-spawn-hook'),
    tunRouterPath: 'C:\\Envara\\EnvaraWinTunRouter.exe',
    spawn: () => ({
      stdin: { on() {}, write(line) { requests.push(JSON.parse(line.trim())); }, end() {} },
      stdout: Readable.from([]),
      once() {},
    }),
  });
  const spawner = routing.spawnSuspendedProcess({
    executablePath: 'C:\\Apps\\Claude\\claude.exe',
    args: ['--no-sandbox'],
    cwd: 'C:\\Users\\envara',
    env: { ENVARA_PRIVACY_HOOK_DLL: 'C:\\Envara\\EnvaraPrivacyHook.dll' },
    privacyHookDll: 'C:\\Envara\\EnvaraPrivacyHook.dll',
  });
  assert.equal(requests.length, 1);
  assert.equal(requests[0].privacyHookDll, 'C:\\Envara\\EnvaraPrivacyHook.dll');
  assert.deepEqual(requests[0].args, ['--no-sandbox']);
  spawner.close();

  const spawnerWithoutHook = routing.spawnSuspendedProcess({
    executablePath: 'C:\\Apps\\Claude\\claude.exe',
    args: [],
    cwd: 'C:\\Users\\envara',
    env: {},
  });
  assert.equal(Object.hasOwn(requests[1], 'privacyHookDll'), false);
  spawnerWithoutHook.close();
});

test('WindowsTransparentTunRouting attaches suspended process to Job before resuming and stops cleanly', async t => {
  if (process.platform !== 'win32') return;
  const root = await mkdtemp(path.join(os.tmpdir(), 'envara-win-tun-route-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const routerBin = path.join(root, 'EnvaraWinTunRouter.exe');
  const hookDll = path.join(root, 'EnvaraPrivacyHook.dll');
  await writeFile(routerBin, 'stub');
  await writeFile(hookDll, 'hook');

  const appDir = path.join(root, 'Claude');
  await mkdir(path.join(appDir, 'resources'), { recursive: true });
  const appExe = path.join(appDir, 'claude.exe');
  await writeFile(appExe, makeMinimalPE(2));
  await writeFile(path.join(appDir, 'resources', 'app.asar'), 'asar');
  await writeFile(path.join(appDir, 'icudtl.dat'), 'icu');

  const steps = [];
  let exitedResolve;
  const fakeDaemon = {
    utun: '',
    isAlive: () => true,
    ensureConnected: async () => { steps.push('daemon-connect'); return { utun: '' }; },
    request: async payload => {
      steps.push(`daemon:${payload.op}`);
      if (payload.op === 'attach-session') {
        assert.equal(payload.pid, 4242);
        assert.equal(payload.creationTime, '133700000000000000');
        assert.equal(payload.executablePath, appExe);
        assert.equal(payload.route.host, '127.0.0.1');
        return { ok: true, utun: 'EnvaraAttachTun' };
      }
      if (payload.op === 'stop-session') return { ok: true, cleaned: true };
      return { ok: true };
    },
    close: async () => {},
  };

  const routing = new WindowsTransparentTunRouting({
    dataRoot: path.join(root, 'data'),
    tunRouterPath: routerBin,
    privacyHookDllPath: hookDll,
    getLinkPipeConfig: () => ({ pipePath: '\\\\.\\pipe\\envara-link-route-test', token: 'c'.repeat(64) }),
    inspectApplication: async p => ({ path: p, executablePath: p, identity: 'path:' + 'a'.repeat(64), name: 'Claude' }),
    verifyUpstream: async () => { steps.push('verify-socks'); },
    checkTunConflict: async () => ({ conflict: false }),
    isHostTakeoverAllowed: () => true,
    exec: (_file, _args, _opts, cb) => cb(null, ''),
    daemonClient: fakeDaemon,
  });

  let spawnRequest = null;
  routing.spawnSuspendedProcess = request => {
    spawnRequest = request;
    steps.push('spawn-suspended');
    return {
      spawned: Promise.resolve({ pid: 4242, creationTime: '133700000000000000' }),
      exited: new Promise(resolve => { exitedResolve = resolve; }),
      resume: async () => { steps.push('resume'); },
      kill: () => { steps.push('kill'); },
      close: () => { steps.push('spawner-close'); },
    };
  };

  const status = await routing.status();
  assert.equal(status.backend, WINDOWS_TRANSPARENT_TUN_BACKEND);
  assert.equal(status.controlledNotionTrialAvailable, true);

  const runPromise = routing.controlledNotionTrial({
    activationAuthorized: true,
    application: { id: 'app_1', profileId: 'prof_1', path: appExe, executablePath: appExe, identity: 'path:' + 'a'.repeat(64), name: 'Claude', args: [] },
    context: {
      profileId: 'prof_1',
      timezone: 'America/New_York',
      network: { ok: true, ip: '1.2.3.4' },
      proxyEndpoint: { protocol: 'socks5', host: '127.0.0.1', port: 10808, username: 'u', password: 'p' },
    },
  });

  // Wait briefly for running phase, then stop.
  for (let i = 0; i < 40 && routing.controlledNotionTrialSnapshot({ applicationId: 'app_1' }).phase !== 'running'; i++) {
    await new Promise(r => setTimeout(r, 20));
  }
  assert.equal(routing.controlledNotionTrialSnapshot({ applicationId: 'app_1' }).phase, 'running');
  assert.equal(routing.activeUtun, 'EnvaraAttachTun');
  await routing.stopControlledNotionTrial({ applicationId: 'app_1' });
  exitedResolve?.({ kind: 'ended', cleaned: true, reason: 'stopped' });
  const finalState = await runPromise;

  assert.equal(finalState.phase, 'cleaned');
  assert.equal(finalState.cleanupComplete, true);
  assert.equal(routing.activeUtun, null);
  assert.deepEqual(steps.slice(0, 5), ['verify-socks', 'daemon-connect', 'spawn-suspended', 'daemon:attach-session', 'resume']);
  assert.ok(steps.includes('daemon:stop-session'));
  assert.equal(spawnRequest.privacyHookDll, hookDll);
});

test('WindowsTransparentTunRouting snapshot clears stale active and uncertain cleanup after the daemon exits', async t => {
  if (process.platform !== 'win32') return;
  const root = await mkdtemp(path.join(os.tmpdir(), 'envara-win-tun-snapshot-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const routerBin = path.join(root, 'EnvaraWinTunRouter.exe');
  const hookDll = path.join(root, 'EnvaraPrivacyHook.dll');
  await writeFile(routerBin, 'stub');
  await writeFile(hookDll, 'hook');

  const appDir = path.join(root, 'Claude');
  await mkdir(path.join(appDir, 'resources'), { recursive: true });
  const appExe = path.join(appDir, 'claude.exe');
  await writeFile(appExe, makeMinimalPE(2));
  await writeFile(path.join(appDir, 'resources', 'app.asar'), 'asar');
  await writeFile(path.join(appDir, 'icudtl.dat'), 'icu');

  let daemonAlive = true;
  const fakeDaemon = {
    utun: '',
    isAlive: () => daemonAlive,
    ensureConnected: async () => ({ utun: '' }),
    request: async payload => {
      if (payload.op === 'attach-session') return { ok: true, utun: 'EnvaraAttachTun' };
      if (payload.op === 'stop-session') return { ok: false, cleaned: false };
      return { ok: true };
    },
    close: async () => {},
  };
  const routing = new WindowsTransparentTunRouting({
    dataRoot: path.join(root, 'data'),
    tunRouterPath: routerBin,
    privacyHookDllPath: hookDll,
    getLinkPipeConfig: () => ({ pipePath: '\\\\.\\pipe\\envara-link-snapshot-test', token: 'c'.repeat(64) }),
    inspectApplication: async p => ({ path: p, executablePath: p, identity: 'path:' + 'c'.repeat(64), name: 'Claude' }),
    verifyUpstream: async () => {},
    checkTunConflict: async () => ({ conflict: false }),
    isHostTakeoverAllowed: () => true,
    exec: (_file, _args, _opts, cb) => cb(null, ''),
    daemonClient: fakeDaemon,
  });
  routing.spawnSuspendedProcess = () => ({
    spawned: Promise.resolve({ pid: 4444, creationTime: '133700000000000002' }),
    exited: new Promise(() => {}),
    resume: async () => {},
    kill: () => {},
    close: () => {},
  });

  const runPromise = routing.controlledNotionTrial({
    activationAuthorized: true,
    application: { id: 'app_cleanup', profileId: 'prof_1', path: appExe, executablePath: appExe, identity: 'path:' + 'c'.repeat(64), name: 'Claude', args: [] },
    context: {
      profileId: 'prof_1',
      timezone: 'UTC',
      network: { ok: true, ip: '1.2.3.4' },
      proxyEndpoint: { protocol: 'socks5', host: '127.0.0.1', port: 10808, username: 'u', password: 'p' },
    },
  });

  for (let i = 0; i < 40 && routing.controlledNotionTrialSnapshot({ applicationId: 'app_cleanup' }).phase !== 'running'; i++) {
    await new Promise(r => setTimeout(r, 20));
  }
  assert.equal(routing.controlledNotionTrialSnapshot({ applicationId: 'app_cleanup' }).phase, 'running');

  const failedCleanup = await routing.stopControlledNotionTrial({ applicationId: 'app_cleanup' });
  await runPromise;
  if (routing.housekeeping) await routing.housekeeping.catch(() => {});
  assert.equal(routing.runs.size, 0);
  assert.equal(failedCleanup.phase, 'cleanup-required');
  assert.equal(failedCleanup.cleanupUncertain, true);
  assert.deepEqual(failedCleanup.cleanupFailure, { stage: 'cleanup', code: 'APPLICATION_APP_CLEANUP_UNCONFIRMED' });

  // While the elevated daemon is still alive, the uncertain cleanup stays visible.
  const whileAlive = routing.controlledNotionTrialSnapshot({ applicationId: 'app_cleanup' });
  assert.equal(whileAlive.active, false);
  assert.equal(whileAlive.cleanupUncertain, true);

  // A historical entry that still carries active: true never reports active outside this.runs.
  routing.lastStateByApp.set('app_stale', { ...failedCleanup, applicationId: 'app_stale', active: true, cleanupUncertain: true });
  const staleWhileAlive = routing.controlledNotionTrialSnapshot({ applicationId: 'app_stale' });
  assert.equal(staleWhileAlive.active, false);
  assert.equal(staleWhileAlive.cleanupUncertain, true);

  // Once the elevated daemon exits, Windows destroys Job Objects and dynamic WFP
  // filters: stale quit-blocking uncertainty clears while the diagnostics stay.
  daemonAlive = false;
  const afterExit = routing.controlledNotionTrialSnapshot({ applicationId: 'app_cleanup' });
  assert.equal(afterExit.active, false);
  assert.equal(afterExit.cleanupUncertain, false);
  assert.equal(afterExit.phase, 'cleanup-required');
  assert.deepEqual(afterExit.cleanupFailure, { stage: 'cleanup', code: 'APPLICATION_APP_CLEANUP_UNCONFIRMED' });

  const afterExitPrimary = routing.controlledNotionTrialSnapshot();
  assert.equal(afterExitPrimary.applicationId, 'app_cleanup');
  assert.equal(afterExitPrimary.active, false);
  assert.equal(afterExitPrimary.cleanupUncertain, false);

  const staleAfterExit = routing.controlledNotionTrialSnapshot({ applicationId: 'app_stale' });
  assert.equal(staleAfterExit.active, false);
  assert.equal(staleAfterExit.cleanupUncertain, false);
  assert.deepEqual(staleAfterExit.cleanupFailure, { stage: 'cleanup', code: 'APPLICATION_APP_CLEANUP_UNCONFIRMED' });
});

test('WindowsTransparentTunRouting keeps lastStateByApp bounded while preserving running entries', async t => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'envara-win-tun-state-cap-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const routing = new WindowsTransparentTunRouting({
    dataRoot: path.join(root, 'data'),
    tunRouterPath: path.join(root, 'EnvaraWinTunRouter.exe'),
    exec: (_file, _args, _opts, cb) => cb(null, ''),
    daemonClient: { isAlive: () => false, close: async () => {} },
  });
  const stateFor = applicationId => ({ applicationId, active: false, phase: 'cleaned', events: [] });

  const runningState = stateFor('app_running');
  routing.runs.set('app_running', { state: runningState });
  routing.rememberLastState('app_running', runningState);

  for (let i = 0; i < 100; i++) {
    routing.rememberLastState(`app_${i}`, stateFor(`app_${i}`));
  }

  assert.ok(routing.lastStateByApp.size <= 64);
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

test('WindowsTransparentTunRouting activates EnvaraPrivacyHook.dll for attached-app launch', async t => {
  if (process.platform !== 'win32') return;
  const root = await mkdtemp(path.join(os.tmpdir(), 'envara-win-hook-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const routerBin = path.join(root, 'EnvaraWinTunRouter.exe');
  const hookDll = path.join(root, 'EnvaraPrivacyHook.dll');
  await writeFile(routerBin, 'stub');
  await writeFile(hookDll, 'hook');

  const appDir = path.join(root, 'Claude');
  await mkdir(path.join(appDir, 'resources'), { recursive: true });
  const appExe = path.join(appDir, 'claude.exe');
  await writeFile(appExe, makeMinimalPE(2));
  await writeFile(path.join(appDir, 'resources', 'app.asar'), 'asar');
  await writeFile(path.join(appDir, 'icudtl.dat'), 'icu');

  let exitedResolve;
  const fakeDaemon = {
    utun: '',
    dnsPipe: '\\\\.\\pipe\\envara-wintun-test-dns',
    token: 'b'.repeat(64),
    isAlive: () => true,
    ensureConnected: async () => ({ utun: '' }),
    request: async payload => payload.op === 'stop-session' ? { ok: true, cleaned: true } : { ok: true },
    close: async () => {},
  };
  const routing = new WindowsTransparentTunRouting({
    dataRoot: path.join(root, 'data'),
    tunRouterPath: routerBin,
    privacyHookDllPath: hookDll,
    getLinkPipeConfig: () => ({ pipePath: '\\\\.\\pipe\\envara-link-hook-test', token: 'c'.repeat(64) }),
    inspectApplication: async p => ({ path: p, executablePath: p, identity: 'path:' + 'a'.repeat(64), name: 'Claude' }),
    verifyUpstream: async () => {},
    checkTunConflict: async () => ({ conflict: false }),
    isHostTakeoverAllowed: () => true,
    exec: (_file, _args, _opts, cb) => cb(null, ''),
    daemonClient: fakeDaemon,
  });

  let spawnRequest = null;
  routing.spawnSuspendedProcess = request => {
    spawnRequest = request;
    return {
      spawned: Promise.resolve({ pid: 4343, creationTime: '133700000000000001' }),
      exited: new Promise(resolve => { exitedResolve = resolve; }),
      resume: async () => {},
      kill: () => {},
      close: () => {},
    };
  };

  const runPromise = routing.controlledNotionTrial({
    activationAuthorized: true,
    application: { id: 'app_hook', profileId: 'prof_1', path: appExe, executablePath: appExe, identity: 'path:' + 'a'.repeat(64), name: 'Claude', args: [] },
    context: {
      profileId: 'prof_1',
      timezone: 'Asia/Tokyo',
      locale: 'ja-JP',
      geolocation: { latitude: 35.6762, longitude: 139.6503 },
      selectedLocation: { countryCode: 'jp' },
      network: { ok: true, ip: '203.0.113.77', country: 'Japan' },
      proxyEndpoint: { protocol: 'socks5', host: '127.0.0.1', port: 10808, username: 'u', password: 'p' },
    },
  });

  for (let i = 0; i < 40 && routing.controlledNotionTrialSnapshot({ applicationId: 'app_hook' }).phase !== 'running'; i++) {
    await new Promise(r => setTimeout(r, 20));
  }
  assert.equal(routing.controlledNotionTrialSnapshot({ applicationId: 'app_hook' }).phase, 'running');
  assert.ok(spawnRequest);
  assert.equal(spawnRequest.privacyHookDll, hookDll);
  assert.ok(spawnRequest.args.includes('--no-sandbox'));
  assert.ok(spawnRequest.args.includes('--disable-features=AsyncDns'));
  assert.ok(spawnRequest.args.includes('--no-proxy-server'));
  assert.ok(spawnRequest.args.includes('--force-webrtc-ip-handling-policy=disable_non_proxied_udp'));
  assert.ok(!spawnRequest.args.includes('--disable-features=WinrtGeolocationImplementation'));
  assert.ok(!spawnRequest.args.includes('--deny-permission-prompts'));
  assert.equal(spawnRequest.env.ENVARA_PRIVACY_HOOK_DLL, hookDll);
  assert.equal(spawnRequest.env.ENVARA_FAKE_TZ, 'Asia/Tokyo');
  assert.equal(spawnRequest.env.ENVARA_FAKE_LOCALE, 'ja-JP');
  assert.equal(spawnRequest.env.ENVARA_FAKE_COUNTRY, 'JP');
  assert.equal(spawnRequest.env.ENVARA_FAKE_LAT, '35.6762');
  assert.equal(spawnRequest.env.ENVARA_FAKE_LON, '139.6503');
  assert.equal(spawnRequest.env.ENVARA_FAKE_ACC, '50000');
  const identity = buildWindowsEnvironmentIdentity('prof_1');
  assert.equal(spawnRequest.env.ENVARA_FAKE_MACHINE_GUID, identity.machineGuid);
  assert.equal(spawnRequest.env.ENVARA_FAKE_MAC, identity.mac);
  assert.equal(spawnRequest.env.ENVARA_FAKE_COMPUTERNAME, identity.computerName);
  assert.equal(spawnRequest.env.ENVARA_FAKE_USERNAME, identity.userName);
  assert.equal(spawnRequest.env.ENVARA_DNS_PIPE, fakeDaemon.dnsPipe);
  assert.equal(spawnRequest.env.ENVARA_DNS_TOKEN, fakeDaemon.token);
  assert.equal(spawnRequest.env.ENVARA_DNS_SESSION, routing.controlledNotionTrialSnapshot({ applicationId: 'app_hook' }).runId);

  await routing.stopControlledNotionTrial({ applicationId: 'app_hook' });
  exitedResolve?.({ kind: 'ended', cleaned: true, reason: 'stopped' });
  await runPromise;
});

test('WindowsTransparentTunRouting refuses launch when competing global TUN VPN is detected', async t => {
  if (process.platform !== 'win32') return;
  const root = await mkdtemp(path.join(os.tmpdir(), 'envara-win-tun-conflict-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const routerBin = path.join(root, 'EnvaraWinTunRouter.exe');
  await writeFile(routerBin, 'stub');
  const appDir = path.join(root, 'Claude');
  await mkdir(path.join(appDir, 'resources'), { recursive: true });
  const appExe = path.join(appDir, 'claude.exe');
  await writeFile(appExe, makeMinimalPE(2));
  await writeFile(path.join(appDir, 'resources', 'app.asar'), 'asar');
  await writeFile(path.join(appDir, 'icudtl.dat'), 'icu');

  const routing = new WindowsTransparentTunRouting({
    dataRoot: path.join(root, 'data'),
    tunRouterPath: routerBin,
    inspectApplication: async p => ({ path: p, executablePath: p, identity: 'path:' + 'b'.repeat(64), name: 'Claude' }),
    verifyUpstream: async () => {},
    checkTunConflict: async () => ({ conflict: true, interface: 'Meta', destination: '0.0.0.0/0', reason: 'competing-tun-vpn' }),
    isHostTakeoverAllowed: () => true,
    exec: (_file, _args, _opts, cb) => cb(null, ''),
  });

  await assert.rejects(
    routing.controlledNotionTrial({
      activationAuthorized: true,
      application: { id: 'app_2', profileId: 'prof_1', path: appExe, executablePath: appExe, identity: 'path:' + 'b'.repeat(64), name: 'Claude', args: [] },
      context: {
        profileId: 'prof_1',
        timezone: 'UTC',
        network: { ok: true, ip: '1.2.3.4' },
        proxyEndpoint: { protocol: 'socks5', host: '127.0.0.1', port: 10808, username: 'u', password: 'p' },
      },
    }),
    err => err.code === 'APPLICATION_TUN_CONFLICT'
  );
});

test('Windows tun daemon launch command forwards the user SID alongside parent pid', () => {
  const command = buildWindowsTunDaemonLaunchCommand({
    tunRouterPath: 'C:\\Program Files\\Envara\\EnvaraWinTunRouter.exe',
    pipeName: 'envara-wintun-abc',
    tokenFile: 'C:\\Temp\\envara-wintun-abc\\token.txt',
    readyFile: 'C:\\Temp\\envara-wintun-abc\\ready.json',
    parentPid: 1234,
  });
  assert.ok(command.includes('[System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value'));
  assert.ok(command.includes("'--allowed-sid'"));
  assert.ok(command.includes("$envaraArgs += @('--allowed-sid', $envaraSid)"));
  assert.ok(command.includes('-Verb RunAs'));
  assert.ok(command.includes("'C:\\Program Files\\Envara\\EnvaraWinTunRouter.exe'"));
  assert.equal(parsePowerShellArg(command, '--pipe'), 'envara-wintun-abc');
  assert.equal(parsePowerShellArg(command, '--token-file'), 'C:\\Temp\\envara-wintun-abc\\token.txt');
  assert.equal(parsePowerShellArg(command, '--ready-file'), 'C:\\Temp\\envara-wintun-abc\\ready.json');
  assert.equal(parsePowerShellArg(command, '--parent-pid'), '1234');
});

test('ElevatedWinTunDaemonClient launches with --allowed-sid and exchanges requests over the pipe', async t => {
  if (process.platform !== 'win32') return;
  const root = await mkdtemp(path.join(os.tmpdir(), 'envara-win-daemon-ok-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const routerBin = path.join(root, 'EnvaraWinTunRouter.exe');
  await writeFile(routerBin, 'stub');

  let server = null;
  let launchedCommand = '';
  const received = [];
  const exec = (_file, args, _opts, cb) => {
    launchedCommand = args[args.length - 1];
    const pipeName = parsePowerShellArg(launchedCommand, '--pipe');
    const readyFile = parsePowerShellArg(launchedCommand, '--ready-file');
    server = net.createServer(socket => {
      let buffer = '';
      socket.setEncoding('utf8');
      socket.on('data', chunk => {
        buffer += chunk;
        let newline;
        while ((newline = buffer.indexOf('\n')) !== -1) {
          const line = buffer.slice(0, newline);
          buffer = buffer.slice(newline + 1);
          if (!line.trim()) continue;
          const message = JSON.parse(line);
          received.push(message);
          socket.write(`${JSON.stringify({ type: 'reply', id: message.id, ok: true, result: { ok: true, utun: 'EnvaraWinTun' } })}\n`);
        }
      });
    });
    server.listen(`\\\\.\\pipe\\${pipeName}`, async () => {
      try {
        await writeFile(readyFile, JSON.stringify({ type: 'ready', utun: 'EnvaraWinTun', pid: 43210 }), 'utf8');
        cb(null, '', '');
      } catch (err) {
        cb(err);
      }
    });
  };
  t.after(() => new Promise(resolve => (server ? server.close(resolve) : resolve())));

  const daemon = new ElevatedWinTunDaemonClient({ tunRouterPath: routerBin, exec, terminateProcess: () => {} });
  const connected = await daemon.ensureConnected();
  assert.equal(connected.utun, 'EnvaraWinTun');
  assert.equal(daemon.dnsPipe, `\\\\.\\pipe\\${parsePowerShellArg(launchedCommand, '--pipe')}-dns`);
  const reply = await daemon.request({ op: 'status' });
  assert.deepEqual(reply, { ok: true, utun: 'EnvaraWinTun' });
  await daemon.close();

  assert.ok(launchedCommand.includes("'--allowed-sid'"));
  assert.equal(received[0].op, 'status');
  assert.equal(received[0].token.length, 64);
  assert.ok(received.some(message => message.op === 'shutdown'));
});

test('ElevatedWinTunDaemonClient terminates the known daemon pid when pipe connect fails', async t => {
  if (process.platform !== 'win32') return;
  const root = await mkdtemp(path.join(os.tmpdir(), 'envara-win-daemon-fail-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const routerBin = path.join(root, 'EnvaraWinTunRouter.exe');
  await writeFile(routerBin, 'stub');

  let launchedCommand = '';
  let stageDir = '';
  const terminated = [];
  const exec = (_file, args, _opts, cb) => {
    launchedCommand = args[args.length - 1];
    const readyFile = parsePowerShellArg(launchedCommand, '--ready-file');
    stageDir = path.dirname(readyFile);
    writeFile(readyFile, JSON.stringify({ type: 'ready', utun: 'EnvaraWinTun', pid: 43210 }), 'utf8')
      .then(() => cb(null, '', ''), cb);
  };
  const daemon = new ElevatedWinTunDaemonClient({
    tunRouterPath: routerBin,
    exec,
    terminateProcess: async pid => { terminated.push(pid); },
    connectTimeoutMs: 60,
    readyTimeoutMs: 2000,
  });

  await assert.rejects(daemon.ensureConnected(), err => err.code === 'APPLICATION_ROUTING_NOT_READY');
  assert.ok(launchedCommand.includes("'--allowed-sid'"));
  assert.deepEqual(terminated, [43210]);
  assert.equal(existsSync(stageDir), false);
});

test('WindowsTransparentTunRouting.beginShutdown wakes running attached app so ApplicationService.shutdown never deadlocks', { timeout: 5000 }, async t => {
  if (process.platform !== 'win32') return;
  const root = await mkdtemp(path.join(os.tmpdir(), 'envara-win-begin-shutdown-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const routerBin = path.join(root, 'EnvaraWinTunRouter.exe');
  const hookDll = path.join(root, 'EnvaraPrivacyHook.dll');
  await writeFile(routerBin, 'stub');
  await writeFile(hookDll, 'hook');
  const appDir = path.join(root, 'Claude');
  await mkdir(path.join(appDir, 'resources'), { recursive: true });
  const appExe = path.join(appDir, 'claude.exe');
  await writeFile(appExe, makeMinimalPE(2));
  await writeFile(path.join(appDir, 'resources', 'app.asar'), 'asar');
  await writeFile(path.join(appDir, 'icudtl.dat'), 'icu');

  const daemonCalls = [];
  const fakeDaemon = {
    alive: true,
    isAlive() { return this.alive; },
    async ensureConnected() { this.alive = true; },
    async request(payload) {
      daemonCalls.push(payload.op);
      if (payload.op === 'attach-session') return { attached: true, utun: 'EnvaraWinTun' };
      if (payload.op === 'stop-session') return { cleaned: true, ok: true };
      return { ok: true };
    },
    async close() { this.alive = false; },
  };
  let closeCalled = false;
  const routing = new WindowsTransparentTunRouting({
    dataRoot: path.join(root, 'data'),
    tunRouterPath: routerBin,
    privacyHookDllPath: hookDll,
    getLinkPipeConfig: () => ({ pipePath: '\\\\.\\pipe\\envara-link-shutdown-test', token: 'c'.repeat(64) }),
    daemonClient: fakeDaemon,
    inspectApplication: async p => ({ path: p, executablePath: p, identity: 'path:' + 'c'.repeat(64), name: 'Claude' }),
    verifyUpstream: async () => {},
    checkTunConflict: async () => null,
    isHostTakeoverAllowed: () => true,
    exec: (_file, _args, _opts, cb) => cb(null, ''),
  });
  routing.spawnSuspendedProcess = () => ({
    spawned: Promise.resolve({ pid: 51515, creationTime: '999999999999999' }),
    resume: async () => {},
    exited: new Promise(() => {}),
    close: () => { closeCalled = true; },
    kill: () => {},
  });

  // Simulate ApplicationService.serialized() holding the queue for the entire run.
  let releaseQueue;
  const runPromise = routing.controlledNotionTrial({
    activationAuthorized: true,
    application: { id: 'app_shutdown', profileId: 'prof_1', path: appExe, executablePath: appExe, identity: 'path:' + 'c'.repeat(64), name: 'Claude', args: [] },
    context: {
      profileId: 'prof_1',
      cwd: root,
      timezone: 'UTC',
      network: { ok: true, ip: '203.0.113.10' },
      proxyEndpoint: { protocol: 'socks5', host: '127.0.0.1', port: 10808, username: 'u', password: 'p' },
    },
  });
  for (let i = 0; i < 40; i++) {
    if (routing.controlledNotionTrialSnapshot({ applicationId: 'app_shutdown' }).phase === 'running') break;
    await new Promise(r => setTimeout(r, 20));
  }
  assert.equal(routing.controlledNotionTrialSnapshot({ applicationId: 'app_shutdown' }).phase, 'running');

  // ApplicationService.shutdown() calls beginShutdown() BEFORE awaiting the serialized queue.
  routing.beginShutdown();
  const finalState = await runPromise;
  assert.equal(finalState.active, false);
  assert.equal(finalState.cleanupComplete, true);
  assert.ok(daemonCalls.includes('stop-session'));
  assert.equal(closeCalled, true);
  await routing.shutdown();
  assert.equal(releaseQueue, undefined);
});

test('buildWindowsTransparentAppEnv forwards link pipe credentials only when present', () => {
  const paths = {
    base: 'C:\\Envara\\profile',
    userData: 'C:\\Envara\\profile\\UserData',
    home: 'C:\\Envara\\profile\\home',
    appData: 'C:\\Envara\\profile\\AppData',
    localAppData: 'C:\\Envara\\profile\\LocalAppData',
    cache: 'C:\\Envara\\profile\\Cache',
    temp: 'C:\\Envara\\profile\\Temp',
    extensions: 'C:\\Envara\\profile\\Extensions',
    sharedData: 'C:\\Envara\\profile\\SharedData',
    privacyBin: 'C:\\Envara\\profile\\PrivacyBin',
  };
  const withoutLink = buildWindowsTransparentAppEnv({
    paths,
    timezone: 'Asia/Shanghai',
    locale: 'zh-CN',
    profileId: 'prof_link',
    applicationId: 'app_link',
    baseEnv: {},
  });
  assert.equal(withoutLink.ENVARA_LINK_PIPE, undefined);
  assert.equal(withoutLink.ENVARA_LINK_TOKEN, undefined);

  const linkPipe = '\\\\.\\pipe\\envara-link-test';
  const linkToken = 'e'.repeat(64);
  const withLink = buildWindowsTransparentAppEnv({
    paths,
    timezone: 'Asia/Shanghai',
    locale: 'zh-CN',
    profileId: 'prof_link',
    applicationId: 'app_link',
    linkPipe,
    linkToken,
    baseEnv: {},
  });
  assert.equal(withLink.ENVARA_LINK_PIPE, linkPipe);
  assert.equal(withLink.ENVARA_LINK_TOKEN, linkToken);
});

test('validateProtocolCallbackUrl accepts only supported safe schemes', () => {
  for (const scheme of ['claude', 'vscode', 'vscode-insiders', 'cursor', 'notion', 'obsidian']) {
    const raw = scheme + '://open/path?code=abc&state=xyz#frag';
    assert.deepEqual(validateProtocolCallbackUrl(raw), { url: raw, scheme });
  }
  assert.deepEqual(
    validateProtocolCallbackUrl('CLAUDE://auth/callback?code=1'),
    { url: 'CLAUDE://auth/callback?code=1', scheme: 'claude' },
  );
  assert.deepEqual(
    validateProtocolCallbackUrl('VSCode-Insiders://auth'),
    { url: 'VSCode-Insiders://auth', scheme: 'vscode-insiders' },
  );
  assert.equal(validateProtocolCallbackUrl('https://example.com/callback'), null);
  assert.equal(validateProtocolCallbackUrl('http://example.com/callback'), null);
  assert.equal(validateProtocolCallbackUrl('file:///C:/secret.txt'), null);
  assert.equal(validateProtocolCallbackUrl('javascript://alert(1)'), null);
  assert.equal(validateProtocolCallbackUrl('claude:auth/callback'), null);
  assert.equal(validateProtocolCallbackUrl('c://x'), null);
  assert.equal(validateProtocolCallbackUrl('claude://'), null);
  assert.equal(validateProtocolCallbackUrl('claude://auth callback'), null);
  assert.equal(validateProtocolCallbackUrl('claude://auth"callback'), null);
  assert.equal(validateProtocolCallbackUrl("claude://auth'callback"), null);
  assert.equal(validateProtocolCallbackUrl('claude://auth\ncallback'), null);
  assert.equal(validateProtocolCallbackUrl('claude://auth\0callback'), null);
  assert.equal(validateProtocolCallbackUrl(' claude://auth/callback'), null);
  assert.ok(validateProtocolCallbackUrl('claude://' + 'a'.repeat(4000)));
  assert.equal(validateProtocolCallbackUrl('claude://' + 'a'.repeat(4001)), null);
  assert.equal(validateProtocolCallbackUrl(null), null);
  assert.equal(validateProtocolCallbackUrl(undefined), null);
  assert.equal(validateProtocolCallbackUrl(42), null);
  assert.equal(validateProtocolCallbackUrl(''), null);
});

test('deliverProtocolCallback relays a protocol link into the running app job with the same user-data-dir', async t => {
  if (process.platform !== 'win32') return;
  const root = await mkdtemp(path.join(os.tmpdir(), 'envara-win-relay-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const routerBin = path.join(root, 'EnvaraWinTunRouter.exe');
  const hookDll = path.join(root, 'EnvaraPrivacyHook.dll');
  await writeFile(routerBin, 'stub');
  await writeFile(hookDll, 'hook');

  const appDir = path.join(root, 'Claude');
  await mkdir(path.join(appDir, 'resources'), { recursive: true });
  const appExe = path.join(appDir, 'claude.exe');
  await writeFile(appExe, makeMinimalPE(2));
  await writeFile(path.join(appDir, 'resources', 'app.asar'), 'asar');
  await writeFile(path.join(appDir, 'icudtl.dat'), 'icu');

  let appExitedResolve;
  const daemonRequests = [];
  const fakeDaemon = {
    utun: '',
    dnsPipe: '\\\\.\\pipe\\envara-wintun-test-dns',
    token: 'b'.repeat(64),
    isAlive: () => true,
    ensureConnected: async () => ({ utun: '' }),
    request: async payload => {
      daemonRequests.push(payload);
      if (payload.op === 'attach-session') return { attached: true, utun: '' };
      if (payload.op === 'stop-session') return { ok: true, cleaned: true };
      return { ok: true };
    },
    close: async () => {},
  };
  const linkPipe = '\\\\.\\pipe\\envara-link-relay-test';
  const linkToken = 'd'.repeat(64);
  const routing = new WindowsTransparentTunRouting({
    dataRoot: path.join(root, 'data'),
    tunRouterPath: routerBin,
    privacyHookDllPath: hookDll,
    getLinkPipeConfig: () => ({ pipePath: linkPipe, token: linkToken }),
    inspectApplication: async p => ({ path: p, executablePath: p, identity: 'path:' + 'a'.repeat(64), name: 'Claude' }),
    verifyUpstream: async () => {},
    checkTunConflict: async () => ({ conflict: false }),
    isHostTakeoverAllowed: () => true,
    exec: (_file, _args, _opts, cb) => cb(null, ''),
    daemonClient: fakeDaemon,
  });

  const spawnRequests = [];
  let relayCounter = 0;
  let relayClosed = 0;
  routing.spawnSuspendedProcess = request => {
    spawnRequests.push(request);
    if (spawnRequests.length === 1) {
      return {
        spawned: Promise.resolve({ pid: 4343, creationTime: '133700000000000001' }),
        exited: new Promise(resolve => { appExitedResolve = resolve; }),
        resume: async () => {},
        kill: () => {},
        close: () => {},
      };
    }
    relayCounter++;
    const pid = 4500 + relayCounter;
    const creationTime = '13370000000000000' + relayCounter;
    let exitedResolve;
    return {
      spawned: Promise.resolve({ pid, creationTime }),
      exited: new Promise(resolve => { exitedResolve = resolve; }),
      resume: async () => { exitedResolve({ kind: 'ended', cleaned: false, reason: 'process-exited' }); },
      kill: () => {},
      close: () => { relayClosed++; },
    };
  };

  const runPromise = routing.controlledNotionTrial({
    activationAuthorized: true,
    application: { id: 'app_relay', profileId: 'prof_1', path: appExe, executablePath: appExe, identity: 'path:' + 'a'.repeat(64), name: 'Claude', args: [] },
    context: {
      profileId: 'prof_1',
      timezone: 'UTC',
      network: { ok: true, ip: '203.0.113.10' },
      proxyEndpoint: { protocol: 'socks5', host: '127.0.0.1', port: 10808, username: 'u', password: 'p' },
    },
  });
  for (let i = 0; i < 40 && routing.controlledNotionTrialSnapshot({ applicationId: 'app_relay' }).phase !== 'running'; i++) {
    await new Promise(r => setTimeout(r, 20));
  }
  assert.equal(routing.controlledNotionTrialSnapshot({ applicationId: 'app_relay' }).phase, 'running');

  const launch = spawnRequests[0];
  assert.equal(launch.env.ENVARA_LINK_PIPE, linkPipe);
  assert.equal(launch.env.ENVARA_LINK_TOKEN, linkToken);
  const appUserDataArg = launch.args.find(arg => arg.startsWith('--user-data-dir='));
  assert.ok(appUserDataArg);
  const attachSession = daemonRequests.find(req => req.op === 'attach-session');
  assert.ok(attachSession);

  await assert.rejects(
    () => routing.deliverProtocolCallback({ url: 'https://example.com/callback' }),
    err => err.code === 'APPLICATION_CALLBACK_INVALID' && err.message === '回调链接格式无效或不受支持。',
  );
  await assert.rejects(
    () => routing.deliverProtocolCallback({ applicationId: 'missing_app', url: 'claude://auth/callback' }),
    err => err.code === 'APPLICATION_NOT_RUNNING' && err.message === '对应的附加软件当前未在境舱中运行。',
  );
  await assert.rejects(
    () => routing.deliverProtocolCallback({ url: 'vscode://file/code' }),
    err => err.code === 'APPLICATION_NOT_RUNNING',
  );
  assert.equal(spawnRequests.length, 1);

  const callbackUrl = 'claude://auth/callback?code=abc&state=xyz';
  const result = await routing.deliverProtocolCallback({ url: callbackUrl });
  assert.equal(result.delivered, true);
  assert.equal(result.applicationId, 'app_relay');
  assert.ok(typeof result.registrationId === 'string' && result.registrationId.length > 0);
  assert.equal(result.rootPid, 4343);
  assert.equal(result.scheme, 'claude');
  assert.equal(relayClosed, 1);

  assert.equal(spawnRequests.length, 2);
  const relay = spawnRequests[1];
  assert.equal(relay.executablePath, appExe);
  assert.equal(relay.cwd, launch.cwd);
  assert.deepEqual(relay.args, [
    appUserDataArg,
    '--no-proxy-server',
    '--disable-features=AsyncDns',
    '--no-sandbox',
    callbackUrl,
  ]);
  assert.equal(relay.env.ENVARA_APPLICATION_ID, 'app_relay');
  assert.equal(relay.env.ENVARA_LINK_PIPE, linkPipe);
  assert.equal(relay.privacyHookDll, hookDll);

  const attachPid = daemonRequests.find(req => req.op === 'attach-pid');
  assert.ok(attachPid);
  assert.equal(attachPid.sessionId, attachSession.sessionId);
  assert.equal(attachPid.pid, 4501);
  assert.equal(attachPid.creationTime, '133700000000000001');

  const explicit = await routing.deliverProtocolCallback({ applicationId: 'app_relay', url: 'claude://auth/finish' });
  assert.equal(explicit.delivered, true);
  assert.equal(explicit.scheme, 'claude');
  assert.equal(spawnRequests.length, 3);
  assert.equal(spawnRequests[2].args[0], appUserDataArg);
  const attachPids = daemonRequests.filter(req => req.op === 'attach-pid');
  assert.equal(attachPids.length, 2);
  assert.equal(attachPids[1].sessionId, attachSession.sessionId);
  assert.equal(attachPids[1].pid, 4502);
  assert.equal(relayClosed, 2);

  await routing.stopControlledNotionTrial({ applicationId: 'app_relay' });
  appExitedResolve?.({ kind: 'ended', cleaned: true, reason: 'stopped' });
  await runPromise;
});

function fakeProtocolChild(respond) {
  const requests = [];
  const stdout = new Readable({ read() {} });
  let closeHandler = null;
  let errorHandler = null;
  const child = {
    stdin: {
      on() {},
      write(line) {
        const request = JSON.parse(line.trim());
        requests.push(request);
        const reply = respond(request);
        if (reply) stdout.push(`${JSON.stringify(reply)}\n`);
        return true;
      },
      end() {},
    },
    stdout,
    once(event, handler) {
      if (event === 'close') closeHandler = handler;
      else if (event === 'error') errorHandler = handler;
      return child;
    },
    emitClose() {
      stdout.push(null);
      closeHandler?.();
    },
    emitError(error) {
      errorHandler?.(error);
    },
  };
  return { child, requests };
}

async function makeWindowsLaunchRouting(t, {
  getLinkPipeConfig = () => ({ pipePath: '\\\\.\\pipe\\envara-link-launch-test', token: 'f'.repeat(64) }),
  respond = () => null,
  isHostTakeoverAllowed = () => true,
} = {}) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'envara-win-launch-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const hookDll = path.join(root, 'EnvaraPrivacyHook.dll');
  const appExe = path.join(root, 'claude.exe');
  await writeFile(hookDll, 'hook');
  await writeFile(appExe, makeMinimalPE(2));
  const daemonRequests = [];
  const daemonCalls = [];
  const fakeDaemon = {
    utun: '',
    dnsPipe: '\\\\.\\pipe\\envara-wintun-test-dns',
    token: 'b'.repeat(64),
    isAlive: () => true,
    ensureConnected: async () => { daemonCalls.push('ensureConnected'); return { utun: 'EnvaraAttachTun' }; },
    request: async payload => {
      daemonCalls.push(payload.op);
      daemonRequests.push(payload);
      if (payload.op === 'attach-session') return { ok: true, utun: 'EnvaraAttachTun' };
      if (payload.op === 'stop-session') return { ok: true, cleaned: true };
      return { ok: true };
    },
    close: async () => {},
  };
  const spawnCalls = [];
  const routing = new WindowsTransparentTunRouting({
    dataRoot: path.join(root, 'data'),
    tunRouterPath: path.join(root, 'EnvaraWinTunRouter.exe'),
    privacyHookDllPath: hookDll,
    getLinkPipeConfig,
    inspectApplication: async p => ({ path: p, executablePath: p, identity: 'path:' + 'a'.repeat(64), name: 'Claude' }),
    inspectCompatibility: async () => ({ supported: true, adapter: 'chromium-front' }),
    verifyUpstream: async () => {},
    checkTunConflict: async () => ({ conflict: false }),
    isHostTakeoverAllowed,
    exec: (_file, _args, _opts, cb) => cb(null, ''),
    daemonClient: fakeDaemon,
    spawn: () => {
      const index = spawnCalls.length;
      const fake = fakeProtocolChild(request => respond(request, index));
      spawnCalls.push(fake);
      return fake.child;
    },
  });
  routing.controlledNotionTrialAvailability = async () => ({ controlledNotionTrialAvailable: true, errorCode: null });
  const application = { id: 'app_launch', profileId: 'prof_1', path: appExe, executablePath: appExe, identity: 'path:' + 'a'.repeat(64), name: 'Claude', args: [] };
  const context = {
    profileId: 'prof_1',
    timezone: 'UTC',
    network: { ok: true, ip: '203.0.113.10' },
    proxyEndpoint: { protocol: 'socks5', host: '127.0.0.1', port: 10808, username: 'u', password: 'p' },
  };
  return { root, hookDll, appExe, routing, daemonRequests, daemonCalls, spawnCalls, application, context };
}

const launchOK = request => request.op === 'resume'
  ? { type: 'resumed', ok: true, hookInjected: true }
  : { type: 'spawned', pid: 4242, creationTime: '133700000000000000' };

test('spawnSuspendedProcess fails closed unless the native helper confirms hookInjected', async () => {
  const makeRouting = respond => {
    const fake = fakeProtocolChild(respond);
    const routing = new WindowsTransparentTunRouting({
      dataRoot: path.join(os.tmpdir(), 'envara-win-spawn-hook-confirmation'),
      tunRouterPath: 'C:\\Envara\\EnvaraWinTunRouter.exe',
      spawn: () => fake.child,
    });
    return { routing, fake };
  };
  const hookArgs = {
    executablePath: 'C:\\Apps\\Claude\\claude.exe',
    args: [],
    cwd: 'C:\\Users\\envara',
    env: {},
    privacyHookDll: 'C:\\Envara\\EnvaraPrivacyHook.dll',
  };

  {
    const { routing } = makeRouting(request => request.op === 'resume'
      ? { type: 'resumed', ok: false, code: 'PRIVACY_HOOK_INJECTION_FAILED', hookInjected: false, hookError: 'QueueUserAPC failed' }
      : { type: 'spawned', pid: 4242, creationTime: '133700000000000000' });
    const spawner = routing.spawnSuspendedProcess(hookArgs);
    await assert.rejects(() => spawner.resume(), error =>
      error.code === 'APPLICATION_PRIVACY_HOOK_UNAVAILABLE' &&
      /没有启动/.test(error.message) &&
      error.nativeCode === 'PRIVACY_HOOK_INJECTION_FAILED');
    spawner.close();
  }

  {
    const { routing } = makeRouting(request => request.op === 'resume' ? { type: 'resumed', ok: true } : null);
    const spawner = routing.spawnSuspendedProcess(hookArgs);
    await assert.rejects(() => spawner.resume(), error => error.code === 'APPLICATION_PRIVACY_HOOK_UNAVAILABLE');
    spawner.close();
  }

  {
    const { routing } = makeRouting(request => request.op === 'resume' ? { type: 'resumed', ok: true, hookInjected: true } : null);
    const spawner = routing.spawnSuspendedProcess(hookArgs);
    await spawner.resume();
    spawner.close();
  }

  {
    const { routing } = makeRouting(request => request.op === 'resume' ? { type: 'resumed', ok: true } : null);
    const spawner = routing.spawnSuspendedProcess({ ...hookArgs, privacyHookDll: undefined });
    await spawner.resume();
    spawner.close();
  }

  {
    const { routing, fake } = makeRouting(() => null);
    const spawner = routing.spawnSuspendedProcess(hookArgs);
    const spawnedSettled = spawner.spawned.catch(() => {});
    fake.child.emitClose();
    await spawnedSettled;
    await assert.rejects(() => spawner.resume(), error => error.code === 'APPLICATION_PRIVACY_HOOK_UNAVAILABLE');
  }
});

test('Windows launch refuses when the privacy hook DLL or link pipe is unavailable', async t => {
  for (const breakRuntime of [
    fixture => { fixture.routing.privacyHookDllPath = path.join(fixture.root, 'missing.dll'); },
    fixture => { fixture.routing.privacyHookDllPath = null; },
    fixture => { fixture.routing.getLinkPipeConfig = () => null; },
  ]) {
    const fixture = await makeWindowsLaunchRouting(t, { respond: launchOK });
    breakRuntime(fixture);
    await assert.rejects(
      () => fixture.routing.controlledNotionTrial({ activationAuthorized: true, application: fixture.application, context: fixture.context }),
      error => error.code === 'APPLICATION_LINK_PIPE_UNAVAILABLE' && /没有启动/.test(error.message),
    );
    const snapshot = fixture.routing.controlledNotionTrialSnapshot({ applicationId: fixture.application.id });
    assert.equal(snapshot.phase, 'failed');
    assert.equal(snapshot.errorCode, 'APPLICATION_LINK_PIPE_UNAVAILABLE');
    assert.equal(snapshot.active, false);
    assert.equal(snapshot.cleanupComplete, true);
    assert.equal(snapshot.cleanupUncertain, false);
    assert.equal(fixture.spawnCalls.length, 0);
    await fixture.routing.housekeeping?.catch(() => {});
  }
});

test('Windows launch refuses and cleans up when hookInjected is not confirmed', async t => {
  const fixture = await makeWindowsLaunchRouting(t, {
    respond: request => request.op === 'resume'
      ? { type: 'resumed', ok: false, code: 'PRIVACY_HOOK_LOAD_TIMEOUT', hookInjected: false, hookError: 'DLL not loaded' }
      : { type: 'spawned', pid: 4242, creationTime: '133700000000000000' },
  });
  await assert.rejects(
    () => fixture.routing.controlledNotionTrial({ activationAuthorized: true, application: fixture.application, context: fixture.context }),
    error => error.code === 'APPLICATION_PRIVACY_HOOK_UNAVAILABLE' && /没有启动/.test(error.message),
  );
  const snapshot = fixture.routing.controlledNotionTrialSnapshot({ applicationId: fixture.application.id });
  assert.equal(snapshot.phase, 'failed');
  assert.equal(snapshot.errorCode, 'APPLICATION_PRIVACY_HOOK_UNAVAILABLE');
  assert.equal(snapshot.active, false);
  assert.equal(snapshot.resumed, false);
  assert.equal(snapshot.cleanupComplete, true);
  assert.equal(snapshot.cleanupUncertain, false);
  assert.ok(fixture.daemonRequests.some(request => request.op === 'attach-session'));
  assert.ok(fixture.daemonRequests.some(request => request.op === 'stop-session'));
  assert.ok(fixture.spawnCalls[0].requests.some(request => request.op === 'kill'));
  await fixture.routing.housekeeping?.catch(() => {});
});

test('deliverProtocolCallback applies the same hook and link-pipe checks to the relay process', async t => {
  const fixture = await makeWindowsLaunchRouting(t, {
    respond: (request, spawnIndex) => {
      if (spawnIndex === 0) return launchOK(request);
      return request.op === 'resume'
        ? { type: 'resumed', ok: false, code: 'PRIVACY_HOOK_INJECTION_FAILED', hookInjected: false, hookError: 'QueueUserAPC failed' }
        : { type: 'spawned', pid: 4501, creationTime: '133700000000000001' };
    },
  });
  const runPromise = fixture.routing.controlledNotionTrial({
    activationAuthorized: true,
    application: fixture.application,
    context: fixture.context,
  });
  for (let i = 0; i < 40 && fixture.routing.controlledNotionTrialSnapshot({ applicationId: fixture.application.id }).phase !== 'running'; i++) {
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  assert.equal(fixture.routing.controlledNotionTrialSnapshot({ applicationId: fixture.application.id }).phase, 'running');

  await assert.rejects(
    () => fixture.routing.deliverProtocolCallback({ url: 'claude://auth/callback?code=abc' }),
    error => error.code === 'APPLICATION_PRIVACY_HOOK_UNAVAILABLE' && /没有启动/.test(error.message),
  );
  assert.equal(fixture.spawnCalls.length, 2);
  const relay = fixture.spawnCalls[1];
  assert.ok(relay.requests.some(request => request.op === 'resume'));
  assert.ok(relay.requests.some(request => request.op === 'kill'));
  assert.ok(relay.requests[0].privacyHookDll);
  assert.ok(fixture.daemonRequests.some(request => request.op === 'attach-pid'));

  fixture.routing.getLinkPipeConfig = () => null;
  await assert.rejects(
    () => fixture.routing.deliverProtocolCallback({ applicationId: fixture.application.id, url: 'claude://auth/callback?code=def' }),
    error => error.code === 'APPLICATION_LINK_PIPE_UNAVAILABLE' && /没有启动/.test(error.message),
  );
  assert.equal(fixture.spawnCalls.length, 2);

  await fixture.routing.stopControlledNotionTrial({ applicationId: fixture.application.id });
  await runPromise;
  await fixture.routing.housekeeping?.catch(() => {});
});

test('Windows launch refuses before resource creation when host takeover is missing, false, throws or is not strictly true', async t => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'envara-win-takeover-refuse-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const appExe = path.join(root, 'claude.exe');
  const application = { id: 'app_takeover', profileId: 'prof_1', path: appExe, executablePath: appExe, identity: 'path:' + 'a'.repeat(64), name: 'Claude', args: [] };
  const context = {
    profileId: 'prof_1',
    timezone: 'UTC',
    network: { ok: true, ip: '203.0.113.10' },
    proxyEndpoint: { protocol: 'socks5', host: '127.0.0.1', port: 10808, username: 'u', password: 'p' },
  };
  for (const [name, isHostTakeoverAllowed] of [
    ['omitted', undefined],
    ['false', () => false],
    ['throws', () => { throw new Error('takeover-state-unavailable'); }],
    ['async-throws', async () => { throw new Error('takeover-state-unavailable'); }],
    ['truthy-string', () => 'true'],
    ['truthy-number', () => 1],
    ['null', () => null],
  ]) await t.test(name, async subtest => {
    const calls = { exec: 0, spawn: 0, connect: 0, request: 0, inspect: 0 };
    const routing = new WindowsTransparentTunRouting({
      dataRoot: path.join(root, 'data'),
      tunRouterPath: path.join(root, 'EnvaraWinTunRouter.exe'),
      ...(isHostTakeoverAllowed ? { isHostTakeoverAllowed } : {}),
      inspectApplication: async p => { calls.inspect++; return { path: p, executablePath: p, identity: 'path:' + 'a'.repeat(64), name: 'Claude' }; },
      verifyUpstream: async () => {},
      checkTunConflict: async () => ({ conflict: false }),
      exec: (_file, _args, _opts, cb) => { calls.exec++; cb(null, ''); },
      spawn: () => { calls.spawn++; throw new Error('spawn must not run'); },
      daemonClient: {
        isAlive: () => false,
        ensureConnected: async () => { calls.connect++; return { utun: '' }; },
        request: async () => { calls.request++; return { ok: true }; },
        close: async () => {},
      },
    });
    await assert.rejects(
      routing.controlledNotionTrial({ activationAuthorized: true, application, context }),
      error => error.code === 'APPLICATION_HOST_TAKEOVER_DISABLED' && error.message === '尚未允许境舱接管本机网络，未启动附加软件。',
    );
    assert.deepEqual(calls, { exec: 0, spawn: 0, connect: 0, request: 0, inspect: 0 });
    const snapshot = routing.controlledNotionTrialSnapshot({ applicationId: application.id });
    assert.equal(snapshot.phase, 'failed');
    assert.equal(snapshot.errorCode, 'APPLICATION_HOST_TAKEOVER_DISABLED');
    assert.equal(snapshot.active, false);
    assert.equal(snapshot.cleanupComplete, true);
    assert.equal(snapshot.cleanupUncertain, false);
    assert.equal(snapshot.cleanupRetryable, false);
    assert.equal(snapshot.initialFailure?.code, 'APPLICATION_HOST_TAKEOVER_DISABLED');
    await routing.housekeeping?.catch(() => {});
  });
});

test('Windows launch rechecks host takeover and refuses before connecting to the daemon', async t => {
  let checks = 0;
  const fixture = await makeWindowsLaunchRouting(t, {
    respond: launchOK,
    isHostTakeoverAllowed: () => ++checks === 1,
  });
  await assert.rejects(
    fixture.routing.controlledNotionTrial({ activationAuthorized: true, application: fixture.application, context: fixture.context }),
    error => error.code === 'APPLICATION_HOST_TAKEOVER_DISABLED' && error.message === '尚未允许境舱接管本机网络，未启动附加软件。',
  );
  assert.equal(checks, 2);
  assert.equal(fixture.spawnCalls.length, 0);
  assert.deepEqual(fixture.daemonCalls, []);
  assert.equal(fixture.daemonRequests.length, 0);
  const snapshot = fixture.routing.controlledNotionTrialSnapshot({ applicationId: fixture.application.id });
  assert.equal(snapshot.phase, 'failed');
  assert.equal(snapshot.errorCode, 'APPLICATION_HOST_TAKEOVER_DISABLED');
  assert.equal(snapshot.active, false);
  assert.equal(snapshot.cleanupComplete, true);
  assert.equal(snapshot.cleanupUncertain, false);
  assert.equal(fixture.routing.runs.size, 0);
  await fixture.routing.housekeeping?.catch(() => {});
});
