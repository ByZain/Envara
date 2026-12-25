import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { inspectApplicationCompatibility } from '../electron/application-compatibility.mjs';
import {
  WindowsTransparentTunRouting,
  WINDOWS_TRANSPARENT_TUN_BACKEND,
  buildWindowsTransparentAppArgs,
  buildWindowsTransparentAppEnv,
  prepareWindowsAttachedAppDataPaths,
} from '../electron/windows-transparent-tun-routing.mjs';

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
  assert.ok(!claudeArgs.some(arg => arg.startsWith('--proxy-server') || arg.startsWith('--host-resolver-rules')));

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
});

test('WindowsTransparentTunRouting attaches suspended process to Job before resuming and stops cleanly', async t => {
  if (process.platform !== 'win32') return;
  const root = await mkdtemp(path.join(os.tmpdir(), 'envara-win-tun-route-'));
  t.after(() => rm(root, { recursive: true, force: true }));
  const routerBin = path.join(root, 'EnvaraWinTunRouter.exe');
  await writeFile(routerBin, 'stub');

  const appDir = path.join(root, 'Claude');
  await mkdir(path.join(appDir, 'resources'), { recursive: true });
  const appExe = path.join(appDir, 'claude.exe');
  await writeFile(appExe, makeMinimalPE(2));
  await writeFile(path.join(appDir, 'resources', 'app.asar'), 'asar');
  await writeFile(path.join(appDir, 'icudtl.dat'), 'icu');

  const steps = [];
  let exitedResolve;
  const fakeDaemon = {
    utun: 'EnvaraTun0',
    isAlive: () => true,
    ensureConnected: async () => { steps.push('daemon-connect'); return { utun: 'EnvaraTun0' }; },
    request: async payload => {
      steps.push(`daemon:${payload.op}`);
      if (payload.op === 'attach-session') {
        assert.equal(payload.pid, 4242);
        assert.equal(payload.creationTime, '133700000000000000');
        assert.equal(payload.executablePath, appExe);
        assert.equal(payload.route.host, '127.0.0.1');
        return { ok: true };
      }
      if (payload.op === 'stop-session') return { ok: true, cleaned: true };
      return { ok: true };
    },
    close: async () => {},
  };

  const routing = new WindowsTransparentTunRouting({
    dataRoot: path.join(root, 'data'),
    tunRouterPath: routerBin,
    inspectApplication: async p => ({ path: p, executablePath: p, identity: 'path:' + 'a'.repeat(64), name: 'Claude' }),
    verifyUpstream: async () => { steps.push('verify-socks'); },
    checkTunConflict: async () => ({ conflict: false }),
    exec: (_file, _args, _opts, cb) => cb(null, ''),
    daemonClient: fakeDaemon,
  });

  routing.spawnSuspendedProcess = () => {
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
  await routing.stopControlledNotionTrial({ applicationId: 'app_1' });
  exitedResolve?.({ kind: 'ended', cleaned: true, reason: 'stopped' });
  const finalState = await runPromise;

  assert.equal(finalState.phase, 'cleaned');
  assert.equal(finalState.cleanupComplete, true);
  assert.deepEqual(steps.slice(0, 5), ['verify-socks', 'daemon-connect', 'spawn-suspended', 'daemon:attach-session', 'resume']);
  assert.ok(steps.includes('daemon:stop-session'));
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
