import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { existsSync } from 'node:fs';
import { mkdtemp, mkdir, rm, writeFile } from 'node:fs/promises';
import { inspectApplicationCompatibility } from '../electron/application-compatibility.mjs';
import {
  ElevatedWinTunDaemonClient,
  WindowsTransparentTunRouting,
  WINDOWS_TRANSPARENT_TUN_BACKEND,
  buildWindowsTransparentAppArgs,
  buildWindowsTransparentAppEnv,
  buildWindowsTunDaemonLaunchCommand,
  prepareWindowsAttachedAppDataPaths,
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
  assert.equal(routing.activeUtun, 'EnvaraAttachTun');
  await routing.stopControlledNotionTrial({ applicationId: 'app_1' });
  exitedResolve?.({ kind: 'ended', cleaned: true, reason: 'stopped' });
  const finalState = await runPromise;

  assert.equal(finalState.phase, 'cleaned');
  assert.equal(finalState.cleanupComplete, true);
  assert.equal(routing.activeUtun, null);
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
