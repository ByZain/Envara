import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { mkdtemp, mkdir, writeFile, rm, stat } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import {
  MacOSSeatbeltApplicationRouting,
  buildAttachedAppSeatbeltProfile,
  buildAttachedAppLaunchArguments,
  buildAttachedAppEnvironment,
  prepareAttachedAppDataPaths,
  createSeatbeltSocksFront,
} from '../electron/macos-seatbelt-application-routing.mjs';
import { LinkRouter } from '../electron/link-router.mjs';
import { ClaudeKeychainManager } from '../electron/claude-keychain.mjs';
import { notionTrialErrorHint, safeNotionTrial } from '../src/notion-trial-state.mjs';
import { pfApplicationRegistrationId } from '../native/macos-pf-routing/policy.mjs';

const onlyMac = { skip: process.platform !== 'darwin' };
const verifierPath = fileURLToPath(new URL('../build/app-routing/macos-local/EnvaraPeerVerifier', import.meta.url));

async function createMockAuthenticatedSocks5Upstream({ expectedUser, expectedPass, targetHost, targetPort }) {
  const server = net.createServer(socket => {
    socket.on('error', () => {});
    let stage = 0;
    let buf = Buffer.alloc(0);
    let upstream = null;
    socket.on('data', chunk => {
      if (stage === 3) { upstream?.write(chunk); return; }
      buf = Buffer.concat([buf, chunk]);
      if (stage === 0 && buf.length >= 2) {
        const n = buf[1];
        if (buf.length < 2 + n) return;
        buf = buf.subarray(2 + n);
        stage = 1;
        socket.write(Buffer.from([5, 2]));
      }
      if (stage === 1 && buf.length >= 2) {
        const ulen = buf[1];
        if (buf.length < 2 + ulen + 1) return;
        const plen = buf[2 + ulen];
        if (buf.length < 3 + ulen + plen) return;
        const user = buf.subarray(2, 2 + ulen).toString('utf8');
        const pass = buf.subarray(3 + ulen, 3 + ulen + plen).toString('utf8');
        buf = buf.subarray(3 + ulen + plen);
        if (user !== expectedUser || pass !== expectedPass) {
          socket.end(Buffer.from([1, 1]));
          return;
        }
        stage = 2;
        socket.write(Buffer.from([1, 0]));
      }
      if (stage === 2 && buf.length >= 7) {
        // Accept any CONNECT and connect to our mock echo target.
        stage = 3;
        upstream = net.createConnection({ host: targetHost, port: targetPort }, () => {
          socket.write(Buffer.from([5, 0, 0, 1, 127, 0, 0, 1, 0, 80]));
          upstream.pipe(socket);
        });
        upstream.on('error', () => socket.destroy());
      }
    });
    socket.once('close', () => upstream?.destroy());
  });
  await new Promise(resolve => server.listen(0, '127.0.0.1', resolve));
  return {
    port: server.address().port,
    close: () => new Promise(resolve => server.close(() => resolve())),
  };
}

test('buildAttachedAppLaunchArguments handles Claude Desktop and VS Code flags accurately', () => {
  const paths = {
    userData: '/tmp/data/UserData',
    userDataAlias: '/tmp/a/u',
    cache: '/tmp/data/Cache',
    extensions: '/tmp/data/Extensions',
    sharedData: '/tmp/data/Home/.vscode-shared',
  };
  const claudeArgs = buildAttachedAppLaunchArguments({
    executablePath: '/Applications/Claude.app/Contents/MacOS/Claude',
    bundleIdentifier: 'com.anthropic.claudefordesktop',
    frontPort: 54321,
    paths,
  });
  assert.ok(claudeArgs.includes('--proxy-server=socks5://127.0.0.1:54321'));
  assert.ok(claudeArgs.includes('--force-webrtc-ip-handling-policy=disable_non_proxied_udp'));
  assert.ok(claudeArgs.includes('--no-sandbox'));
  assert.ok(!claudeArgs.some(arg => arg.startsWith('--host-resolver-rules=')));

  const vscodeArgs = buildAttachedAppLaunchArguments({
    executablePath: '/Applications/Visual Studio Code.app/Contents/MacOS/Electron',
    bundleIdentifier: 'com.microsoft.VSCode',
    frontPort: 54322,
    paths,
  });
  assert.ok(vscodeArgs.includes('--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1'));
  assert.ok(vscodeArgs.includes('--user-data-dir=/tmp/a/u'));
  assert.ok(vscodeArgs.includes('--extensions-dir=/tmp/data/Extensions'));
  assert.ok(vscodeArgs.includes('--shared-data-dir=/tmp/data/Home/.vscode-shared'));

  const env = buildAttachedAppEnvironment({
    frontPort: 54321,
    paths: { home: '/tmp/data/Home', cache: '/tmp/data/Cache', userData: '/tmp/data/UserData', tempAlias: '/tmp/a/t' },
    timezone: 'Pacific/Honolulu',
    locale: 'en-US',
    profileId: 'prof_1',
    applicationId: 'app_1',
    username: 'tester',
  });
  assert.equal(env.HTTP_PROXY, 'http://127.0.0.1:54321');
  assert.equal(env.HTTPS_PROXY, 'http://127.0.0.1:54321');
  assert.equal(env.ALL_PROXY, 'socks5h://127.0.0.1:54321');
  assert.equal(env.NODE_USE_ENV_PROXY, '1');
  assert.equal(env.TZ, 'Pacific/Honolulu');
});

test('real Seatbelt profile blocks direct outbound sockets and hardware UUID while permitting only the verified SOCKS5 front', onlyMac, async t => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'envara-seatbelt-real-'));
  t.after(() => rm(tmp, { recursive: true, force: true }));

  // Echo target behind our mock authenticated upstream SOCKS5 server.
  const echo = net.createServer(sock => sock.pipe(sock));
  await new Promise(resolve => echo.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => echo.close(() => resolve())));

  // Forbidden direct listener (Seatbelt must block connections to this port).
  const forbidden = net.createServer(sock => sock.end('SHOULD_BE_BLOCKED'));
  await new Promise(resolve => forbidden.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => forbidden.close(() => resolve())));

  const upstream = await createMockAuthenticatedSocks5Upstream({
    expectedUser: 'env-user',
    expectedPass: 'env-secret',
    targetHost: '127.0.0.1',
    targetPort: echo.address().port,
  });
  t.after(() => upstream.close());

  let rootPid = null;
  let verifierChild = null;
  const verifyPeer = async clientPort => {
    if (!rootPid) return false;
    return new Promise(resolve => {
      const check = spawn(verifierPath, ['tcp-family-check', String(rootPid), String(clientPort), String(front.port)], {
        stdio: ['ignore', 'pipe', 'ignore'],
      });
      let out = '';
      check.stdout.on('data', chunk => { out += chunk.toString('utf8'); });
      check.once('close', () => {
        try { resolve(JSON.parse(out).verified === true); } catch { resolve(false); }
      });
    });
  };

  const front = await createSeatbeltSocksFront({
    upstream: { host: '127.0.0.1', port: upstream.port, username: 'env-user', password: 'env-secret' },
    authorizePeer: verifyPeer,
  });
  t.after(async () => {
    verifierChild?.kill('SIGKILL');
    await front.close();
  });

  const profile = buildAttachedAppSeatbeltProfile({ frontPort: front.port, socketRoots: [tmp] });
  const probeScript = path.join(tmp, 'probe.mjs');
  await writeFile(probeScript, `
    import net from 'node:net';
    import { execFileSync } from 'node:child_process';
    const frontPort = ${front.port};
    const forbiddenPort = ${forbidden.address().port};
    const result = { directBlocked: false, uuidBlocked: false, socksEcho: null, httpConnectEcho: null, httpForwardEcho: null };

    // 1. Direct connection to forbidden localhost port must fail with EPERM.
    await new Promise(resolve => {
      const s = net.createConnection({ host: '127.0.0.1', port: forbiddenPort });
      s.once('error', err => { result.directBlocked = err.code === 'EPERM' || err.code === 'EACCES'; resolve(); });
      s.once('connect', () => { s.destroy(); resolve(); });
    });

    // 2. Reading kern.uuid and IOPlatformUUID/SerialNumber must return empty / stripped under Seatbelt.
    const uuidOut = execFileSync('/usr/sbin/sysctl', ['-n', 'kern.uuid'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
    const ioregOut = execFileSync('/usr/sbin/ioreg', ['-rd1', '-c', 'IOPlatformExpertDevice'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });
    result.uuidBlocked = uuidOut === '' && !ioregOut.includes('IOPlatformUUID') && !ioregOut.includes('IOPlatformSerialNumber');

    // 3. Connecting to the allowed SOCKS5 front must succeed and relay payload through authenticated upstream.
    await new Promise((resolve, reject) => {
      const s = net.createConnection({ host: '127.0.0.1', port: frontPort });
      let stage = 0;
      let buf = Buffer.alloc(0);
      s.once('connect', () => s.write(Buffer.from([5, 1, 0])));
      s.on('data', chunk => {
        buf = Buffer.concat([buf, chunk]);
        if (stage === 0 && buf.length >= 2) {
          if (buf[0] !== 5 || buf[1] !== 0) return reject(new Error('bad greeting'));
          buf = buf.subarray(2);
          stage = 1;
          const domain = Buffer.from('example.invalid');
          s.write(Buffer.concat([Buffer.from([5, 1, 0, 3, domain.length]), domain, Buffer.from([0, 80])]));
        } else if (stage === 1 && buf.length >= 10) {
          if (buf[1] !== 0) return reject(new Error('bad connect'));
          buf = buf.subarray(10);
          stage = 2;
          s.write('ENVARA_SEATBELT_OK');
        } else if (stage === 2 && buf.length >= 18) {
          result.socksEcho = buf.toString('utf8');
          s.destroy();
          resolve();
        }
      });
      s.once('error', reject);
    });

    // 4. Connecting via HTTP CONNECT (used by Claude Desktop's embedded Claude Code CLI via HTTPS_PROXY) must also work.
    await new Promise((resolve, reject) => {
      const s = net.createConnection({ host: '127.0.0.1', port: frontPort });
      let established = false;
      let buf = Buffer.alloc(0);
      s.once('connect', () => s.write('CONNECT api.anthropic.invalid:443 HTTP/1.1\\r\\nHost: api.anthropic.invalid:443\\r\\n\\r\\n'));
      s.on('data', chunk => {
        buf = Buffer.concat([buf, chunk]);
        if (!established) {
          const text = buf.toString('latin1');
          const end = text.indexOf('\\r\\n\\r\\n');
          if (end >= 0) {
            if (!text.startsWith('HTTP/1.1 200 ')) return reject(new Error('bad connect status: ' + text));
            established = true;
            buf = buf.subarray(end + 4);
            s.write('ENVARA_HTTP_CONNECT_OK');
          }
        } else if (buf.length >= 22) {
          result.httpConnectEcho = buf.toString('utf8');
          s.destroy();
          resolve();
        }
      });
      s.once('error', reject);
    });

    // 5. Plain HTTP proxy request (HTTP_PROXY=http://127.0.0.1:frontPort) must rewrite to origin-form and relay through upstream SOCKS5.
    await new Promise((resolve, reject) => {
      const s = net.createConnection({ host: '127.0.0.1', port: frontPort });
      let text = '';
      s.once('connect', () => s.write('GET http://example.invalid/ping HTTP/1.1\\r\\nHost: example.invalid\\r\\nProxy-Connection: keep-alive\\r\\n\\r\\n'));
      s.on('data', chunk => {
        text += chunk.toString('latin1');
        if (text.includes('\\r\\n\\r\\n')) {
          result.httpForwardEcho = text.startsWith('GET /ping HTTP/1.1\\r\\n') && !text.includes('Proxy-Connection');
          s.destroy();
          resolve();
        }
      });
      s.once('error', reject);
    });
    console.log(JSON.stringify(result));
  `);

  const child = spawn('/usr/bin/sandbox-exec', ['-p', profile, process.execPath, probeScript], {
    detached: true,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  rootPid = child.pid;

  // Simultaneously verify that an UNRELATED process (this test runner!) is refused by the SOCKS5 front.
  const unrelatedRefused = await new Promise(resolve => {
    const rogue = net.createConnection({ host: '127.0.0.1', port: front.port });
    let gotData = false;
    rogue.once('connect', () => rogue.write(Buffer.from([5, 1, 0])));
    rogue.on('data', () => { gotData = true; });
    rogue.once('close', () => resolve(!gotData));
    rogue.once('error', () => resolve(!gotData));
  });
  assert.equal(unrelatedRefused, true, 'unrelated host process must be refused by peer-family verifier');

  let stdout = '';
  let stderr = '';
  child.stdout.on('data', chunk => { stdout += chunk.toString('utf8'); });
  child.stderr.on('data', chunk => { stderr += chunk.toString('utf8'); });
  const exitCode = await new Promise(resolve => child.once('close', resolve));
  assert.equal(exitCode, 0, `sandboxed probe failed: ${stderr}`);
  const parsed = JSON.parse(stdout.trim());
  assert.deepEqual(parsed, { directBlocked: true, uuidBlocked: true, socksEcho: 'ENVARA_SEATBELT_OK', httpConnectEcho: 'ENVARA_HTTP_CONNECT_OK', httpForwardEcho: true });
});

test('MacOSSeatbeltApplicationRouting refuses already-running original app and runs clean start/stop lifecycle', onlyMac, async t => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'envara-seatbelt-mgr-'));
  t.after(() => rm(tmp, { recursive: true, force: true }));
  const dataRoot = path.join(tmp, 'attached-app-data');
  const aliasRoot = path.join(tmp, 'aliases');
  const fakeApp = path.join(tmp, 'Fake.app');
  const fakeExec = path.join(fakeApp, 'Contents/MacOS/Fake');
  await mkdir(path.dirname(fakeExec), { recursive: true });
  await writeFile(fakeExec, '#!/bin/sh\nsleep 30\n', { mode: 0o755 });

  let simulateOriginalRunning = true;
  const preparedKeychainHomes = [];
  const routing = new MacOSSeatbeltApplicationRouting({
    dataRoot,
    aliasRoot,
    peerVerifierPath: verifierPath,
    prepareKeychain: async ({ home }) => { preparedKeychainHomes.push(home); return { status: 'ready', changed: true }; },
    inspectApplication: async () => ({ path: fakeApp, executablePath: fakeExec, identity: 'bundle:com.example.fake', name: 'Fake' }),
    inspectCompatibility: async () => ({ supported: true, adapter: 'chromium-front' }),
    verifyUpstream: async () => {},
    exec: (_file, _args, _opts, cb) => cb(null, simulateOriginalRunning ? `9999 1 9999 ${process.getuid()} ${fakeExec}\n` : ''),
    spawn: (file, args, opts) => {
      if (file === verifierPath) return spawn(file, args, opts);
      // Spawn an inert long-lived detached child instead of executing Chromium flags on /bin/sh.
      return spawn('/bin/sleep', ['5'], { detached: true, stdio: 'ignore' });
    },
  });
  t.after(() => routing.shutdown());

  const avail = await routing.controlledNotionTrialAvailability();
  assert.deepEqual(avail, { controlledNotionTrialAvailable: true, errorCode: null });

  const request = {
    application: { id: 'app_fake', profileId: 'prof_hawaii', path: fakeApp, executablePath: fakeExec, identity: 'bundle:com.example.fake', args: [] },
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

  // 1. Original running instance must fail cleanly with APPLICATION_ORIGINAL_RUNNING.
  await assert.rejects(() => routing.controlledNotionTrial(request), { code: 'APPLICATION_ORIGINAL_RUNNING' });
  assert.ok(notionTrialErrorHint('APPLICATION_ORIGINAL_RUNNING')?.includes('原版'));
  assert.equal(safeNotionTrial({ id: 'app_fake', notionTrial: routing.controlledNotionTrialSnapshot({ applicationId: 'app_fake' }) })?.errorCode, 'APPLICATION_ORIGINAL_RUNNING');

  // 2. When no original instance runs, launch reaches running and stop cleans up cleanly.
  simulateOriginalRunning = false;
  const runPromise = routing.controlledNotionTrial(request);
  // Wait until running.
  for (let i = 0; i < 40; i++) {
    if (routing.controlledNotionTrialSnapshot({ applicationId: 'app_fake' }).phase === 'running') break;
    await new Promise(resolve => setTimeout(resolve, 50));
  }
  const runningSnap = routing.controlledNotionTrialSnapshot({ applicationId: 'app_fake' });
  assert.equal(runningSnap.phase, 'running');
  assert.equal(runningSnap.active, true);
  assert.equal(preparedKeychainHomes.length, 1);
  assert.ok(preparedKeychainHomes[0].endsWith('/Home'));
  const regId = pfApplicationRegistrationId(fakeApp);
  assert.ok(Number.isInteger(routing.activePidForRegistration(regId)));

  // Verify LinkRouter maps links from the managed Seatbelt PID to the environment's browser.
  const opened = [];
  const router = new LinkRouter({
    service: {
      snapshot: async () => ({ profiles: [{ id: 'prof_hawaii', name: '夏威夷1', proxyId: 'px1' }], proxies: [{ id: 'px1' }] }),
      openProfileLink: async ({ id, url }) => { opened.push({ profileId: id, url }); },
    },
    applications: { snapshot: async () => ({ applications: [request.application] }) },
    terminal: { linkBrowser: () => null },
    openDefault: async () => { throw new Error('must not open outside'); },
    registrationRoot: '/Library/PrivilegedHelperTools/io.envara.pf-apps',
    activeManagedRegistrations: () => routing.activeManagedRegistrations(),
    ps: async () => ({ stdout: `${routing.activePidForRegistration(regId)} 1 ${fakeExec}\n55555 ${routing.activePidForRegistration(regId)} ${fakeExec} Helper\n` }),
  });
  await router.openFromProcess({ pid: 55555, url: 'https://claude.ai/login' });
  assert.deepEqual(opened, [{ profileId: 'prof_hawaii', url: 'https://claude.ai/login' }]);

  const stopped = await routing.stopControlledNotionTrial({ applicationId: 'app_fake' });
  const finished = await runPromise;
  assert.equal(stopped.phase, 'cleaned');
  assert.equal(finished.cleanupComplete, true);
  assert.equal(finished.cleanupUncertain, false);
  assert.equal(routing.activePidForRegistration(regId), null);
  await routing.shutdown();
});

test('ClaudeKeychainManager prepares isolated attached-app HOME so Security.framework resolves login keychain under Seatbelt', onlyMac, async t => {
  const tmp = await mkdtemp(path.join(os.tmpdir(), 'envara-seatbelt-kc-'));
  t.after(() => rm(tmp, { recursive: true, force: true }));
  const paths = await prepareAttachedAppDataPaths({
    dataRoot: path.join(tmp, 'attached-app-data'),
    environmentId: 'env-test-kc',
    registrationId: 'reg-test-kc',
    aliasRoot: path.join(tmp, 'aliases'),
  });
  const resourcesDir = fileURLToPath(new URL('../build/claude-keychain', import.meta.url));
  const manager = new ClaudeKeychainManager({ resourcesDir });
  const prepared = await manager.prepare({ home: paths.home, hostHome: os.homedir() });
  assert.equal(prepared.status, 'ready');
  const selector = path.join(paths.home, 'Library', 'Preferences', 'com.apple.security.plist');
  assert.ok((await stat(selector)).isFile(), 'isolated HOME must receive com.apple.security.plist selector');

  const profile = buildAttachedAppSeatbeltProfile({ frontPort: 54321, socketRoots: paths.socketRoots });
  const out = await new Promise((resolve, reject) => {
    const child = spawn('/usr/bin/sandbox-exec', ['-p', profile, '/usr/bin/security', 'default-keychain'], {
      env: { HOME: paths.home, PATH: '/usr/bin:/bin', LC_ALL: 'C' },
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', chunk => { stdout += chunk.toString('utf8'); });
    child.stderr.on('data', chunk => { stderr += chunk.toString('utf8'); });
    child.once('close', code => code === 0 ? resolve(stdout.trim()) : reject(new Error(`exit ${code}: ${stderr}`)));
  });
  assert.ok(out.includes('login.keychain'), `expected login keychain under Seatbelt with isolated HOME, got: ${out}`);
});
