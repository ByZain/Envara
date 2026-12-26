// Zero-PF macOS transparent userspace utun + dedicated-GID attached-application router.
// Launches signed applications directly (no app cloning, no proxy flags, no
// HTTP_PROXY/HTTPS_PROXY/ALL_PROXY env vars). Outbound traffic from the app's
// dedicated GID is routed in userspace by EnvaraTunRouter (sing-tun + gVisor,
// TLS SNI / HTTP Host sniffing -> authenticated Envara upstream SOCKS5 proxy),
// while unrelated host traffic bypasses private/LAN routes in kernel and flows
// DIRECT via the active default physical interface (IP_BOUND_IF). Zero PF rules
// and zero pfctl calls — completely avoids the XNU pf_socket_lookup() deadlock.
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { access, chmod, lstat } from 'node:fs/promises';
import { execFile, spawn as spawnChild } from 'node:child_process';
import { isIP } from 'node:net';
import { inspectLocalApplication } from './application-service.mjs';
import { inspectApplicationCompatibility } from './application-compatibility.mjs';
import { pruneAttachedApplicationCache } from './application-data.mjs';
import { prepareAttachedAppDataPaths } from './macos-seatbelt-application-routing.mjs';
import { pfAttachEnvironmentId, pfApplicationRegistrationId } from '../native/macos-pf-routing/policy.mjs';
import { NotionSOCKSReader } from '../native/macos-pf-routing/notion-socks-reader.mjs';

export const MACOS_TRANSPARENT_PF_BACKEND = 'transparent-pf';
const SANDBOX_EXEC = '/usr/bin/sandbox-exec';
const VSCODE_BUNDLE_IDS = new Set(['com.microsoft.VSCode', 'com.microsoft.VSCodeInsiders']);
const LAST_STATE_BY_APP_LIMIT = 64;
const FALLBACK_TRANSPARENT_LOCALE = { bcp47: 'en-US', appleLocale: 'en_US', posixLocale: 'en_US.UTF-8' };
const TRANSPARENT_LOCALE_PATTERN = /^[A-Za-z]{2,3}(?:-[A-Za-z]{4})?(?:-(?:[A-Za-z]{2}|\d{3}))?$/;

const safeId = value => typeof value === 'string' && /^[A-Za-z0-9_-]{1,160}$/.test(value);
const validBundlePath = value => typeof value === 'string' && path.isAbsolute(value) && value.endsWith('.app') &&
  value.length > 5 && value.length <= 4096 && !/[\0\r\n"\\]/.test(value) &&
  value.split('/').every(segment => segment !== '.' && segment !== '..');
const fail = (code, message = '附加软件启动失败。') => Object.assign(new Error(message), { code });

function normalizeTransparentLocale(locale) {
  if (typeof locale !== 'string') return FALLBACK_TRANSPARENT_LOCALE;
  const candidate = locale.trim().replaceAll('_', '-');
  if (!TRANSPARENT_LOCALE_PATTERN.test(candidate)) return FALLBACK_TRANSPARENT_LOCALE;
  const [language, ...subtags] = candidate.split('-');
  const langLower = language.toLowerCase();
  const canonical = [langLower];
  let region = null;
  for (const subtag of subtags) {
    if (subtag.length === 4) {
      canonical.push(`${subtag[0].toUpperCase()}${subtag.slice(1).toLowerCase()}`);
    } else {
      const upper = subtag.toUpperCase();
      canonical.push(upper);
      if (/^[A-Z]{2}$/.test(upper)) region = upper;
    }
  }
  const bcp47 = canonical.join('-');
  const appleLocale = bcp47.replaceAll('-', '_');
  const posixLocale = region ? `${langLower}_${region}.UTF-8` : FALLBACK_TRANSPARENT_LOCALE.posixLocale;
  return { bcp47, appleLocale, posixLocale };
}

export function buildTransparentPrivacySeatbeltProfile() {
  return [
    '(version 1)(allow default)',
    '(deny mach-lookup (global-name "com.apple.nsurlsessiond") (global-name "com.apple.nsurlsessiond-launchondemand"))',
    '(deny iokit-get-properties (iokit-property "IOPlatformSerialNumber" "IOPlatformUUID"))',
    '(deny iokit-get-properties (iokit-property "IOMACAddress"))',
    '(deny iokit-get-properties (iokit-property "local-mac-address"))',
    '(deny syscall-unix (syscall-number SYS_gethostuuid))',
    '(deny sysctl-read (sysctl-name "kern.uuid"))',
    '(deny mach-lookup',
    ' (global-name "com.apple.CoreLocation.agent")',
    ' (global-name "com.apple.locationd.desktop.registration")',
    ' (global-name "com.apple.locationd.desktop.synchronous")',
    ' (global-name "com.apple.locationd.desktop.agent")',
    ' (global-name "com.apple.locationd.desktop.spi")',
    ' (global-name "com.apple.locationd.registration")',
    ' (global-name "com.apple.locationd.synchronous"))',
    '(deny mach-lookup',
    ' (global-name "com.apple.airportd")',
    ' (global-name "com.apple.wifi.WiFiAgent")',
    ' (global-name "com.apple.wifip2pd")',
    ' (global-name "com.apple.WiFiVelocityAgent"))',
    '(deny mach-lookup',
    ' (global-name "com.apple.bluetoothd")',
    ' (global-name "com.apple.server.bluetooth.classic.xpc")',
    ' (global-name "com.apple.server.bluetooth.le.att.xpc"))',
    '(deny mach-lookup',
    ' (global-name "com.apple.geod")',
    ' (global-name "com.apple.routined.registration")',
    ' (global-name "com.apple.CoreRoutine.registration"))',
  ].join('');
}

export function buildTransparentAppLaunchArguments({ executablePath, bundleIdentifier, paths, locale = null }) {
  const isVSCode = VSCODE_BUNDLE_IDS.has(bundleIdentifier);
  const userDataDir = isVSCode ? paths.userDataAlias : paths.userData;
  const { bcp47, appleLocale } = normalizeTransparentLocale(locale);
  const args = [
    '-p',
    buildTransparentPrivacySeatbeltProfile(),
    executablePath,
    '--no-proxy-server',
    '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
    `--user-data-dir=${userDataDir}`,
    `--lang=${bcp47}`,
    '--no-sandbox',
    `--disk-cache-dir=${paths.cache}`,
    '--disable-features=AsyncDns',
    '--disable-quic',
    '--deny-permission-prompts',
    '-AppleLanguages', `(${bcp47})`,
    '-AppleLocale', appleLocale,
  ];
  if (isVSCode) {
    args.push(`--extensions-dir=${paths.extensions}`, `--shared-data-dir=${paths.sharedData}`);
  }
  return args;
}

export function buildTransparentAppEnvironment({ paths, timezone, locale, profileId, applicationId, username }) {
  const { posixLocale } = normalizeTransparentLocale(locale);
  return {
    HOME: paths.home,
    USER: username,
    LOGNAME: username,
    PATH: '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin',
    LANG: posixLocale,
    LC_CTYPE: posixLocale,
    LC_ALL: posixLocale,
    TZ: timezone,
    ...(locale ? { ENVARA_BROWSER_LOCALE: locale } : {}),
    TMPDIR: `${paths.tempAlias}/`,
    TMP: paths.tempAlias,
    TEMP: paths.tempAlias,
    XDG_CACHE_HOME: paths.cache,
    XDG_CONFIG_HOME: paths.userData,
    ENVARA_PROFILE_ID: profileId,
    ENVARA_APPLICATION_ID: applicationId,
  };
}

async function listUserProcesses(run = execFile) {
  const { stdout } = await new Promise((resolve, reject) =>
    run('/bin/ps', ['-axo', 'pid=,ppid=,pgid=,uid=,comm='],
      { timeout: 5000, maxBuffer: 4 * 1024 * 1024, env: { PATH: '/usr/bin:/bin', LC_ALL: 'C' } },
      (error, out) => error ? reject(error) : resolve({ stdout: String(out ?? '') })));
  return stdout.split('\n').map(line => /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(.+?)\s*$/.exec(line)).filter(Boolean)
    .map(([, pid, ppid, pgid, uid, comm]) => ({ pid: Number(pid), ppid: Number(ppid), pgid: Number(pgid), uid: Number(uid), comm }));
}

async function detectExistingBundleInstance({ bundlePath, executablePath, uid, run = execFile }) {
  const rows = await listUserProcesses(run).catch(() => []);
  const bundlePrefix = `${bundlePath}/Contents/MacOS/`;
  return rows.some(row => row.uid === uid && (row.comm === executablePath || row.comm.startsWith(bundlePrefix)));
}

function connectTcp({ host, port }, timeoutMs, signal) {
  return new Promise((resolve, reject) => {
    if (signal.aborted) { reject(new Error('ABORTED')); return; }
    const socket = net.createConnection({ host, port });
    const onAbort = () => { cleanup(); socket.destroy(); reject(new Error('ABORTED')); };
    const timer = setTimeout(() => { cleanup(); socket.destroy(); reject(new Error('TIMEOUT')); }, timeoutMs);
    const cleanup = () => {
      clearTimeout(timer);
      signal.removeEventListener('abort', onAbort);
      socket.off('connect', onConnect);
      socket.off('error', onError);
    };
    const onConnect = () => { cleanup(); resolve(socket); };
    const onError = () => { cleanup(); socket.destroy(); reject(new Error('CONNECT_FAILED')); };
    signal.addEventListener('abort', onAbort, { once: true });
    socket.once('connect', onConnect);
    socket.once('error', onError);
  });
}

async function authenticateUpstreamSocks(route) {
  const abort = new AbortController();
  const socket = await connectTcp({ host: route.host, port: route.port }, 5000, abort.signal);
  try {
    const reader = new NotionSOCKSReader(socket, { signal: abort.signal });
    socket.write(Buffer.from([5, 1, 2]));
    const method = await reader.read(2, 5000);
    if (method[0] !== 5 || method[1] !== 2) throw new Error('AUTH_METHOD');
    const user = Buffer.from(route.username, 'utf8');
    const pass = Buffer.from(route.password, 'utf8');
    const auth = Buffer.concat([Buffer.from([1, user.length]), user, Buffer.from([pass.length]), pass]);
    try { socket.write(auth); } finally { auth.fill(0); }
    const reply = await reader.read(2, 5000);
    if (reply[0] !== 1 || reply[1] !== 0) throw new Error('AUTH_REFUSED');
    reader.release();
  } finally {
    abort.abort();
    socket.destroy();
  }
}

async function ensurePrivateKeychainDirs(home) {
  const uid = process.getuid?.();
  for (const dir of [home, path.join(home, 'Library'), path.join(home, 'Library', 'Preferences')]) {
    try {
      const info = await lstat(dir);
      if (info.isDirectory() && !info.isSymbolicLink() && (uid == null || info.uid === uid) && (info.mode & 0o777) !== 0o700) {
        await chmod(dir, 0o700);
      }
    } catch (error) {
      if (error.code !== 'ENOENT') throw error;
    }
  }
}

class AuthorizedRootDaemonClient {
  constructor({ helperPath, nodePath, daemonScript, spawn = spawnChild, onRunEnded = () => {}, onDisconnect = () => {} }) {
    this.helperPath = helperPath;
    this.nodePath = nodePath;
    this.daemonScript = daemonScript;
    this.spawn = spawn;
    this.onRunEnded = onRunEnded;
    this.onDisconnect = onDisconnect;
    this.child = null;
    this.readyPromise = null;
    this.nextId = 1;
    this.pending = new Map();
  }

  isAlive() {
    return Boolean(this.child && this.child.exitCode === null && this.child.signalCode === null && !this.child.killed);
  }

  async ensureConnected() {
    if (this.readyPromise && this.isAlive()) return this.readyPromise;
    this.readyPromise = new Promise((resolve, reject) => {
      let settled = false;
      const settle = (err) => {
        if (settled) return;
        settled = true;
        if (err) {
          this.readyPromise = null;
          reject(err);
        } else {
          resolve();
        }
      };

      const child = this.spawn(this.helperPath, ['--authorize', this.nodePath, this.daemonScript], {
        shell: false,
        cwd: '/',
        env: { PATH: '/usr/sbin:/sbin:/usr/bin:/bin', LANG: 'C' },
        stdio: ['pipe', 'pipe', 'ignore'],
      });
      this.child = child;
      child.stdin.on('error', () => {});

      const rl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
      rl.on('line', line => {
        let msg;
        try { msg = JSON.parse(line); } catch { return; }
        if (msg.type === 'ready') {
          settle(null);
        } else if (msg.type === 'auth_error') {
          settle(fail(msg.code || 'APPLICATION_ROUTING_AUTHORIZATION_REQUIRED', '未获得系统管理员授权，无法建立透明网络隧道。'));
        } else if (msg.type === 'reply' && this.pending.has(msg.id)) {
          const item = this.pending.get(msg.id);
          this.pending.delete(msg.id);
          clearTimeout(item.timer);
          if (msg.ok) item.resolve(msg.result);
          else item.reject(fail(msg.code || 'APPLICATION_ROUTING_NOT_READY', msg.message || '透明隧道操作失败。'));
        } else if (msg.type === 'run-ended') {
          this.onRunEnded(msg);
        }
      });

      const onEnd = () => {
        rl.close();
        if (this.child === child) {
          this.child = null;
          this.readyPromise = null;
        }
        settle(fail('APPLICATION_ROUTING_AUTHORIZATION_REQUIRED', '透明网络隧道守护进程已断开。'));
        for (const [id, item] of this.pending) {
          clearTimeout(item.timer);
          item.reject(fail('APPLICATION_ROUTING_NOT_READY', '透明网络隧道守护进程意外断开。'));
          this.pending.delete(id);
        }
        this.onDisconnect();
      };
      child.once('error', onEnd);
      child.once('close', onEnd);
    });
    return this.readyPromise;
  }

  async request(payload, timeoutMs = 30000) {
    await this.ensureConnected();
    if (!this.isAlive() || !this.child?.stdin?.writable) {
      throw fail('APPLICATION_ROUTING_NOT_READY');
    }
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(fail('PF_HELPER_TIMEOUT', '透明网络隧道操作超时。'));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      try {
        this.child.stdin.write(`${JSON.stringify({ id, ...payload })}\n`);
      } catch {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(fail('APPLICATION_ROUTING_NOT_READY'));
      }
    });
  }

  async close() {
    if (!this.isAlive()) return;
    try {
      await this.request({ op: 'shutdown' }, 8000);
    } catch {}
    if (this.child) {
      try { this.child.stdin.end(); } catch {}
      const child = this.child;
      await new Promise(resolve => {
        const timer = setTimeout(() => {
          try { child.kill('SIGTERM'); } catch {}
          resolve();
        }, 3000);
        child.once('close', () => { clearTimeout(timer); resolve(); });
      });
    }
    this.child = null;
    this.readyPromise = null;
  }
}

export class MacOSTransparentPFRouting {
  constructor({
    dataRoot,
    helperPath,
    daemonScript,
    nodePath,
    tunRouterPath = null,
    mihomoPath = null,
    prepareKeychain = null,
    inspectApplication = inspectLocalApplication,
    inspectCompatibility = inspectApplicationCompatibility,
    onNotionTrialEvent = () => {},
    onNotionTrialDiagnostics = async () => {},
    onApplicationHousekeeping = null,
    pruneApplicationData = ({ environmentId, registrationId }) =>
      pruneAttachedApplicationCache({ environmentId, registrationId, root: dataRoot }),
    spawn = spawnChild,
    exec = execFile,
    verifyUpstream = authenticateUpstreamSocks,
    checkTunConflict = null,
    aliasRoot = null,
    daemonClient = null,
    getDirectRulesConfig = null,
  } = {}) {
    if (typeof dataRoot !== 'string' || !path.isAbsolute(dataRoot)) throw fail('APPLICATION_ROUTING_UNAVAILABLE');
    this.dataRoot = dataRoot;
    this.aliasRoot = aliasRoot;
    this.helperPath = helperPath;
    this.daemonScript = daemonScript;
    this.nodePath = nodePath;
    this.tunRouterPath = tunRouterPath ?? (helperPath ? path.join(path.dirname(helperPath), 'EnvaraTunRouter') : null);
    this.getDirectRulesConfig = typeof getDirectRulesConfig === 'function' ? getDirectRulesConfig : null;
    this.mihomoPath = mihomoPath;
    this.prepareKeychain = prepareKeychain;
    this.inspectApplication = inspectApplication;
    this.inspectCompatibility = inspectCompatibility;
    this.onEvent = onNotionTrialEvent;
    this.persistDiagnostics = onNotionTrialDiagnostics;
    this.afterHousekeeping = onApplicationHousekeeping;
    this.pruneApplicationData = pruneApplicationData;
    this.spawn = spawn;
    this.exec = exec;
    this.verifyUpstream = verifyUpstream;
    this.checkTunConflictFn = checkTunConflict;
    this.runs = new Map();
    this.activeUtun = null;
    this.lastStateByApp = new Map();
    this.latestApplicationId = null;
    this.housekeeping = null;
    this.closed = false;
    this.closing = false;

    this.daemon = daemonClient ?? new AuthorizedRootDaemonClient({
      helperPath,
      nodePath,
      daemonScript,
      spawn,
      onRunEnded: event => this.handleDaemonRunEnded(event),
      onDisconnect: () => this.handleDaemonDisconnect(),
    });

    const self = this;
    this.notionTrial = {
      get state() { return self.primaryState(); },
      get pending() { return self.anyPending(); },
      get housekeeping() { return self.housekeeping; },
    };
  }

  handleDaemonRunEnded(event) {
    for (const run of this.runs.values()) {
      if (run.state.runId === event.runId) {
        run.endedResolve?.({
          kind: 'ended',
          cleaned: event.cleaned !== false,
          reason: event.reason,
          code: typeof event.code === 'string' ? event.code : null,
          conflictInterface: typeof event.conflictInterface === 'string' ? event.conflictInterface : null,
          conflictDestination: typeof event.conflictDestination === 'string' ? event.conflictDestination : null,
        });
        return;
      }
    }
  }

  handleDaemonDisconnect() {
    for (const run of this.runs.values()) {
      run.endedResolve?.({ kind: 'disconnected', cleaned: false, reason: 'daemon-disconnected' });
    }
  }

  primaryState() {
    for (const run of this.runs.values()) return run.state;
    if (this.latestApplicationId) return this.lastStateByApp.get(this.latestApplicationId) ?? null;
    return null;
  }

  anyPending() {
    const active = [...this.runs.values()].map(run => run.done).filter(Boolean);
    return active.length ? Promise.allSettled(active) : null;
  }

  rememberLastState(applicationId, state) {
    this.lastStateByApp.delete(applicationId);
    this.lastStateByApp.set(applicationId, state);
    for (const key of this.lastStateByApp.keys()) {
      if (this.lastStateByApp.size <= LAST_STATE_BY_APP_LIMIT) break;
      if (key === applicationId || this.runs.has(key)) continue;
      this.lastStateByApp.delete(key);
    }
  }

  activePidForRegistration(registrationId) {
    for (const run of this.runs.values()) {
      if (run.registrationId === registrationId && run.state.active && run.rootPid) return run.rootPid;
    }
    return null;
  }

  activeManagedRegistrations() {
    const map = new Map();
    for (const run of this.runs.values()) {
      if (run.state.active && run.rootPid && run.registrationId) {
        map.set(run.registrationId, { rootPid: run.rootPid, executablePath: run.executablePath });
      }
    }
    return map;
  }

  async controlledNotionTrialAvailability() {
    if (process.platform !== 'darwin') {
      return { controlledNotionTrialAvailable: false, errorCode: 'PF_NOTION_TRIAL_PLATFORM_REQUIRED' };
    }
    try {
      await access(SANDBOX_EXEC, constants.R_OK | constants.X_OK);
      if (this.helperPath) await access(this.helperPath, constants.R_OK | constants.X_OK);
      if (this.tunRouterPath) await access(this.tunRouterPath, constants.R_OK | constants.X_OK);
      if (this.daemonScript) await access(this.daemonScript, constants.R_OK);
      if (this.nodePath) await access(this.nodePath, constants.R_OK | constants.X_OK);
      return { controlledNotionTrialAvailable: true, errorCode: null };
    } catch {
      return { controlledNotionTrialAvailable: false, errorCode: 'APPLICATION_ROUTING_UNAVAILABLE' };
    }
  }

  async detectCompetingTunVpn() {
    const ignoreIface = this.runs.size > 0 && typeof this.activeUtun === 'string' ? this.activeUtun : '';
    if (typeof this.checkTunConflictFn === 'function') {
      try {
        const res = await this.checkTunConflictFn({ ignoreIface });
        return res?.conflict === true
          ? { detected: true, interface: String(res.interface || ''), destination: String(res.destination || ''), reason: String(res.reason || 'competing-tun-vpn') }
          : null;
      } catch {
        return null;
      }
    }
    if (process.platform !== 'darwin' || !this.tunRouterPath) return null;
    try {
      const args = ignoreIface ? ['--check-conflict', ignoreIface] : ['--check-conflict'];
      const { stdout } = await new Promise((resolve, reject) =>
        this.exec(this.tunRouterPath, args, { timeout: 4000, maxBuffer: 65536, env: { PATH: '/usr/sbin:/sbin:/usr/bin:/bin', LC_ALL: 'C' } },
          (error, out) => error ? reject(error) : resolve({ stdout: String(out ?? '') })));
      const parsed = JSON.parse(stdout.trim() || '{}');
      if (parsed?.conflict === true) {
        return {
          detected: true,
          interface: typeof parsed.interface === 'string' ? parsed.interface : '',
          destination: typeof parsed.destination === 'string' ? parsed.destination : '',
          reason: typeof parsed.reason === 'string' ? parsed.reason : 'competing-tun-vpn',
        };
      }
      return null;
    } catch {
      return null;
    }
  }

  async status() {
    const availability = await this.controlledNotionTrialAvailability();
    const ok = availability.controlledNotionTrialAvailable === true;
    const authorized = ok && this.daemon.isAlive();
    const tunConflict = ok ? await this.detectCompetingTunVpn() : null;
    return {
      platform: 'darwin',
      backend: MACOS_TRANSPARENT_PF_BACKEND,
      requiresAppleNetworkExtension: false,
      installed: ok,
      authorized,
      ready: false,
      productionReady: false,
      protected: false,
      status: ok ? 'ready' : 'unavailable',
      message: ok ? '透明网络隧道组件已就绪（用户态 utun 按进程组分流，不启用 PF 规则），首次启动软件时将通过 macOS 系统密码框授权。' : '透明网络隧道组件不可用。',
      component: { name: 'envara-transparent-tun', version: '2', available: ok, verified: ok, installed: ok },
      tunConflict,
      controlledNotionTrialAvailable: ok,
      controlledNotionTrialErrorCode: availability.errorCode,
    };
  }

  async setup() {
    return this.status();
  }

  controlledNotionTrialSnapshot({ applicationId } = {}) {
    const run = applicationId
      ? (this.runs.get(applicationId) ?? null)
      : (this.runs.values().next().value ?? null);
    const state = run?.state
      ?? (applicationId
        ? (this.lastStateByApp.get(applicationId) ?? null)
        : (this.latestApplicationId ? (this.lastStateByApp.get(this.latestApplicationId) ?? null) : null));
    if (!state) {
      return {
        applicationId: applicationId ?? null,
        active: false, phase: 'idle', staged: false, resumed: false,
        cleanupComplete: false, cleanupUncertain: false, cleanupRetryable: false,
        lifecyclePassed: false, errorCode: null, events: [],
        initialFailure: null, cleanupFailure: null,
        ready: false, protected: false, productionReady: false, genericApplicationRouting: false, udpSupported: false,
      };
    }
    const snapshot = structuredClone(state);
    if (!run) {
      snapshot.active = false;
      if (!this.daemon.isAlive()) snapshot.cleanupUncertain = false;
    }
    return snapshot;
  }

  emitEvent(state, stage, code = null) {
    const sequence = state.events.length ? state.events.at(-1).sequence + 1 : 1;
    const event = { sequence, stage, ...(code ? { code } : {}) };
    state.events.push(event);
    if (state.events.length > 64) state.events.shift();
    if (code) {
      state.errorCode ??= code;
      if (!state.initialFailure) state.initialFailure = { stage, code };
    }
    try { Promise.resolve(this.onEvent({ applicationId: state.applicationId, profileId: state.profileId, ...event })).catch(() => {}); } catch {}
    const report = {
      schema: 'envara.macos-pf-notion-trial-diagnostics/v1',
      diagnosticOnly: true,
      applicationId: state.applicationId,
      runId: state.runId,
      environmentId: state.environmentId,
      profile: 'seatbelt-front-only',
      phase: state.phase,
      initialFailure: state.initialFailure,
      cleanupFailure: state.cleanupFailure,
      active: state.active,
      staged: state.staged,
      resumed: state.resumed,
      cleanupComplete: state.cleanupComplete,
      cleanupUncertain: state.cleanupUncertain,
      events: structuredClone(state.events),
      ready: false, protected: false, productionReady: false, genericApplicationRouting: false, udpSupported: false,
    };
    try { Promise.resolve(this.persistDiagnostics(report)).catch(() => {}); } catch {}
  }

  async controlledNotionTrial({ application, context, activationAuthorized } = {}) {
    if (this.closed || this.closing) throw fail('APPLICATION_ROUTING_CLOSED');
    if (activationAuthorized !== true || !validBundlePath(application?.path) || !safeId(application?.id) || !safeId(application?.profileId)) {
      throw fail('PF_NOTION_TRIAL_REQUEST_INVALID');
    }
    if (this.runs.has(application.id)) throw fail('PF_NOTION_TRIAL_BUSY');
    if (context?.profileId !== application.profileId || context.network?.ok !== true || !isIP(context.network.ip ?? '') || !context.proxyEndpoint) {
      throw fail('PF_NOTION_TRIAL_CONTEXT_REQUIRED');
    }
    const route = context.proxyEndpoint;
    if (route.protocol !== 'socks5' || !['127.0.0.1', '::1'].includes(route.host) || !Number.isInteger(route.port) ||
        route.port < 1 || route.port > 65535 || !route.username || !route.password) {
      throw fail('APPLICATION_PROXY_UNAVAILABLE');
    }

    const runId = randomUUID();
    const environmentId = pfAttachEnvironmentId(application.profileId);
    const registrationId = pfApplicationRegistrationId(application.path);
    const state = {
      applicationId: application.id,
      profileId: application.profileId,
      runId,
      environmentId,
      active: true,
      phase: 'verifying',
      staged: false,
      resumed: false,
      cleanupComplete: false,
      cleanupUncertain: false,
      cleanupRetryable: false,
      lifecyclePassed: false,
      errorCode: null,
      initialFailure: null,
      cleanupFailure: null,
      events: [],
      ready: false, protected: false, productionReady: false, genericApplicationRouting: false, udpSupported: false,
    };
    const run = {
      applicationId: application.id,
      profileId: application.profileId,
      registrationId,
      environmentId,
      executablePath: application.executablePath,
      state,
      rootPid: null,
      stopRequested: false,
      stopResolve: null,
      endedResolve: null,
      done: null,
    };
    this.runs.set(application.id, run);
    this.rememberLastState(application.id, state);
    this.latestApplicationId = application.id;

    const execute = async () => {
      const checkStop = () => {
        if (this.closing || this.closed) throw fail('APPLICATION_ROUTING_CLOSED');
        if (run.stopRequested) throw fail('PF_NOTION_TRIAL_STOPPED');
      };
      try {
        this.emitEvent(state, 'verifying');
        const availability = await this.controlledNotionTrialAvailability();
        if (!availability.controlledNotionTrialAvailable) throw fail(availability.errorCode ?? 'APPLICATION_ROUTING_UNAVAILABLE');

        const local = await this.inspectApplication(application.path, { platform: 'darwin' });
        if (local.identity !== application.identity || local.executablePath !== application.executablePath) {
          throw fail('APPLICATION_APP_IDENTITY_REFUSED');
        }
        const compatibility = await this.inspectCompatibility(local);
        if (!compatibility?.supported) throw fail('APPLICATION_APP_IDENTITY_REFUSED');

        const uid = process.getuid?.() ?? 0;
        const alreadyRunning = await detectExistingBundleInstance({
          bundlePath: local.path,
          executablePath: local.executablePath,
          uid,
          run: this.exec,
        });
        if (alreadyRunning) throw fail('APPLICATION_ORIGINAL_RUNNING');

        const tunConflict = await this.detectCompetingTunVpn();
        if (tunConflict?.detected) {
          const detail = tunConflict.interface ? `（${tunConflict.interface}${tunConflict.destination ? ` · ${tunConflict.destination}` : ''}）` : '';
          throw fail('APPLICATION_TUN_CONFLICT', `检测到其他全局 TUN VPN${detail}正在接管公网路由，可能与境舱透明隧道冲突并导致真实 IP 泄漏。请先关闭其他全局 TUN VPN 后重试。`);
        }

        if (typeof this.afterHousekeeping === 'function') {
          await this.afterHousekeeping({ applicationId: application.id });
        }

        try { await this.verifyUpstream(route); } catch { throw fail('APPLICATION_PROXY_UNAVAILABLE'); }

        const paths = await prepareAttachedAppDataPaths({
          dataRoot: this.dataRoot,
          environmentId,
          registrationId,
          aliasRoot: this.aliasRoot,
        });

        if (typeof this.prepareKeychain === 'function') {
          await ensurePrivateKeychainDirs(paths.home);
          try {
            await this.prepareKeychain({ home: paths.home });
          } catch (error) {
            if (error?.code === 'CLAUDE_KEYCHAIN_LOCKED') {
              throw fail('APPLICATION_KEYCHAIN_LOCKED', 'macOS 登录钥匙串已锁定，请先在「钥匙串访问」中解锁登录钥匙串后重试。');
            }
            throw fail('APPLICATION_KEYCHAIN_UNAVAILABLE', error?.message || '无法准备独立目录的 macOS 钥匙串索引，请检查登录钥匙串状态后重试。');
          }
        }

        checkStop();
        state.phase = 'authorizing';
        this.emitEvent(state, 'authorizing');
        await this.daemon.ensureConnected();
        await this.syncDirectRules();

        state.phase = 'preparing';
        this.emitEvent(state, 'preparing');

        const bundleIdentifier = local.identity.startsWith('bundle:') ? local.identity.slice('bundle:'.length) : '';
        const launchArgs = buildTransparentAppLaunchArguments({
          executablePath: local.executablePath,
          bundleIdentifier,
          paths,
          locale: context.locale || null,
        });
        const username = os.userInfo().username || 'user';
        const childEnv = buildTransparentAppEnvironment({
          paths,
          timezone: context.timezone || 'UTC',
          locale: context.locale || null,
          profileId: application.profileId,
          applicationId: application.id,
          username,
        });

        const endedPromise = new Promise(resolve => { run.endedResolve = resolve; });
        const stopPromise = run.stopRequested || this.closing
          ? Promise.resolve()
          : new Promise(resolve => { run.stopResolve = resolve; });

        checkStop();
        const started = await this.daemon.request({
          op: 'start',
          runId,
          uid,
          cwd: context.cwd || paths.home,
          executable: SANDBOX_EXEC,
          args: launchArgs,
          env: childEnv,
          tunRouterPath: this.tunRouterPath,
          ...(this.getDirectRulesConfig ? { directRules: this.getDirectRulesConfig() } : {}),
          route: {
            host: route.host,
            port: route.port,
            username: route.username,
            password: route.password,
          },
        }, 30000);

        run.rootPid = started.pid;
        run.executablePath = local.executablePath;
        if (typeof started.utun === 'string' && started.utun) this.activeUtun = started.utun;
        state.staged = true;
        state.resumed = true;
        state.phase = 'running';
        this.emitEvent(state, 'running');

        const outcome = (run.stopRequested || this.closing)
          ? { kind: 'stopped' }
          : await Promise.race([
              endedPromise,
              stopPromise.then(() => ({ kind: 'stopped' })),
            ]);

        state.phase = 'stopping';
        this.emitEvent(state, 'stopping');

        let cleaned = outcome.kind === 'ended' ? outcome.cleaned : false;
        if (outcome.kind === 'stopped') {
          const stopRes = await this.daemon.request({ op: 'stop', runId }, 15000).catch(() => ({ cleaned: false }));
          cleaned = stopRes?.cleaned === true;
        }

        const conflictEnded = outcome.kind === 'ended' && (outcome.reason === 'route-conflict' || outcome.code === 'APPLICATION_TUN_CONFLICT');
        if (conflictEnded) {
          state.errorCode = 'APPLICATION_TUN_CONFLICT';
          state.initialFailure ??= { stage: 'running', code: 'APPLICATION_TUN_CONFLICT' };
        }

        if (!cleaned) {
          state.cleanupFailure = { stage: 'cleanup', code: 'APPLICATION_APP_CLEANUP_UNCONFIRMED' };
          state.cleanupUncertain = true;
          state.cleanupRetryable = true;
          state.active = false;
          state.phase = 'cleanup-required';
          this.emitEvent(state, 'cleanup-required', 'APPLICATION_APP_CLEANUP_UNCONFIRMED');
          return structuredClone(state);
        }

        state.cleanupComplete = true;
        state.cleanupUncertain = false;
        state.active = false;
        state.phase = conflictEnded ? 'failed' : 'cleaned';
        state.lifecyclePassed = !state.errorCode;
        this.emitEvent(state, state.phase, conflictEnded ? 'APPLICATION_TUN_CONFLICT' : null);
        return structuredClone(state);
      } catch (failure) {
        const code = typeof failure?.code === 'string' ? failure.code : 'PF_NOTION_TRIAL_FAILED';
        state.phase = 'failed';
        this.emitEvent(state, 'failed', code);
        if (run.rootPid && this.daemon.isAlive()) {
          await this.daemon.request({ op: 'stop', runId }, 10000).catch(() => {});
        }
        state.active = false;
        state.cleanupComplete = true;
        state.cleanupUncertain = false;
        this.emitEvent(state, 'failed');
        throw fail(code, failure?.message ?? '附加软件无法启动。');
      } finally {
        if (this.runs.get(application.id) === run) this.runs.delete(application.id);
        if (this.runs.size === 0) this.activeUtun = null;
        this.scheduleHousekeeping({ environmentId, registrationId, applicationId: application.id });
      }
    };

    run.done = execute();
    return run.done;
  }

  scheduleHousekeeping({ environmentId, registrationId, applicationId }) {
    const previous = this.housekeeping ?? Promise.resolve();
    const task = previous.catch(() => {}).then(async () => {
      try { await this.pruneApplicationData({ environmentId, registrationId }); } catch {}
      if (typeof this.afterHousekeeping === 'function') {
        try { await this.afterHousekeeping({ applicationId }); } catch {}
      }
    });
    this.housekeeping = task;
    task.finally(() => { if (this.housekeeping === task) this.housekeeping = null; }).catch(() => {});
    return task;
  }

  async stopControlledNotionTrial({ applicationId } = {}) {
    const run = applicationId ? this.runs.get(applicationId) : this.runs.values().next().value;
    if (!run) return this.controlledNotionTrialSnapshot({ applicationId });
    run.stopRequested = true;
    run.stopResolve?.();
    await run.done?.catch(() => {});
    return this.controlledNotionTrialSnapshot({ applicationId: run.applicationId });
  }

  async applicationStorage() {
    return { ready: false, protected: false, productionReady: false, readOnly: true, attachedApplicationActive: this.runs.size > 0, registrations: [], environments: [] };
  }

  async reclaimApplicationStorage() {
    return { ready: false, protected: false, productionReady: false, registrations: [], environments: [] };
  }

  /* Requests every running attached application to stop without waiting for it,
   * so ApplicationService.shutdown() never deadlocks behind an active run. */
  beginShutdown() {
    this.closing = true;
    for (const run of this.runs.values()) {
      run.stopRequested = true;
      run.stopResolve?.();
    }
  }

  async syncDirectRules() {
    if (!this.daemon.isAlive() || !this.getDirectRulesConfig) return;
    try {
      const directRules = this.getDirectRulesConfig();
      if (!directRules || typeof directRules !== 'object') return;
      await this.daemon.request({ op: 'set-direct-rules', directRules }, 10000);
    } catch { /* Non-fatal: active daemon will retain prior direct rules until next sync. */ }
  }

  async shutdown() {
    this.closing = true;
    this.closed = true;
    await Promise.allSettled([...this.runs.keys()].map(id => this.stopControlledNotionTrial({ applicationId: id })));
    if (this.daemon.isAlive() && [...this.lastStateByApp.values()].some(state => state?.cleanupUncertain === true)) {
      console.warn('Envara: 附加软件清理状态尚未确认，正在关闭透明网络隧道。');
    }
    await this.daemon.close().catch(() => {});
    if (this.housekeeping) await this.housekeeping.catch(() => {});
  }
}
