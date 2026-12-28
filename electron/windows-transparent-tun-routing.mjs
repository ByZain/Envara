// Zero-PF, zero-WinDivert Windows transparent Wintun + Job Object attached-application router.
// Launches Chromium/Electron apps (Claude Desktop, VS Code, Cursor, Notion, etc.)
// directly under the normal non-elevated interactive user token — suspended before
// user code runs — attaches the process tree to a dedicated Job Object in the
// elevated EnvaraWinTunRouter (sing-tun Wintun + gVisor) daemon, then resumes.
// Outbound traffic from the managed Job is routed in userspace via TLS SNI / HTTP
// Host sniffing to the environment's authenticated loopback SOCKS5 proxy, while
// unrelated host traffic flows DIRECT out the physical default NIC.
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { access, mkdir, readFile, rm, writeFile } from 'node:fs/promises';
import { execFile, spawn as spawnChild } from 'node:child_process';
import { isIP } from 'node:net';
import { inspectLocalApplication } from './application-service.mjs';
import { inspectApplicationCompatibility } from './application-compatibility.mjs';
import { pruneAttachedApplicationCache, APPLICATION_DATA_DIRECTORIES } from './application-data.mjs';
import { pfAttachEnvironmentId, pfApplicationRegistrationId } from '../native/macos-pf-routing/policy.mjs';
import { NotionSOCKSReader } from '../native/macos-pf-routing/notion-socks-reader.mjs';

export const WINDOWS_TRANSPARENT_TUN_BACKEND = 'transparent-pf';
const VSCODE_BASENAMES = new Set(['code.exe', 'code - insiders.exe']);
const LAST_STATE_BY_APP_LIMIT = 64;

const safeId = value => typeof value === 'string' && /^[A-Za-z0-9_-]{1,160}$/.test(value);
const validWindowsExecutablePath = value => typeof value === 'string' && path.isAbsolute(value) &&
  /\.exe$/i.test(value) && value.length > 5 && value.length <= 4096 && !/[\0\r\n"]/.test(value);
const fail = (code, message = '附加软件启动失败。') => Object.assign(new Error(message), { code });
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));

function normalizeCountryCode(value) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  return /^[A-Za-z]{2}$/.test(trimmed) ? trimmed.toUpperCase() : null;
}

function inferCountryCodeFromLocale(locale) {
  if (typeof locale !== 'string') return null;
  const match = /[-_]([A-Za-z]{2})(?:$|[-_])/.exec(locale.trim());
  return match ? match[1].toUpperCase() : null;
}

export function buildWindowsEnvironmentIdentity(profileId) {
  const digest = createHash('sha256').update(String(profileId ?? '')).digest('hex');
  const variant = ((Number.parseInt(digest[16], 16) & 0x3) | 0x8).toString(16);
  return {
    machineGuid: `${digest.slice(0, 8)}-${digest.slice(8, 12)}-4${digest.slice(13, 16)}-${variant}${digest.slice(17, 20)}-${digest.slice(20, 32)}`,
    mac: `02:${digest.slice(32, 34)}:${digest.slice(34, 36)}:${digest.slice(36, 38)}:${digest.slice(38, 40)}:${digest.slice(40, 42)}`,
    computerName: `DESKTOP-${digest.slice(42, 49).toUpperCase()}`,
    userName: `user_${digest.slice(49, 57)}`,
  };
}

// Windows resolves these known folders through %USERPROFILE%, which attached
// applications see as the scoped Home. A missing folder makes the system file
// dialogs fail with "Desktop is unavailable", so create the empty folders.
const WINDOWS_HOME_KNOWN_FOLDERS = Object.freeze(['Desktop', 'Documents', 'Downloads', 'Favorites', 'Music', 'Pictures', 'Videos']);

export async function prepareWindowsAttachedAppDataPaths({ dataRoot, environmentId, registrationId }) {
  const base = path.join(dataRoot, environmentId, registrationId);
  await mkdir(base, { recursive: true });
  for (const dir of APPLICATION_DATA_DIRECTORIES) {
    await mkdir(path.join(base, dir), { recursive: true });
  }
  const userData = path.join(base, 'UserData');
  const home = path.join(base, 'Home');
  const appData = path.join(home, 'AppData', 'Roaming');
  const localAppData = path.join(home, 'AppData', 'Local');
  const sharedData = path.join(base, 'SharedData');
  const privacyBin = path.join(base, 'PrivacyBin');
  for (const dir of WINDOWS_HOME_KNOWN_FOLDERS) {
    await mkdir(path.join(home, dir), { recursive: true });
  }
  await mkdir(appData, { recursive: true });
  await mkdir(localAppData, { recursive: true });
  await mkdir(sharedData, { recursive: true });
  await mkdir(privacyBin, { recursive: true });
  // Shadow hardware-enumeration CLI probes (wmic/getmac) in PATH so child
  // scripts cannot trivially query BIOS UUID / MAC via PATH lookup.
  const denyShim = '@echo off\r\nexit /b 1\r\n';
  for (const name of ['wmic.cmd', 'getmac.cmd']) {
    await writeFile(path.join(privacyBin, name), denyShim, 'utf8');
  }
  return {
    base,
    userData,
    home,
    appData,
    localAppData,
    cache: path.join(base, 'Cache'),
    temp: path.join(base, 'Temp'),
    extensions: path.join(base, 'Extensions'),
    sharedData,
    privacyBin,
  };
}

const PROTOCOL_CALLBACK_SCHEMES = new Set(['claude', 'vscode', 'vscode-insiders', 'cursor', 'notion', 'obsidian']);
const PROTOCOL_CALLBACK_URL_PATTERN = /^[a-z][a-z0-9+.-]{1,31}:\/\/[^\s\0\r\n"']{1,4000}$/i;
const PROTOCOL_CALLBACK_SCHEME_MATCHERS = {
  claude: /claude/i,
  vscode: /code/i,
  'vscode-insiders': /code/i,
  cursor: /cursor/i,
  notion: /notion/i,
  obsidian: /obsidian/i,
};

export function validateProtocolCallbackUrl(rawUrl) {
  if (typeof rawUrl !== 'string' || !PROTOCOL_CALLBACK_URL_PATTERN.test(rawUrl)) return null;
  const colon = rawUrl.indexOf(':');
  if (colon <= 0) return null;
  const scheme = rawUrl.slice(0, colon).toLowerCase();
  if (!PROTOCOL_CALLBACK_SCHEMES.has(scheme)) return null;
  return { url: rawUrl, scheme };
}

export function buildWindowsTransparentAppArgs({ executablePath, paths, privacyHookActive = false }) {
  const baseName = path.win32.basename(executablePath).toLowerCase();
  const isVSCode = VSCODE_BASENAMES.has(baseName);
  const args = [
    // Ignore Windows System Proxy (WinINet) so traffic never bypasses Wintun
    // through a host loopback proxy (e.g. Clash 127.0.0.1:17890).
    '--no-proxy-server',
    '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
  ];
  if (privacyHookActive) {
    args.push('--no-sandbox', '--disable-features=AsyncDns');
  } else {
    // Disable Chromium's Windows WinRT geolocation backend and auto-deny web prompts.
    args.push('--disable-features=WinrtGeolocationImplementation', '--deny-permission-prompts');
  }
  args.push(
    `--user-data-dir=${paths.userData}`,
    '--lang=en-US',
    `--disk-cache-dir=${paths.cache}`,
  );
  if (isVSCode) {
    args.push(`--extensions-dir=${paths.extensions}`, `--shared-data-dir=${paths.sharedData}`);
  }
  return args;
}

export function buildWindowsTransparentAppEnv({
  paths,
  timezone,
  locale,
  geolocation = null,
  countryCode = null,
  privacyHookDllPath = null,
  dnsPipe = null,
  dnsToken = null,
  dnsSessionId = null,
  linkPipe = null,
  linkToken = null,
  profileId,
  applicationId,
  baseEnv = process.env,
}) {
  const env = {};
  for (const key of ['SystemRoot', 'WINDIR', 'COMSPEC', 'PATHEXT', 'PATH', 'Path', 'OS', 'NUMBER_OF_PROCESSORS',
    'PROCESSOR_ARCHITECTURE', 'ProgramData', 'ProgramFiles', 'ProgramFiles(x86)', 'CommonProgramFiles',
    'CommonProgramFiles(x86)', 'SystemDrive', 'USERNAME', 'USERDOMAIN', 'COMPUTERNAME']) {
    if (typeof baseEnv[key] === 'string' && baseEnv[key].length > 0) env[key] = baseEnv[key];
  }
  if (paths.privacyBin) {
    const existingPath = env.PATH || env.Path || '';
    env.PATH = existingPath ? `${paths.privacyBin};${existingPath}` : paths.privacyBin;
    delete env.Path;
  }
  const parsed = path.parse(paths.home);
  env.USERPROFILE = paths.home;
  env.HOME = paths.home;
  env.HOMEDRIVE = parsed.root.replace(/\\$/, '') || 'C:';
  env.HOMEPATH = paths.home.slice(env.HOMEDRIVE.length) || '\\';
  env.APPDATA = paths.appData;
  env.LOCALAPPDATA = paths.localAppData;
  env.TEMP = paths.temp;
  env.TMP = paths.temp;
  env.XDG_CACHE_HOME = paths.cache;
  env.XDG_CONFIG_HOME = paths.userData;
  env.LANG = 'en_US.UTF-8';
  env.LC_ALL = 'en_US.UTF-8';
  env.TZ = timezone || 'UTC';
  if (locale) env.ENVARA_BROWSER_LOCALE = locale;
  env.ENVARA_PROFILE_ID = profileId;
  env.ENVARA_APPLICATION_ID = applicationId;
  env.DO_NOT_TRACK = '1';
  env.DISABLE_TELEMETRY = '1';
  if (typeof privacyHookDllPath === 'string' && privacyHookDllPath) {
    env.ENVARA_PRIVACY_HOOK_DLL = privacyHookDllPath;
    env.ENVARA_FAKE_TZ = timezone || 'UTC';
    env.ENVARA_FAKE_LOCALE = locale || 'en-US';
    const normalizedCountry = normalizeCountryCode(countryCode);
    if (normalizedCountry) env.ENVARA_FAKE_COUNTRY = normalizedCountry;
    if (geolocation && Number.isFinite(geolocation.latitude) && Number.isFinite(geolocation.longitude)) {
      env.ENVARA_FAKE_LAT = String(geolocation.latitude);
      env.ENVARA_FAKE_LON = String(geolocation.longitude);
      env.ENVARA_FAKE_ACC = String(Number.isFinite(geolocation.accuracy) && geolocation.accuracy > 0 ? geolocation.accuracy : 50000);
    }
    const identity = buildWindowsEnvironmentIdentity(profileId);
    env.ENVARA_FAKE_MACHINE_GUID = identity.machineGuid;
    env.ENVARA_FAKE_MAC = identity.mac;
    env.ENVARA_FAKE_COMPUTERNAME = identity.computerName;
    env.ENVARA_FAKE_USERNAME = identity.userName;
    env.COMPUTERNAME = identity.computerName;
    env.USERNAME = identity.userName;
  }
  if (dnsPipe && dnsToken && dnsSessionId) {
    env.ENVARA_DNS_PIPE = dnsPipe;
    env.ENVARA_DNS_TOKEN = dnsToken;
    env.ENVARA_DNS_SESSION = dnsSessionId;
  }
  if (typeof linkPipe === 'string' && linkPipe) env.ENVARA_LINK_PIPE = linkPipe;
  if (typeof linkToken === 'string' && linkToken) env.ENVARA_LINK_TOKEN = linkToken;
  // Explicitly omit HTTP_PROXY / HTTPS_PROXY / ALL_PROXY so apps stay proxy-unaware.
  return env;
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

async function detectExistingWindowsInstance({ executablePath, run = execFile }) {
  const target = path.resolve(executablePath).toLowerCase();
  const psScript = 'Get-CimInstance Win32_Process | Where-Object { $_.ExecutablePath } | ForEach-Object { $_.ExecutablePath }';
  try {
    const { stdout } = await new Promise((resolve, reject) =>
      run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psScript],
        { timeout: 6000, maxBuffer: 4 * 1024 * 1024, windowsHide: true },
        (error, out) => error ? reject(error) : resolve({ stdout: String(out ?? '') })));
    const lines = stdout.split(/\r?\n/).map(line => line.trim().toLowerCase()).filter(Boolean);
    return lines.some(line => line === target);
  } catch {
    return false;
  }
}

function escapePowerShellLiteral(value) {
  return `'${String(value).replace(/'/g, "''")}'`;
}

const WINDOWS_TUN_DAEMON_CONNECT_TIMEOUT_MS = 5000;
const WINDOWS_TUN_DAEMON_READY_TIMEOUT_MS = 15000;

export function buildWindowsTunDaemonLaunchCommand({ tunRouterPath, pipeName, tokenFile, readyFile, parentPid }) {
  const argList = [
    '--daemon',
    '--pipe', pipeName,
    '--token-file', tokenFile,
    '--ready-file', readyFile,
    '--parent-pid', String(parentPid),
  ];
  const psArgs = argList.map(escapePowerShellLiteral).join(',');
  // The launching PowerShell holds the non-elevated interactive user's token,
  // so it can forward the exact user SID as --allowed-sid. The elevated daemon
  // also derives the SID from --parent-pid, so a missing value never locks out
  // the client.
  const sidLookup = '$envaraSid = $null; try { $envaraSid = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value } catch {};';
  return `${sidLookup} $envaraArgs = @(${psArgs}); if ($envaraSid) { $envaraArgs += @('--allowed-sid', $envaraSid) }; ` +
    `Start-Process -FilePath ${escapePowerShellLiteral(tunRouterPath)} -ArgumentList $envaraArgs -Verb RunAs -WindowStyle Hidden`;
}

export class ElevatedWinTunDaemonClient {
  constructor({
    tunRouterPath,
    exec = execFile,
    onRouteConflict = () => {},
    onSessionEnded = () => {},
    onDisconnect = () => {},
    terminateProcess = pid => process.kill(pid),
    connectTimeoutMs = WINDOWS_TUN_DAEMON_CONNECT_TIMEOUT_MS,
    readyTimeoutMs = WINDOWS_TUN_DAEMON_READY_TIMEOUT_MS,
  }) {
    this.tunRouterPath = tunRouterPath;
    this.exec = exec;
    this.onRouteConflict = onRouteConflict;
    this.onSessionEnded = onSessionEnded;
    this.onDisconnect = onDisconnect;
    this.terminateProcess = terminateProcess;
    this.connectTimeoutMs = connectTimeoutMs;
    this.readyTimeoutMs = readyTimeoutMs;
    this.pipeName = null;
    this.pipePath = null;
    this.dnsPipe = null;
    this.token = null;
    this.socket = null;
    this.rl = null;
    this.readyPromise = null;
    this.utun = null;
    this.nextId = 1;
    this.pending = new Map();
  }

  isAlive() {
    return Boolean(this.socket && !this.socket.destroyed && this.socket.writable);
  }

  async ensureConnected() {
    if (this.readyPromise && this.isAlive()) return this.readyPromise;
    this.readyPromise = this.startAndConnect().catch(err => {
      this.readyPromise = null;
      throw err;
    });
    return this.readyPromise;
  }

  async startAndConnect() {
    const nonce = randomUUID().replaceAll('-', '');
    const pipeName = `envara-wintun-${nonce}`;
    const pipePath = `\\\\.\\pipe\\${pipeName}`;
    const token = randomBytes(32).toString('hex');
    const stageDir = path.join(os.tmpdir(), `envara-wintun-${nonce}`);
    await mkdir(stageDir, { recursive: true });
    const tokenFile = path.join(stageDir, 'token.txt');
    const readyFile = path.join(stageDir, 'ready.json');
    await writeFile(tokenFile, `${token}\n`, { encoding: 'utf8', mode: 0o600 });

    const psCommand = buildWindowsTunDaemonLaunchCommand({
      tunRouterPath: this.tunRouterPath,
      pipeName,
      tokenFile,
      readyFile,
      parentPid: process.pid,
    });

    try {
      await new Promise((resolve, reject) =>
        this.exec('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psCommand],
          { timeout: 60000, windowsHide: true },
          (error, _stdout, stderr) => {
            if (error) {
              const msg = String(stderr || error.message || '');
              if (/canceled|cancelled|1223|取消/i.test(msg)) {
                reject(fail('APPLICATION_ROUTING_AUTHORIZATION_CANCELED', '已取消管理员授权，未启动透明网络隧道。'));
              } else {
                reject(fail('APPLICATION_ROUTING_AUTHORIZATION_REQUIRED', '未获得 Windows 管理员授权，无法建立透明网络隧道。'));
              }
              return;
            }
            resolve();
          }));

      // Wait for the elevated daemon to write ready.json and open the Named Pipe.
      const deadline = Date.now() + this.readyTimeoutMs;
      let readyPayload = null;
      while (Date.now() < deadline) {
        try {
          const raw = await readFile(readyFile, 'utf8');
          if (raw.trim()) {
            readyPayload = JSON.parse(raw.trim());
            break;
          }
        } catch {}
        await delay(150);
      }
      if (!readyPayload) {
        throw fail('APPLICATION_ROUTING_NOT_READY', 'Windows 透明网络隧道启动超时，请检查管理员权限或杀毒软件拦截。');
      }
      if (readyPayload.type === 'error') {
        throw fail(readyPayload.code || 'APPLICATION_ROUTING_NOT_READY', readyPayload.message || 'Windows 透明网络隧道初始化失败。');
      }

      const parsedDaemonPid = Number(readyPayload.pid);
      const daemonPid = Number.isInteger(parsedDaemonPid) && parsedDaemonPid > 0 && parsedDaemonPid !== process.pid
        ? parsedDaemonPid
        : null;
      let socket;
      try {
        socket = await this.connectPipeWithRetry(pipePath, this.connectTimeoutMs);
      } catch (err) {
        await this.cleanupUnreachableDaemon(daemonPid);
        throw err;
      }
      this.pipeName = pipeName;
      this.pipePath = pipePath;
      this.dnsPipe = typeof readyPayload.dnsPipe === 'string' && readyPayload.dnsPipe ? readyPayload.dnsPipe : `${pipePath}-dns`;
      this.token = token;
      this.socket = socket;
      this.utun = typeof readyPayload.utun === 'string' ? readyPayload.utun : null;

      const rl = readline.createInterface({ input: socket, crlfDelay: Infinity });
      this.rl = rl;
      rl.on('line', line => {
        let msg;
        try { msg = JSON.parse(line); } catch { return; }
        if (msg.type === 'reply' && this.pending.has(msg.id)) {
          const item = this.pending.get(msg.id);
          this.pending.delete(msg.id);
          clearTimeout(item.timer);
          if (msg.ok) item.resolve(msg.result);
          else item.reject(fail(msg.code || 'APPLICATION_ROUTING_NOT_READY', msg.message || '透明隧道操作失败。'));
        } else if (msg.type === 'route-conflict') {
          this.onRouteConflict(msg);
        } else if (msg.type === 'session-ended') {
          this.onSessionEnded(msg);
        }
      });
      const onEnd = () => {
        rl.close();
        if (this.socket === socket) {
          this.socket = null;
          this.rl = null;
          this.readyPromise = null;
          this.utun = null;
          this.dnsPipe = null;
        }
        for (const [id, item] of this.pending) {
          clearTimeout(item.timer);
          item.reject(fail('APPLICATION_ROUTING_NOT_READY', '透明网络隧道守护进程意外断开。'));
          this.pending.delete(id);
        }
        this.onDisconnect();
      };
      socket.once('close', onEnd);
      socket.once('error', onEnd);
      return { utun: this.utun };
    } finally {
      await rm(stageDir, { recursive: true, force: true }).catch(() => {});
    }
  }

  async cleanupUnreachableDaemon(pid) {
    if (!Number.isInteger(pid) || pid <= 0 || pid === process.pid) return;
    // A non-elevated process cannot always terminate the elevated daemon
    // (Mandatory Integrity Control blocks it). The daemon also self-shuts down
    // after pipeClientConnectTimeout when no authenticated client connects, so
    // this is a best-effort fast path that never prompts for UAC again.
    try { await this.terminateProcess(pid); } catch {}
  }

  async connectPipeWithRetry(pipePath, timeoutMs) {
    const deadline = Date.now() + timeoutMs;
    let lastError;
    while (Date.now() < deadline) {
      try {
        return await new Promise((resolve, reject) => {
          const s = net.createConnection(pipePath);
          const onErr = err => { s.destroy(); reject(err); };
          s.once('error', onErr);
          s.once('connect', () => { s.off('error', onErr); resolve(s); });
        });
      } catch (err) {
        lastError = err;
        await delay(100);
      }
    }
    throw fail('APPLICATION_ROUTING_NOT_READY', `无法连接透明隧道管道：${lastError?.message || 'timeout'}`);
  }

  async request(payload, timeoutMs = 20000) {
    await this.ensureConnected();
    if (!this.isAlive()) throw fail('APPLICATION_ROUTING_NOT_READY');
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(fail('PF_HELPER_TIMEOUT', '透明网络隧道操作超时。'));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      try {
        this.socket.write(`${JSON.stringify({ id, token: this.token, ...payload })}\n`);
      } catch {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(fail('APPLICATION_ROUTING_NOT_READY'));
      }
    });
  }

  async close() {
    if (!this.isAlive()) return;
    try { await this.request({ op: 'shutdown' }, 6000); } catch {}
    try { this.socket?.end(); this.socket?.destroy(); } catch {}
    this.socket = null;
    this.rl = null;
    this.readyPromise = null;
    this.utun = null;
    this.dnsPipe = null;
  }
}

export class WindowsTransparentTunRouting {
  constructor({
    dataRoot,
    tunRouterPath,
    inspectApplication = inspectLocalApplication,
    inspectCompatibility = inspectApplicationCompatibility,
    onNotionTrialEvent = () => {},
    onNotionTrialDiagnostics = async () => {},
    onApplicationHousekeeping = null,
    pruneApplicationData = ({ environmentId, registrationId }) =>
      pruneAttachedApplicationCache({ environmentId, registrationId, root: dataRoot, platform: 'win32' }),
    spawn = spawnChild,
    exec = execFile,
    verifyUpstream = authenticateUpstreamSocks,
    checkTunConflict = null,
    daemonClient = null,
    getDirectRulesConfig = null,
    privacyHookDllPath = null,
    getLinkPipeConfig = null,
    isHostTakeoverAllowed = null,
  } = {}) {
    if (typeof dataRoot !== 'string' || !path.isAbsolute(dataRoot)) throw fail('APPLICATION_ROUTING_UNAVAILABLE');
    this.dataRoot = dataRoot;
    this.tunRouterPath = tunRouterPath;
    this.privacyHookDllPath = typeof privacyHookDllPath === 'string' && privacyHookDllPath.trim() ? privacyHookDllPath : null;
    this.getLinkPipeConfig = typeof getLinkPipeConfig === 'function' ? getLinkPipeConfig : null;
    this.isHostTakeoverAllowed = typeof isHostTakeoverAllowed === 'function' ? isHostTakeoverAllowed : null;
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
    this.getDirectRulesConfig = typeof getDirectRulesConfig === 'function' ? getDirectRulesConfig : null;
    this.runs = new Map();
    this.activeUtun = null;
    this.lastStateByApp = new Map();
    this.latestApplicationId = null;
    this.housekeeping = null;
    this.closed = false;
    this.closing = false;

    this.daemon = daemonClient ?? new ElevatedWinTunDaemonClient({
      tunRouterPath,
      exec,
      onRouteConflict: event => this.handleRouteConflict(event),
      onSessionEnded: event => this.handleSessionEnded(event),
      onDisconnect: () => this.handleDaemonDisconnect(),
    });

    const self = this;
    this.notionTrial = {
      get state() { return self.primaryState(); },
      get pending() { return self.anyPending(); },
      get housekeeping() { return self.housekeeping; },
    };
  }

  async syncDirectRules() {
    if (!this.daemon.isAlive() || !this.getDirectRulesConfig) return;
    try {
      const directRules = this.getDirectRulesConfig();
      if (!directRules || typeof directRules !== 'object') return;
      await this.daemon.request({ op: 'set-direct-rules', directRules }, 10000);
    } catch { /* Non-fatal: active daemon will retain prior direct rules until next sync. */ }
  }

  handleRouteConflict(event) {
    for (const run of this.runs.values()) {
      run.endedResolve?.({
        kind: 'ended',
        cleaned: true,
        reason: 'route-conflict',
        code: 'APPLICATION_TUN_CONFLICT',
        conflictInterface: typeof event.interface === 'string' ? event.interface : null,
        conflictDestination: typeof event.destination === 'string' ? event.destination : null,
      });
    }
  }

  handleSessionEnded(event) {
    const sid = typeof event?.sessionId === 'string' ? event.sessionId : '';
    for (const run of this.runs.values()) {
      if (run.state.runId === sid) {
        run.endedResolve?.({
          kind: 'ended',
          cleaned: true,
          reason: typeof event?.reason === 'string' ? event.reason : 'job-empty',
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
    if (process.platform !== 'win32') {
      return { controlledNotionTrialAvailable: false, errorCode: 'PF_NOTION_TRIAL_PLATFORM_REQUIRED' };
    }
    try {
      if (!this.tunRouterPath) throw new Error();
      await access(this.tunRouterPath, constants.R_OK);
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
      } catch { return null; }
    }
    if (process.platform !== 'win32' || !this.tunRouterPath) return null;
    try {
      const args = ignoreIface ? ['--check-conflict', ignoreIface] : ['--check-conflict'];
      const { stdout } = await new Promise((resolve, reject) =>
        this.exec(this.tunRouterPath, args, { timeout: 4000, maxBuffer: 65536, windowsHide: true },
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
      platform: 'win32',
      backend: WINDOWS_TRANSPARENT_TUN_BACKEND,
      requiresAppleNetworkExtension: false,
      installed: ok,
      authorized,
      ready: false,
      productionReady: false,
      protected: false,
      status: ok ? 'ready' : 'unavailable',
      message: ok
        ? '透明网络隧道组件已就绪（Wintun 用户态按作业进程组分流，无 WinDivert / 无内核钩子驱动），首次启动软件时将请求 Windows UAC 管理员授权。'
        : 'Windows 透明网络隧道组件不可用。',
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
      schema: 'envara.windows-transparent-tun-diagnostics/v1',
      diagnosticOnly: true,
      applicationId: state.applicationId,
      runId: state.runId,
      environmentId: state.environmentId,
      profile: 'wintun-job-split',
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

  spawnSuspendedProcess({ executablePath, args, cwd, env, privacyHookDll = null }) {
    const hookRequested = typeof privacyHookDll === 'string' && privacyHookDll.length > 0;
    const hookUnavailable = (nativeCode = null, hookError = null) => {
      const error = fail('APPLICATION_PRIVACY_HOOK_UNAVAILABLE', '隐私保护钩子未生效，软件没有启动。请重启 Envara 后重试。');
      if (typeof nativeCode === 'string' && nativeCode) error.nativeCode = nativeCode;
      if (typeof hookError === 'string' && hookError) error.hookError = hookError;
      return error;
    };
    const helper = this.spawn(this.tunRouterPath, ['--spawn-suspended'], {
      shell: false,
      windowsHide: true,
      stdio: ['pipe', 'pipe', 'ignore'],
    });
    helper.stdin.on('error', () => {});
    const rl = readline.createInterface({ input: helper.stdout, crlfDelay: Infinity });
    let exitedResolve;
    const exited = new Promise(resolve => { exitedResolve = resolve; });
    let spawnedResolve, spawnedReject;
    const spawned = new Promise((resolve, reject) => { spawnedResolve = resolve; spawnedReject = reject; });
    let resumedResolve, resumedReject;
    let awaitingResume = false;
    let helperClosed = false;

    rl.on('line', line => {
      let msg;
      try { msg = JSON.parse(line); } catch { return; }
      if (msg.type === 'spawned') {
        spawnedResolve({ pid: Number(msg.pid), creationTime: String(msg.creationTime) });
      } else if (msg.type === 'resumed') {
        if (awaitingResume) {
          awaitingResume = false;
          if (hookRequested) {
            if (msg.ok === true && msg.hookInjected === true) resumedResolve();
            else resumedReject(hookUnavailable(msg.code, msg.hookError || msg.message || null));
          } else if (msg.ok) {
            resumedResolve();
          } else {
            resumedReject(fail('APPLICATION_LAUNCH_FAILED', msg.message || '恢复软件进程失败。'));
          }
        }
      } else if (msg.type === 'exited') {
        exitedResolve({ kind: 'ended', cleaned: false, reason: 'process-exited', exitCode: msg.exitCode ?? 0 });
      } else if (msg.type === 'error') {
        const err = fail(msg.code || 'APPLICATION_LAUNCH_FAILED', msg.message || '启动软件进程失败。');
        spawnedReject(err);
        if (awaitingResume) { awaitingResume = false; resumedReject(err); }
      }
    });
    const onClose = () => {
      helperClosed = true;
      rl.close();
      spawnedReject(fail('APPLICATION_LAUNCH_FAILED', '软件启动器意外退出。'));
      if (awaitingResume) {
        awaitingResume = false;
        resumedReject(hookRequested
          ? hookUnavailable(null, 'spawner-closed-before-hook-confirmation')
          : fail('APPLICATION_LAUNCH_FAILED', '恢复软件进程前启动器已退出。'));
      }
      exitedResolve({ kind: 'ended', cleaned: false, reason: 'spawner-closed' });
    };
    helper.once('error', onClose);
    helper.once('close', onClose);

    const request = { executablePath, args, cwd, env };
    if (typeof privacyHookDll === 'string' && privacyHookDll) request.privacyHookDll = privacyHookDll;
    helper.stdin.write(`${JSON.stringify(request)}\n`);

    return {
      spawned,
      exited,
      resume: () => new Promise((resolve, reject) => {
        if (helperClosed) {
          reject(hookRequested
            ? hookUnavailable(null, 'spawner-closed-before-resume')
            : fail('APPLICATION_LAUNCH_FAILED', '恢复软件进程前启动器已退出。'));
          return;
        }
        awaitingResume = true;
        resumedResolve = resolve;
        resumedReject = reject;
        try { helper.stdin.write(`${JSON.stringify({ op: 'resume' })}\n`); }
        catch (err) { awaitingResume = false; reject(err); }
      }),
      kill: () => {
        try { helper.stdin.write(`${JSON.stringify({ op: 'kill' })}\n`); } catch {}
        try { helper.stdin.end(); } catch {}
      },
      close: () => {
        try { helper.stdin.end(); } catch {}
      },
    };
  }

  async requireWindowsLinkRuntime() {
    if (typeof this.privacyHookDllPath !== 'string' || !this.privacyHookDllPath) {
      throw fail('APPLICATION_LINK_PIPE_UNAVAILABLE', '隐私保护组件缺失，软件没有启动。请重新安装 Envara 后重试。');
    }
    try {
      await access(this.privacyHookDllPath, constants.R_OK);
    } catch {
      throw fail('APPLICATION_LINK_PIPE_UNAVAILABLE', '隐私保护组件缺失，软件没有启动。请重新安装 Envara 后重试。');
    }
    let linkPipeCfg = null;
    try {
      linkPipeCfg = typeof this.getLinkPipeConfig === 'function' ? this.getLinkPipeConfig() : null;
    } catch {
      linkPipeCfg = null;
    }
    const pipePath = typeof linkPipeCfg?.pipePath === 'string' ? linkPipeCfg.pipePath : '';
    const token = typeof linkPipeCfg?.token === 'string' ? linkPipeCfg.token : '';
    if (!pipePath || !token) {
      throw fail('APPLICATION_LINK_PIPE_UNAVAILABLE', '登录链接保护不可用，软件没有启动。请重启 Envara 后重试。');
    }
    return linkPipeCfg;
  }

  async assertHostTakeoverAllowed() {
    let allowed = false;
    if (typeof this.isHostTakeoverAllowed === 'function') {
      try { allowed = await this.isHostTakeoverAllowed() === true; } catch { allowed = false; }
    }
    if (!allowed) throw fail('APPLICATION_HOST_TAKEOVER_DISABLED', '尚未允许境舱接管本机网络，未启动附加软件。');
  }

  async controlledNotionTrial({ application, context, activationAuthorized } = {}) {
    if (this.closed || this.closing) throw fail('APPLICATION_ROUTING_CLOSED');
    if (activationAuthorized !== true || !validWindowsExecutablePath(application?.path) || !safeId(application?.id) || !safeId(application?.profileId)) {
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
      let spawner = null;
      let attached = false;
      const abortStart = () => {
        if (!this.closing && !run.stopRequested) return null;
        try { spawner?.kill?.(); } catch {}
        try { spawner?.close?.(); } catch {}
        state.active = false;
        state.phase = 'cleaned';
        state.cleanupComplete = true;
        state.cleanupUncertain = false;
        state.cleanupRetryable = false;
        state.lifecyclePassed = !state.errorCode;
        this.emitEvent(state, 'cleaned');
        return structuredClone(state);
      };
      try {
        this.emitEvent(state, 'verifying');
        await this.assertHostTakeoverAllowed();
        let aborted = abortStart();
        if (aborted) return aborted;
        const availability = await this.controlledNotionTrialAvailability();
        if (!availability.controlledNotionTrialAvailable) throw fail(availability.errorCode ?? 'APPLICATION_ROUTING_UNAVAILABLE');
        aborted = abortStart(); if (aborted) return aborted;

        const local = await this.inspectApplication(application.path, { platform: 'win32' });
        if (local.identity !== application.identity || local.executablePath !== application.executablePath) {
          throw fail('APPLICATION_APP_IDENTITY_REFUSED');
        }
        aborted = abortStart(); if (aborted) return aborted;
        const compatibility = await this.inspectCompatibility(local, { platform: 'win32' });
        if (!compatibility?.supported) throw fail('APPLICATION_APP_IDENTITY_REFUSED');
        aborted = abortStart(); if (aborted) return aborted;

        const alreadyRunning = await detectExistingWindowsInstance({ executablePath: local.executablePath, run: this.exec });
        if (alreadyRunning) throw fail('APPLICATION_ORIGINAL_RUNNING', '检测到该软件已在境舱外运行，请先完全退出原实例后再从境舱启动。');

        aborted = abortStart(); if (aborted) return aborted;
        const tunConflict = await this.detectCompetingTunVpn();
        if (tunConflict?.detected) {
          const detail = tunConflict.interface ? `（${tunConflict.interface}${tunConflict.destination ? ` · ${tunConflict.destination}` : ''}）` : '';
          throw fail('APPLICATION_TUN_CONFLICT', `检测到其他全局 TUN VPN${detail}正在接管公网路由，可能与境舱透明隧道冲突并导致真实 IP 泄漏。请先关闭其他全局 TUN VPN 后重试。`);
        }

        aborted = abortStart(); if (aborted) return aborted;
        if (typeof this.afterHousekeeping === 'function') {
          await this.afterHousekeeping({ applicationId: application.id });
        }

        aborted = abortStart(); if (aborted) return aborted;
        try { await this.verifyUpstream(route); } catch { throw fail('APPLICATION_PROXY_UNAVAILABLE'); }
        aborted = abortStart(); if (aborted) return aborted;

        const linkPipeCfg = await this.requireWindowsLinkRuntime();
        aborted = abortStart(); if (aborted) return aborted;

        const paths = await prepareWindowsAttachedAppDataPaths({
          dataRoot: this.dataRoot,
          environmentId,
          registrationId,
        });
        aborted = abortStart(); if (aborted) return aborted;

        state.phase = 'authorizing';
        this.emitEvent(state, 'authorizing');
        aborted = abortStart(); if (aborted) return aborted;
        await this.assertHostTakeoverAllowed();
        await this.daemon.ensureConnected();
        aborted = abortStart(); if (aborted) return aborted;
        if (this.daemon.utun) this.activeUtun = this.daemon.utun;
        await this.syncDirectRules();
        aborted = abortStart(); if (aborted) return aborted;

        state.phase = 'preparing';
        this.emitEvent(state, 'preparing');

        const privacyHookActive = true;
        const countryCode = normalizeCountryCode(context.selectedLocation?.countryCode)
          ?? normalizeCountryCode(context.network?.countryCode)
          ?? normalizeCountryCode(context.network?.country)
          ?? inferCountryCodeFromLocale(context.locale);
        const launchArgs = buildWindowsTransparentAppArgs({ executablePath: local.executablePath, paths, privacyHookActive });
        const childEnv = buildWindowsTransparentAppEnv({
          paths,
          timezone: context.timezone || 'UTC',
          locale: context.locale || null,
          geolocation: context.geolocation ?? null,
          countryCode,
          privacyHookDllPath: privacyHookActive ? this.privacyHookDllPath : null,
          linkPipe: linkPipeCfg?.pipePath ?? null,
          linkToken: linkPipeCfg?.token ?? null,
          ...(privacyHookActive ? {
            dnsPipe: this.daemon.dnsPipe,
            dnsToken: this.daemon.token,
            dnsSessionId: runId,
          } : {}),
          profileId: application.profileId,
          applicationId: application.id,
        });
        run.paths = paths;
        run.launchArgs = launchArgs;
        run.childEnv = childEnv;
        run.runId = runId;
        run.privacyHookActive = privacyHookActive;
        run.identity = application.identity;

        // 1. Spawn the attached app SUSPENDED under the normal interactive user token.
        aborted = abortStart(); if (aborted) return aborted;
        spawner = this.spawnSuspendedProcess({
          executablePath: local.executablePath,
          args: launchArgs,
          cwd: context.cwd || paths.home,
          env: childEnv,
          privacyHookDll: this.privacyHookDllPath,
        });
        const { pid, creationTime } = await spawner.spawned;
        run.rootPid = pid;
        run.executablePath = local.executablePath;

        // 2. Assign the suspended process to its dedicated Job Object, WFP loopback
        //    fence & SOCKS5 route in the elevated Wintun daemon before resuming.
        aborted = abortStart(); if (aborted) return aborted;
        const attachRes = await this.daemon.request({
          op: 'attach-session',
          sessionId: runId,
          pid,
          creationTime,
          executablePath: local.executablePath,
          route: {
            host: route.host,
            port: route.port,
            username: route.username,
            password: route.password,
          },
        }, 15000);
        if (attachRes?.utun) this.activeUtun = attachRes.utun;
        attached = true;
        state.staged = true;

        // 3. Only after Job + WFP loopback fence + Wintun route are active, resume
        //    (unless a stop or application shutdown was already requested while starting).
        if (!run.stopRequested && !this.closing) {
          await spawner.resume();
          state.resumed = true;
          state.phase = 'running';
          this.emitEvent(state, 'running');
        }

        // Wait for the whole Job Object process family to finish (via daemon
        // `session-ended` when ActiveProcesses reaches 0), a route conflict,
        // or an explicit Stop. Relying on Job emptiness instead of root-PID exit
        // keeps Squirrel launcher stubs (like Claude Desktop's outer claude.exe)
        // alive while app-x.y.z/claude.exe runs inside the same Job.
        const endedPromise = new Promise(resolve => { run.endedResolve = resolve; });
        const stopPromise = run.stopRequested || this.closing
          ? Promise.resolve()
          : new Promise(resolve => { run.stopResolve = resolve; });

        const outcome = await Promise.race([
          endedPromise,
          stopPromise.then(() => ({ kind: 'stopped' })),
        ]);

        state.phase = 'stopping';
        this.emitEvent(state, 'stopping');

        let cleaned = false;
        if (attached && this.daemon.isAlive()) {
          const stopRes = await this.daemon.request({ op: 'stop-session', sessionId: runId }, 15000).catch(() => ({ cleaned: false }));
          cleaned = stopRes?.cleaned === true || stopRes?.ok === true;
          attached = false;
        } else if (outcome.kind === 'ended' && outcome.cleaned === true) {
          cleaned = true;
        }
        spawner.close();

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
        if (spawner) spawner.kill();
        if (attached && this.daemon.isAlive()) {
          await this.daemon.request({ op: 'stop-session', sessionId: runId }, 10000).catch(() => {});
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

  async deliverProtocolCallback({ applicationId = null, url } = {}) {
    const parsed = validateProtocolCallbackUrl(url);
    if (!parsed) throw fail('APPLICATION_CALLBACK_INVALID', '回调链接格式无效或不受支持。');
    const matcher = PROTOCOL_CALLBACK_SCHEME_MATCHERS[parsed.scheme];
    let run = null;
    if (applicationId) {
      run = this.runs.get(applicationId) ?? null;
    } else {
      for (const candidate of this.runs.values()) {
        const identityText = typeof candidate.identity === 'string'
          ? candidate.identity
          : candidate.identity ? JSON.stringify(candidate.identity) : '';
        const executableText = typeof candidate.executablePath === 'string' ? candidate.executablePath : '';
        if (matcher.test(identityText) || matcher.test(executableText)) {
          run = candidate;
          break;
        }
      }
    }
    if (!run || !run.paths || run.state?.phase !== 'running' || this.closing || run.stopRequested || !this.daemon.isAlive()) {
      throw fail('APPLICATION_NOT_RUNNING', '对应的附加软件当前未在境舱中运行。');
    }
    const linkPipeCfg = await this.requireWindowsLinkRuntime();
    const relayEnv = run.childEnv && typeof run.childEnv === 'object' ? { ...run.childEnv } : {};
    relayEnv.ENVARA_LINK_PIPE = linkPipeCfg.pipePath;
    relayEnv.ENVARA_LINK_TOKEN = linkPipeCfg.token;
    const userDataDir = VSCODE_BASENAMES.has(path.win32.basename(run.executablePath).toLowerCase())
      ? (run.paths.userDataAlias ?? run.paths.userData)
      : run.paths.userData;
    const relayArgs = [
      `--user-data-dir=${userDataDir}`,
      '--no-proxy-server',
      '--disable-features=AsyncDns',
      '--no-sandbox',
      parsed.url,
    ];
    const spawner = this.spawnSuspendedProcess({
      executablePath: run.executablePath,
      args: relayArgs,
      cwd: run.paths.home,
      env: relayEnv,
      privacyHookDll: this.privacyHookDllPath,
    });
    try {
      const { pid, creationTime } = await spawner.spawned;
      await this.daemon.request({ op: 'attach-pid', sessionId: run.runId, pid, creationTime }, 8000);
      await spawner.resume();
      await Promise.race([
        spawner.exited ? spawner.exited.catch(() => ({})) : Promise.resolve({}),
        new Promise(resolve => {
          const timer = setTimeout(resolve, 4000);
          if (typeof timer.unref === 'function') timer.unref();
        }),
      ]);
    } catch (failure) {
      try { spawner.kill?.(); } catch {}
      throw failure;
    } finally {
      try { spawner.close?.(); } catch {}
    }
    return {
      delivered: true,
      applicationId: run.applicationId,
      registrationId: run.registrationId,
      rootPid: run.rootPid,
      scheme: parsed.scheme,
    };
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

  beginShutdown() {
    this.closing = true;
    for (const run of this.runs.values()) {
      run.stopRequested = true;
      run.stopResolve?.();
    }
  }

  async shutdown() {
    this.closing = true;
    this.closed = true;
    await Promise.allSettled([...this.runs.keys()].map(id => this.stopControlledNotionTrial({ applicationId: id })));
    await this.daemon.close().catch(() => {});
    if (this.housekeeping) await this.housekeeping.catch(() => {});
  }
}
