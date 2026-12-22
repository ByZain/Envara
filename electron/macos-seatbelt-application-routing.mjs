// Zero-PF, zero-root macOS Seatbelt attached-application runner for signed
// Chromium/Electron applications (Claude Desktop, Notion, VS Code, etc.).
// Outbound network, UDP, DNS, location services, and named hardware identifiers
// are fenced at the kernel level by macOS Seatbelt (sandbox-exec). Traffic is
// forwarded exclusively through a per-session ephemeral 127.0.0.1 SOCKS5 front
// whose connecting peers are verified against the spawned process family via
// EnvaraPeerVerifier, without touching /dev/pf, lo0, or host network settings.
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { access, chmod, lstat, mkdir, readlink, realpath, rm, symlink, unlink } from 'node:fs/promises';
import { execFile, spawn as spawnChild } from 'node:child_process';
import { isIP } from 'node:net';
import { inspectLocalApplication } from './application-service.mjs';
import { inspectApplicationCompatibility } from './application-compatibility.mjs';
import { pruneAttachedApplicationCache, APPLICATION_DATA_DIRECTORIES } from './application-data.mjs';
import { pfAttachEnvironmentId, pfApplicationRegistrationId } from '../native/macos-pf-routing/policy.mjs';
import { NotionSOCKSReader } from '../native/macos-pf-routing/notion-socks-reader.mjs';

export const MACOS_SEATBELT_ROUTING_BACKEND = 'seatbelt-front';
const SANDBOX_EXEC = '/usr/bin/sandbox-exec';
const CLAUDE_DESKTOP_BUNDLE_ID = 'com.anthropic.claudefordesktop';
const VSCODE_BUNDLE_IDS = new Set(['com.microsoft.VSCode', 'com.microsoft.VSCodeInsiders']);
const MAX_FRONT_CONNECTIONS = 256;
const PEER_CHECK_TIMEOUT_MS = 3000;
const UPSTREAM_TIMEOUT_MS = 10000;
const STOP_GRACE_MS = 3500;
const STOP_KILL_WAIT_MS = 2500;

const safeId = value => typeof value === 'string' && /^[A-Za-z0-9_-]{1,160}$/.test(value);
const validBundlePath = value => typeof value === 'string' && path.isAbsolute(value) && value.endsWith('.app') &&
  value.length > 5 && value.length <= 4096 && !/[\0\r\n"\\]/.test(value) &&
  value.split('/').every(segment => segment !== '.' && segment !== '..');
const safeSandboxPath = value => typeof value === 'string' && path.isAbsolute(value) && !/[\0\r\n"\\()]/.test(value);
const fail = (code, message = '附加软件启动失败。') => Object.assign(new Error(message), { code });

export function buildAttachedAppSeatbeltProfile({ frontPort, socketRoots = [] }) {
  if (!Number.isInteger(frontPort) || frontPort < 1024 || frontPort > 65535) throw fail('PF_NOTION_TRIAL_REQUEST_INVALID');
  const uniqueRoots = [...new Set(socketRoots.filter(Boolean))];
  for (const root of uniqueRoots) {
    if (!safeSandboxPath(root)) throw fail('PF_NOTION_TRIAL_REQUEST_INVALID');
  }
  const unixRules = uniqueRoots.map(root => `(allow network-outbound (remote unix-socket (subpath "${root}")))`).join('');
  return [
    '(version 1)(allow default)',
    '(deny mach-lookup (global-name "com.apple.dnssd.service")',
    ' (global-name "com.apple.nsurlsessiond") (global-name "com.apple.nsurlsessiond-launchondemand"))',
    '(deny iokit-get-properties (iokit-property "IOPlatformSerialNumber" "IOPlatformUUID"))',
    '(deny iokit-get-properties (iokit-property "IOMACAddress"))',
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
    '(deny file-read* file-write* (literal "/private/var/run/mDNSResponder")',
    ' (literal "/var/run/mDNSResponder") (literal "/private/var/tmp/mDNSResponder") (literal "/var/tmp/mDNSResponder"))',
    '(deny network-outbound (remote unix-socket (literal "/private/var/run/mDNSResponder"))',
    ' (remote unix-socket (literal "/var/run/mDNSResponder")) (remote unix-socket (literal "/private/var/tmp/mDNSResponder"))',
    ' (remote unix-socket (literal "/var/tmp/mDNSResponder")))',
    '(deny network-outbound (remote tcp "*:53") (remote udp "*:53")',
    ' (remote tcp "*:853") (remote udp "*:853") (remote udp "*:5353"))',
    '(deny network-outbound)',
    `(allow network-outbound (remote tcp4 "localhost:${frontPort}"))`,
    unixRules,
  ].join('');
}

export function buildAttachedAppLaunchArguments({ executablePath, bundleIdentifier, frontPort, paths }) {
  const isClaudeDesktop = bundleIdentifier === CLAUDE_DESKTOP_BUNDLE_ID;
  const isVSCode = VSCODE_BUNDLE_IDS.has(bundleIdentifier);
  const userDataDir = isVSCode ? paths.userDataAlias : paths.userData;
  const args = [
    executablePath,
    `--proxy-server=socks5://127.0.0.1:${frontPort}`,
    '--proxy-bypass-list=<-loopback>',
    '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
  ];
  // Claude Desktop rejects startup if --host-resolver-rules is passed; Seatbelt
  // already blocks mDNSResponder and direct DNS ports 53/853/5353.
  if (!isClaudeDesktop) args.push('--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1');
  args.push(
    `--user-data-dir=${userDataDir}`,
    '--lang=en-US',
    // macOS forbids nesting Chromium's inner sandbox inside outer sandbox-exec.
    '--no-sandbox',
    `--disk-cache-dir=${paths.cache}`,
    '-AppleLanguages', '(en-US)',
    '-AppleLocale', 'en_US',
  );
  if (isVSCode) {
    args.push(`--extensions-dir=${paths.extensions}`, `--shared-data-dir=${paths.sharedData}`);
  }
  return args;
}

export function buildAttachedAppEnvironment({ frontPort, paths, timezone, locale, profileId, applicationId, username }) {
  const httpProxyUrl = `http://127.0.0.1:${frontPort}`;
  const socksProxyUrl = `socks5h://127.0.0.1:${frontPort}`;
  return {
    HOME: paths.home,
    USER: username,
    LOGNAME: username,
    PATH: '/usr/bin:/bin:/usr/sbin:/sbin',
    LANG: 'en_US.UTF-8',
    LC_CTYPE: 'en_US.UTF-8',
    LC_ALL: 'en_US.UTF-8',
    TZ: timezone,
    ...(locale ? { ENVARA_BROWSER_LOCALE: locale } : {}),
    TMPDIR: `${paths.tempAlias}/`,
    TMP: paths.tempAlias,
    TEMP: paths.tempAlias,
    XDG_CACHE_HOME: paths.cache,
    XDG_CONFIG_HOME: paths.userData,
    ALL_PROXY: socksProxyUrl,
    all_proxy: socksProxyUrl,
    HTTP_PROXY: httpProxyUrl,
    http_proxy: httpProxyUrl,
    HTTPS_PROXY: httpProxyUrl,
    https_proxy: httpProxyUrl,
    NODE_USE_ENV_PROXY: '1',
    NO_PROXY: '',
    no_proxy: '',
    ENVARA_PROFILE_ID: profileId,
    ENVARA_APPLICATION_ID: applicationId,
  };
}

async function ensureShortAlias(aliasPath, targetPath) {
  try {
    const info = await lstat(aliasPath);
    if (info.isSymbolicLink() && await readlink(aliasPath) === targetPath) return aliasPath;
    if (info.isSymbolicLink()) await unlink(aliasPath);
    else throw fail('APPLICATION_ROUTING_NOT_READY');
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
  }
  await symlink(targetPath, aliasPath);
  return aliasPath;
}

export async function prepareAttachedAppDataPaths({ dataRoot, environmentId, registrationId, aliasRoot = null }) {
  await mkdir(dataRoot, { recursive: true, mode: 0o700 });
  const canonicalRoot = await realpath(dataRoot);
  const appRoot = path.join(canonicalRoot, environmentId, registrationId);
  await mkdir(appRoot, { recursive: true, mode: 0o700 });
  for (const name of APPLICATION_DATA_DIRECTORIES) {
    await mkdir(path.join(appRoot, name), { recursive: true, mode: 0o700 });
  }
  const sharedData = path.join(appRoot, 'Home', '.vscode-shared');
  await mkdir(sharedData, { recursive: true, mode: 0o700 });

  const uid = process.getuid?.() ?? 0;
  const resolvedAliasBase = aliasRoot ?? path.join('/tmp', `envara-app-sock-${uid}`);
  await mkdir(resolvedAliasBase, { recursive: true, mode: 0o700 });
  const canonicalAliasBase = await realpath(resolvedAliasBase);
  const shortTag = createHash('sha256').update(`${environmentId}:${registrationId}`).digest('hex').slice(0, 12);
  const userData = path.join(appRoot, 'UserData');
  const temp = path.join(appRoot, 'Temp');
  const userDataAlias = await ensureShortAlias(path.join(canonicalAliasBase, `${shortTag}-u`), userData);
  const tempAlias = await ensureShortAlias(path.join(canonicalAliasBase, `${shortTag}-t`), temp);

  return {
    appRoot,
    userData,
    home: path.join(appRoot, 'Home'),
    cache: path.join(appRoot, 'Cache'),
    temp,
    extensions: path.join(appRoot, 'Extensions'),
    sharedData,
    userDataAlias,
    tempAlias,
    socketRoots: [appRoot, canonicalAliasBase],
  };
}

function createPeerFamilyWatcher({ verifierPath, rootPid, frontPort, spawn = spawnChild }) {
  let child = null;
  let closed = false;
  let buffer = '';
  const pending = [];

  const rejectAll = reason => {
    while (pending.length) {
      const item = pending.shift();
      clearTimeout(item.timer);
      item.resolve(false);
    }
  };

  const start = () => {
    if (closed || child) return;
    child = spawn(verifierPath, ['tcp-family-watch', String(rootPid), String(frontPort)], {
      shell: false,
      cwd: '/',
      env: { PATH: '/usr/bin:/bin' },
      stdio: ['pipe', 'pipe', 'ignore'],
    });
    child.stdout.on('data', chunk => {
      buffer += chunk.toString('utf8');
      for (;;) {
        const nl = buffer.indexOf('\n');
        if (nl < 0) break;
        const line = buffer.slice(0, nl).trim();
        buffer = buffer.slice(nl + 1);
        const item = pending.shift();
        if (!item) continue;
        clearTimeout(item.timer);
        try {
          const parsed = JSON.parse(line);
          item.resolve(parsed?.verified === true && Number.isInteger(parsed.pid) && parsed.pid >= 2);
        } catch {
          item.resolve(false);
        }
      }
    });
    child.stdin.on('error', () => {});
    child.once('error', () => { child = null; rejectAll('ERROR'); });
    child.once('close', () => { child = null; rejectAll('CLOSED'); });
  };

  start();

  return {
    verify(clientPort) {
      if (closed || !Number.isInteger(clientPort) || clientPort < 1 || clientPort > 65535) return Promise.resolve(false);
      if (!child || child.killed) start();
      if (!child || !child.stdin.writable) return Promise.resolve(false);
      return new Promise(resolve => {
        const entry = {
          resolve,
          timer: setTimeout(() => {
            const index = pending.indexOf(entry);
            if (index >= 0) pending.splice(index, 1);
            resolve(false);
          }, PEER_CHECK_TIMEOUT_MS),
        };
        pending.push(entry);
        try {
          child.stdin.write(`${clientPort}\n`);
        } catch {
          const index = pending.indexOf(entry);
          if (index >= 0) pending.splice(index, 1);
          clearTimeout(entry.timer);
          resolve(false);
        }
      });
    },
    close() {
      closed = true;
      rejectAll('SHUTDOWN');
      if (child) {
        try { child.stdin.end(); } catch {}
        try { child.kill('SIGKILL'); } catch {}
        child = null;
      }
    },
  };
}

async function readSocksReply(reader, timeoutMs) {
  const head = await reader.read(4, timeoutMs);
  if (head[0] !== 5 || head[1] > 8 || head[2] !== 0) throw new Error('UPSTREAM_REPLY');
  let address;
  if (head[3] === 1) address = await reader.read(6, timeoutMs);
  else if (head[3] === 4) address = await reader.read(18, timeoutMs);
  else if (head[3] === 3) {
    const length = await reader.read(1, timeoutMs);
    if (!length[0]) throw new Error('UPSTREAM_REPLY');
    address = Buffer.concat([length, await reader.read(length[0] + 2, timeoutMs)]);
  } else throw new Error('UPSTREAM_REPLY');
  if (head[1] !== 0) throw new Error('UPSTREAM_CONNECT_REFUSED');
  return Buffer.concat([head, address]);
}

function connectTcp({ host, port }, timeoutMs, signal) {
  return new Promise((resolve, reject) => {
    if (signal.aborted) { reject(new Error('ABORTED')); return; }
    const socket = net.createConnection({ host, port, allowHalfOpen: true });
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

function parseIpv6Bytes(address) {
  const clean = address.replace(/^\[|\]$/g, '');
  const halves = clean.split('::');
  if (halves.length > 2) throw new Error('SOCKS_IPV6');
  const parsePart = part => {
    if (!part) return [];
    const tokens = part.split(':');
    const out = [];
    for (let i = 0; i < tokens.length; i++) {
      const token = tokens[i];
      if (token.includes('.') && i === tokens.length - 1) {
        const octets = token.split('.').map(Number);
        if (octets.length !== 4 || octets.some(n => !Number.isInteger(n) || n < 0 || n > 255)) throw new Error('SOCKS_IPV6');
        out.push((octets[0] << 8) | octets[1], (octets[2] << 8) | octets[3]);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(token)) throw new Error('SOCKS_IPV6');
        out.push(Number.parseInt(token, 16));
      }
    }
    return out;
  };
  const left = parsePart(halves[0]);
  const right = halves.length === 2 ? parsePart(halves[1]) : [];
  const missing = 8 - (left.length + right.length);
  if ((halves.length === 1 && missing !== 0) || (halves.length === 2 && missing < 0)) throw new Error('SOCKS_IPV6');
  const groups = [...left, ...Array(Math.max(0, missing)).fill(0), ...right];
  const buf = Buffer.alloc(16);
  for (let i = 0; i < 8; i++) buf.writeUInt16BE(groups[i], i * 2);
  return buf;
}

function buildSocks5ConnectRequest(host, port) {
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('SOCKS_PORT');
  const cleanHost = String(host ?? '').replace(/^\[|\]$/g, '');
  const portBuf = Buffer.alloc(2);
  portBuf.writeUInt16BE(port, 0);
  const ipKind = isIP(cleanHost);
  if (ipKind === 4) {
    const octets = cleanHost.split('.').map(Number);
    return Buffer.concat([Buffer.from([5, 1, 0, 1, ...octets]), portBuf]);
  }
  if (ipKind === 6) {
    return Buffer.concat([Buffer.from([5, 1, 0, 4]), parseIpv6Bytes(cleanHost), portBuf]);
  }
  const domain = Buffer.from(cleanHost, 'ascii');
  if (domain.length < 1 || domain.length > 255 || domain.some(byte => byte < 33 || byte > 126)) throw new Error('SOCKS_DOMAIN');
  return Buffer.concat([Buffer.from([5, 1, 0, 3, domain.length]), domain, portBuf]);
}

async function readHttpHeaderBlock(reader, firstByte, timeoutMs, maxBytes = 16384) {
  const chunks = [firstByte];
  let total = firstByte.length;
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const combined = Buffer.concat(chunks);
    const end = combined.indexOf('\r\n\r\n');
    if (end >= 0) {
      const remainder = combined.subarray(end + 4);
      if (remainder.length) reader.buffer = Buffer.concat([remainder, reader.buffer]);
      return combined.subarray(0, end).toString('latin1');
    }
    if (total >= maxBytes) throw new Error('HTTP_HEADER_TOO_LARGE');
    const remainingMs = deadline - Date.now();
    if (remainingMs <= 0) throw new Error('HTTP_HEADER_TIMEOUT');
    const step = reader.buffer.length > 0 ? Math.min(reader.buffer.length, maxBytes - total, 4096) : 1;
    const chunk = await reader.read(step, remainingMs);
    chunks.push(chunk);
    total += chunk.length;
  }
}

function parseHttpProxyRequest(headerBlock) {
  const lines = headerBlock.split('\r\n');
  const requestLine = lines[0] ?? '';
  const match = /^([A-Z]+)\s+(\S+)\s+(HTTP\/1\.[01])$/.exec(requestLine);
  if (!match) throw new Error('HTTP_REQUEST_LINE');
  const [, method, target, version] = match;
  if (method === 'CONNECT') {
    let host, portText;
    if (target.startsWith('[')) {
      const idx = target.indexOf(']:');
      if (idx < 0) throw new Error('HTTP_CONNECT_TARGET');
      host = target.slice(1, idx);
      portText = target.slice(idx + 2);
    } else {
      const idx = target.lastIndexOf(':');
      if (idx < 1) throw new Error('HTTP_CONNECT_TARGET');
      host = target.slice(0, idx);
      portText = target.slice(idx + 1);
    }
    if (!/^\d{1,5}$/.test(portText)) throw new Error('HTTP_CONNECT_PORT');
    const port = Number(portText);
    return { kind: 'connect', version, request: buildSocks5ConnectRequest(host, port), forwardHeaders: null };
  }
  let parsed;
  try { parsed = new URL(target); } catch { throw new Error('HTTP_PROXY_URL'); }
  if (parsed.protocol !== 'http:' || !parsed.hostname) throw new Error('HTTP_PROXY_SCHEME');
  const port = parsed.port ? Number(parsed.port) : 80;
  const originTarget = `${parsed.pathname || '/'}${parsed.search || ''}`;
  const filteredHeaders = lines.slice(1).filter(line => !/^proxy-(?:connection|authorization):/i.test(line));
  const forwardHeaders = Buffer.from(`${method} ${originTarget} ${version}\r\n${filteredHeaders.join('\r\n')}\r\n\r\n`, 'latin1');
  return { kind: 'http', version, request: buildSocks5ConnectRequest(parsed.hostname, port), forwardHeaders };
}

export async function createSeatbeltSocksFront({ upstream, authorizePeer, maxConnections = MAX_FRONT_CONNECTIONS }) {
  const username = Buffer.from(upstream.username ?? '', 'utf8');
  const password = Buffer.from(upstream.password ?? '', 'utf8');
  if (username.length < 1 || username.length > 255 || password.length < 1 || password.length > 255) {
    throw fail('APPLICATION_PROXY_UNAVAILABLE');
  }
  const sessions = new Set();
  let closed = false;

  const destroySession = session => {
    if (session.stopped) return;
    session.stopped = true;
    session.abort.abort();
    session.clientReader?.release();
    session.upstreamReader?.release();
    session.client.destroy();
    session.upstream?.destroy();
    sessions.delete(session);
  };

  const openAuthenticatedUpstream = async (session, socksRequest) => {
    const upstreamSocket = session.upstream = await connectTcp({ host: upstream.host, port: upstream.port }, UPSTREAM_TIMEOUT_MS, session.abort.signal);
    upstreamSocket.on('error', () => {});
    upstreamSocket.once('close', hadError => {
      if (hadError || !upstreamSocket.readableEnded) destroySession(session);
    });

    const upstreamReader = session.upstreamReader = new NotionSOCKSReader(upstreamSocket, { signal: session.abort.signal });
    upstreamSocket.write(Buffer.from([5, 1, 2]));
    const chosen = await upstreamReader.read(2, UPSTREAM_TIMEOUT_MS);
    if (chosen[0] !== 5 || chosen[1] !== 2) throw new Error('UPSTREAM_AUTH_METHOD');
    const auth = Buffer.concat([Buffer.from([1, username.length]), username, Buffer.from([password.length]), password]);
    try {
      upstreamSocket.write(auth);
    } finally {
      auth.fill(0);
    }
    const authReply = await upstreamReader.read(2, UPSTREAM_TIMEOUT_MS);
    if (authReply[0] !== 1 || authReply[1] !== 0) throw new Error('UPSTREAM_AUTH_REFUSED');

    upstreamSocket.write(socksRequest);
    const reply = await readSocksReply(upstreamReader, UPSTREAM_TIMEOUT_MS);
    return { upstreamSocket, upstreamReader, reply };
  };

  const server = net.createServer({ allowHalfOpen: true }, client => {
    client.on('error', () => {});
    if (closed || sessions.size >= maxConnections || client.remoteAddress !== '127.0.0.1' || client.localAddress !== '127.0.0.1') {
      client.destroy();
      return;
    }
    const session = { client, upstream: null, abort: new AbortController(), stopped: false, clientReader: null, upstreamReader: null };
    sessions.add(session);
    client.once('close', () => destroySession(session));

    void (async () => {
      try {
        const permitted = await authorizePeer(client.remotePort);
        if (!permitted || closed || session.stopped) { destroySession(session); return; }

        const reader = session.clientReader = new NotionSOCKSReader(client, { signal: session.abort.signal });
        const firstByte = await reader.read(1, UPSTREAM_TIMEOUT_MS);

        let mode;
        let request;
        let httpMeta = null;

        if (firstByte[0] === 5) {
          mode = 'socks5';
          const nmethods = await reader.read(1, UPSTREAM_TIMEOUT_MS);
          if (nmethods[0] === 0) throw new Error('SOCKS_GREETING');
          const methods = await reader.read(nmethods[0], UPSTREAM_TIMEOUT_MS);
          if (!methods.includes(0)) throw new Error('SOCKS_METHOD');
          client.write(Buffer.from([5, 0]));

          const header = await reader.read(4, UPSTREAM_TIMEOUT_MS);
          if (header[0] !== 5 || header[1] !== 1 || header[2] !== 0 || ![1, 3, 4].includes(header[3])) throw new Error('SOCKS_CMD');
          let address;
          if (header[3] === 3) {
            const length = await reader.read(1, UPSTREAM_TIMEOUT_MS);
            if (!length[0]) throw new Error('SOCKS_DOMAIN');
            const domain = await reader.read(length[0], UPSTREAM_TIMEOUT_MS);
            if (domain.some(byte => byte < 33 || byte > 126) || domain.includes(0)) throw new Error('SOCKS_DOMAIN');
            address = Buffer.concat([length, domain]);
          } else {
            address = await reader.read(header[3] === 1 ? 4 : 16, UPSTREAM_TIMEOUT_MS);
          }
          const destPort = await reader.read(2, UPSTREAM_TIMEOUT_MS);
          if (!destPort.readUInt16BE()) throw new Error('SOCKS_PORT');
          request = Buffer.concat([header, address, destPort]);
        } else if (firstByte[0] >= 0x41 && firstByte[0] <= 0x5a) {
          mode = 'http';
          const headerBlock = await readHttpHeaderBlock(reader, firstByte, UPSTREAM_TIMEOUT_MS);
          httpMeta = parseHttpProxyRequest(headerBlock);
          request = httpMeta.request;
        } else {
          throw new Error('UNKNOWN_PROXY_PROTOCOL');
        }

        const { upstreamSocket, upstreamReader, reply } = await openAuthenticatedUpstream(session, request);
        if (closed || session.stopped) { destroySession(session); return; }

        if (mode === 'socks5') {
          client.write(reply);
        } else if (httpMeta.kind === 'connect') {
          client.write(`${httpMeta.version} 200 Connection Established\r\n\r\n`);
        } else {
          upstreamSocket.write(httpMeta.forwardHeaders);
        }

        reader.release(); upstreamReader.release();
        session.clientReader = null; session.upstreamReader = null;
        client.pipe(upstreamSocket);
        upstreamSocket.pipe(client);
        client.resume();
        upstreamSocket.resume();
      } catch {
        destroySession(session);
      }
    })();
  });

  server.on('error', () => {});
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => { server.off('error', reject); resolve(); });
  });
  const address = server.address();
  if (!address || typeof address === 'string' || address.address !== '127.0.0.1' || !address.port) {
    server.close();
    throw fail('APPLICATION_PROXY_UNAVAILABLE');
  }

  return {
    host: '127.0.0.1',
    port: address.port,
    async close() {
      closed = true;
      username.fill(0);
      password.fill(0);
      for (const session of [...sessions]) destroySession(session);
      await new Promise(resolve => server.close(() => resolve()));
    },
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

function processAlive(pid) {
  try { process.kill(pid, 0); return true; }
  catch (error) { return error?.code === 'EPERM'; }
}

function processGroupAlive(pgid) {
  try { process.kill(-pgid, 0); return true; }
  catch (error) { return error?.code === 'EPERM'; }
}

async function collectFamilyTargets(rootPid, run = execFile) {
  const uid = process.getuid?.();
  const rows = await listUserProcesses(run).catch(() => []);
  const owned = rows.filter(row => uid == null || row.uid === uid);
  const childrenByParent = new Map();
  for (const row of owned) {
    if (!childrenByParent.has(row.ppid)) childrenByParent.set(row.ppid, []);
    childrenByParent.get(row.ppid).push(row);
  }
  const pids = new Set([rootPid]);
  const pgids = new Set([rootPid]);
  const queue = [rootPid];
  while (queue.length) {
    const current = queue.shift();
    for (const child of childrenByParent.get(current) ?? []) {
      if (child.pid < 2 || pids.has(child.pid)) continue;
      pids.add(child.pid);
      if (child.pgid >= 2) pgids.add(child.pgid);
      queue.push(child.pid);
    }
  }
  return { pids: [...pids], pgids: [...pgids] };
}

function anyFamilyTargetAlive({ pids, pgids }) {
  return pgids.some(pgid => processGroupAlive(pgid)) || pids.some(pid => processAlive(pid));
}

function signalFamilyTargets({ pids, pgids }, signal) {
  for (const pgid of pgids) { try { process.kill(-pgid, signal); } catch {} }
  for (const pid of pids) { try { process.kill(pid, signal); } catch {} }
}

async function stopProcessFamily(rootPid, { graceMs = STOP_GRACE_MS, killWaitMs = STOP_KILL_WAIT_MS, run = execFile } = {}) {
  if (!Number.isInteger(rootPid) || rootPid < 2) return true;
  const targets = await collectFamilyTargets(rootPid, run);
  if (!anyFamilyTargetAlive(targets)) return true;
  signalFamilyTargets(targets, 'SIGTERM');
  const graceDeadline = Date.now() + graceMs;
  while (Date.now() < graceDeadline) {
    if (!anyFamilyTargetAlive(targets)) return true;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  const remaining = await collectFamilyTargets(rootPid, run);
  for (const pid of targets.pids) if (!remaining.pids.includes(pid)) remaining.pids.push(pid);
  for (const pgid of targets.pgids) if (!remaining.pgids.includes(pgid)) remaining.pgids.push(pgid);
  signalFamilyTargets(remaining, 'SIGKILL');
  const killDeadline = Date.now() + killWaitMs;
  while (Date.now() < killDeadline) {
    if (!anyFamilyTargetAlive(remaining)) return true;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  return !anyFamilyTargetAlive(remaining);
}

async function authenticateUpstreamSocks(route) {
  const abort = new AbortController();
  const socket = await connectTcp({ host: route.host, port: route.port }, 5000, abort.signal);
  try {
    const reader = new NotionSOCKSReader(socket, { signal: abort.signal });
    socket.write(Buffer.from([5, 1, 2]));
    const method = await reader.read(2, 5000);
    if (method[0] !== 5 || method[1] !== 2) throw new Error('AUTH_METHOD');
    const user = Buffer.from(route.username, 'utf8'), pass = Buffer.from(route.password, 'utf8');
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

export class MacOSSeatbeltApplicationRouting {
  constructor({
    dataRoot,
    peerVerifierPath,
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
    aliasRoot = null,
  } = {}) {
    if (typeof dataRoot !== 'string' || !path.isAbsolute(dataRoot)) throw fail('APPLICATION_ROUTING_UNAVAILABLE');
    this.dataRoot = dataRoot;
    this.aliasRoot = aliasRoot;
    this.peerVerifierPath = peerVerifierPath;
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
    this.runs = new Map();
    this.lastStateByApp = new Map();
    this.latestApplicationId = null;
    this.housekeeping = null;
    this.closed = false;
    this.closing = false;
    // Compatibility shim for main.mjs quit/housekeeping hooks.
    const self = this;
    this.notionTrial = {
      get state() { return self.primaryState(); },
      get pending() { return self.anyPending(); },
      get housekeeping() { return self.housekeeping; },
    };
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

  async status() {
    const availability = await this.controlledNotionTrialAvailability();
    const ok = availability.controlledNotionTrialAvailable === true;
    return {
      platform: 'darwin',
      backend: MACOS_SEATBELT_ROUTING_BACKEND,
      requiresAppleNetworkExtension: false,
      installed: ok,
      authorized: ok,
      ready: false,
      productionReady: false,
      protected: false,
      status: ok ? 'ready' : 'unavailable',
      message: ok ? '附加软件围栏已就绪，无需系统网络组件或管理员权限。' : 'macOS 沙箱组件不可用。',
      component: { name: 'envara-seatbelt-routing', version: '1', available: ok, verified: ok, installed: ok },
      controlledNotionTrialAvailable: ok,
      controlledNotionTrialErrorCode: availability.errorCode,
    };
  }

  async setup() {
    return this.status();
  }

  async controlledNotionTrialAvailability() {
    if (process.platform !== 'darwin') {
      return { controlledNotionTrialAvailable: false, errorCode: 'PF_NOTION_TRIAL_PLATFORM_REQUIRED' };
    }
    try {
      await access(SANDBOX_EXEC, constants.R_OK | constants.X_OK);
      if (this.peerVerifierPath) await access(this.peerVerifierPath, constants.R_OK | constants.X_OK);
      return { controlledNotionTrialAvailable: true, errorCode: null };
    } catch {
      return { controlledNotionTrialAvailable: false, errorCode: 'APPLICATION_SANDBOX_UNAVAILABLE' };
    }
  }

  controlledNotionTrialSnapshot({ applicationId } = {}) {
    const state = applicationId
      ? (this.runs.get(applicationId)?.state ?? this.lastStateByApp.get(applicationId) ?? null)
      : this.primaryState();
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
    return structuredClone(state);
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
      front: null,
      watcher: null,
      stopRequested: false,
      stopResolve: null,
      done: null,
    };
    this.runs.set(application.id, run);
    this.lastStateByApp.set(application.id, state);
    this.latestApplicationId = application.id;

    const execute = async () => {
      try {
        this.emitEvent(state, 'verifying');
        const availability = await this.controlledNotionTrialAvailability();
        if (!availability.controlledNotionTrialAvailable) throw fail(availability.errorCode ?? 'APPLICATION_SANDBOX_UNAVAILABLE');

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

        // Apply any pending imported sign-in data before launch.
        if (typeof this.afterHousekeeping === 'function') {
          await this.afterHousekeeping({ applicationId: application.id });
        }

        state.phase = 'preparing';
        this.emitEvent(state, 'preparing');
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

        run.front = await createSeatbeltSocksFront({
          upstream: route,
          authorizePeer: async clientPort => {
            if (!run.rootPid || !run.watcher) return false;
            return run.watcher.verify(clientPort);
          },
        });

        const bundleIdentifier = local.identity.startsWith('bundle:') ? local.identity.slice('bundle:'.length) : '';
        const seatbeltProfile = buildAttachedAppSeatbeltProfile({
          frontPort: run.front.port,
          socketRoots: paths.socketRoots,
        });
        const launchArgs = buildAttachedAppLaunchArguments({
          executablePath: local.executablePath,
          bundleIdentifier,
          frontPort: run.front.port,
          paths,
        });
        const username = os.userInfo().username || 'user';
        const childEnv = buildAttachedAppEnvironment({
          frontPort: run.front.port,
          paths,
          timezone: context.timezone || 'UTC',
          locale: context.locale || null,
          profileId: application.profileId,
          applicationId: application.id,
          username,
        });

        state.staged = true;
        state.phase = 'resuming';
        this.emitEvent(state, 'resuming');

        const child = this.spawn(SANDBOX_EXEC, ['-p', seatbeltProfile, ...launchArgs], {
          cwd: context.cwd || paths.home,
          env: childEnv,
          detached: true,
          shell: false,
          stdio: 'ignore',
        });
        if (!Number.isInteger(child.pid) || child.pid < 2) throw fail('APPLICATION_APP_STAGE_UNCONFIRMED');
        run.rootPid = child.pid;
        run.executablePath = local.executablePath;

        if (this.peerVerifierPath) {
          run.watcher = createPeerFamilyWatcher({
            verifierPath: this.peerVerifierPath,
            rootPid: child.pid,
            frontPort: run.front.port,
            spawn: this.spawn,
          });
        } else {
          // Only used by unit tests injecting custom verifier/mocks.
          run.watcher = { verify: async () => true, close() {} };
        }

        const exitPromise = new Promise(resolve => {
          child.once('error', error => resolve({ error }));
          child.once('close', (code, signal) => resolve({ code, signal }));
        });
        const stopPromise = new Promise(resolve => { run.stopResolve = resolve; });

        state.resumed = true;
        state.phase = 'running';
        this.emitEvent(state, 'running');

        const outcome = await Promise.race([
          exitPromise.then(value => ({ kind: 'exited', ...value })),
          stopPromise.then(() => ({ kind: 'stopped' })),
        ]);
        if (outcome.kind === 'exited' && outcome.error) throw fail('APPLICATION_APP_RESUME_UNCONFIRMED');

        state.phase = 'stopping';
        this.emitEvent(state, 'stopping');
        const cleanedFamily = await stopProcessFamily(run.rootPid);
        await exitPromise.catch(() => {});
        if (!cleanedFamily) {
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
        state.phase = 'cleaned';
        state.lifecyclePassed = !state.errorCode;
        this.emitEvent(state, 'cleaned');
        return structuredClone(state);
      } catch (failure) {
        const code = typeof failure?.code === 'string' ? failure.code : 'PF_NOTION_TRIAL_FAILED';
        state.phase = 'failed';
        this.emitEvent(state, 'failed', code);
        if (run.rootPid) {
          await stopProcessFamily(run.rootPid).catch(() => {});
        }
        state.active = false;
        state.cleanupComplete = true;
        state.cleanupUncertain = false;
        this.emitEvent(state, 'failed');
        throw fail(code, failure?.message ?? '附加软件无法启动。');
      } finally {
        run.watcher?.close();
        run.watcher = null;
        if (run.front) {
          await run.front.close().catch(() => {});
          run.front = null;
        }
        if (this.runs.get(application.id) === run) this.runs.delete(application.id);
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

  beginShutdown() {
    this.closing = true;
    for (const run of this.runs.values()) {
      run.stopRequested = true;
      run.stopResolve?.();
    }
  }

  async shutdown() {
    if (this.closed) return;
    this.closing = true;
    for (const run of [...this.runs.values()]) {
      run.stopRequested = true;
      run.stopResolve?.();
    }
    await Promise.allSettled([...this.runs.values()].map(run => run.done));
    try { await this.housekeeping; } catch {}
    this.closed = true;
  }
}
