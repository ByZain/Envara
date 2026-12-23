import path from 'node:path';
import { constants } from 'node:fs';
import { chmod, lstat, mkdir, open, readFile, realpath, rename, rm, stat, writeFile } from 'node:fs/promises';
import { randomBytes, randomUUID } from 'node:crypto';
import { execFile, spawn as spawnChild } from 'node:child_process';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';
import { validateSshProxyUrl, validateSshTarget } from './terminal-ssh-proxy.mjs';
import { describeSshSession, SSH_HOST_NETWORK_ACCESS, SSH_SESSION_SCHEMA, SSH_SESSION_VERSION } from './terminal-ssh-command.mjs';
import { createPasswordSshBroker } from './terminal-ssh-broker.mjs';
import { createSshDirectTransport } from './terminal-ssh-direct.mjs';
import { parseSshPublicKey as publicKey } from './terminal-ssh-key.mjs';
import { normalizeSshRoute, sameSshRoute, sshRouteFailure } from './terminal-ssh-route.mjs';
import { openSshRouteSocket } from './terminal-ssh-route-socket.mjs';
import { probeSshHostKey } from './terminal-ssh-host-key-probe.mjs';
import { createSshPasswordStorage, validSshPasswordCiphertext } from './terminal-ssh-password-storage.mjs';
import { sanitizeSshDiagnostic } from '../shared/ssh-diagnostic.mjs';

const STORE_SCHEMA = 'envara.terminal-ssh';
const MAX_STORE_BYTES = 1024 * 1024;
const MAX_PUBLIC_BYTES = 16 * 1024;
const TOKEN_TTL = 30 * 60 * 1000;
const PRIVATE_MODE = 0o600;
const fail = (code, message, sshDiagnostic) => Object.assign(new Error(message), { code, ...(sshDiagnostic ? { sshDiagnostic } : {}) });
const probeSetupFailure = () => ({ stage: 'setup', reason: 'setup-failed' });
const invalid = () => fail('SSH_INVALID_INPUT', 'SSH 连接信息无效。');
const unsafe = () => fail('SSH_UNSAFE_PATH', 'SSH 文件路径、所有者或权限不符合保护要求。');
const storageInvalid = () => fail('SSH_STORAGE_INVALID', 'SSH 连接配置无法安全读取。');
const identityChanged = () => fail('SSH_IDENTITY_CHANGED', '选定密钥或已信任的服务器身份已改变，请重新选择并核对。');
const uid = () => process.getuid?.();
const id = value => {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]{1,96}$/.test(value)) throw invalid();
  return value;
};
const connectionId = value => {
  if (typeof value !== 'string' || !/^ssh_[a-f0-9]{32}$/.test(value)) throw invalid();
  return value;
};
const label = value => {
  if (typeof value !== 'string' || !value.trim() || value.trim().length > 80 || /[\x00-\x1f\x7f]/.test(value)) throw invalid();
  return value.trim();
};
const nameKey = value => value.normalize('NFKC').toLocaleLowerCase('en-US');
const absolute = value => {
  if (typeof value !== 'string' || !path.isAbsolute(value) || path.resolve(value) !== value || /[\x00-\x1f\x7f]/.test(value)) throw unsafe();
  return value;
};
const target = ({ host, port, user }) => {
  let checked;
  try { checked = validateSshTarget(host, port); } catch { throw invalid(); }
  if (typeof user !== 'string' || !/^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/.test(user)) throw invalid();
  return { ...checked, user };
};
const keyIdentity = info => ({ dev: info.dev, ino: info.ino, size: info.size, mtimeMs: info.mtimeMs, ctimeMs: info.ctimeMs });
// macOS may assign a different device number after a volume is remounted.
// Persisted references retain every other file-identity field; an active
// selection or process still compares the complete stat, including dev.
const persistedKeyIdentity = ({ ino, size, mtimeMs, ctimeMs }) => ({ ino, size, mtimeMs, ctimeMs });
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
const endpoint = ({ host, port }) => port === 22 ? host : `[${host}]:${port}`;
const authType = record => record.authType ?? 'publickey';
const trustSource = record => record.trustSource ?? 'host-known-hosts';
const inside = (directory, filename) => filename.startsWith(`${directory}${path.sep}`);
const sameFile = (a, b) => a.dev === b.dev && a.ino === b.ino;
const routeActive = context => { try { return context.isActive() === true; } catch { return false; } };
const sessionConnection = record => ({ id: record.id, name: record.name, alias: record.alias,
  host: record.host, port: record.port, user: record.user, route: normalizeSshRoute(record.route, { legacy: true }), authType: authType(record) });
const sessionManifest = (lease, records, lost = []) => ({ schema: SSH_SESSION_SCHEMA, version: SSH_SESSION_VERSION, expiresAt: null,
  connections: records.map(record => ({ ...sessionConnection(record), expiresAt: null,
    ...(lease.onHostNetworkGrantsChanged && record.route.kind === 'host' && !lease.revokedHostNetworkAliases.has(record.alias)
      ? { hostNetworkAccess: SSH_HOST_NETWORK_ACCESS } : {}) })),
  ...(lost.length ? { unavailableConnections: lost.map(record => ({ ...sessionConnection(record), expiresAt: null, reason: 'route-lost' })) } : {}) });
const directTarget = ({ alias, host, port }) => ({ alias, host, port });
const liveUpdate = (status, sessions = 0, failed = 0, reason = null) => ({ status, sessions, failed, reason });
const passwordBytes = value => {
  if (typeof value !== 'string' || !value.length || Buffer.byteLength(value) > 1024 || /[\x00\r\n]/.test(value)) throw fail('SSH_PASSWORD_INVALID', '请输入有效的 SSH 密码。');
  return Buffer.from(value, 'utf8');
};
const publicConnection = (value, passwordReady = false) => ({ id: value.id, name: value.name, alias: value.alias, host: value.host, port: value.port,
  user: value.user, authType: authType(value), passwordReady, passwordSaved: Boolean(value.passwordCiphertext), route: normalizeSshRoute(value.route, { legacy: true }), trustSource: trustSource(value),
  ...(authType(value) === 'publickey' ? { keyLabel: value.keyLabel, keyFingerprint: value.keyFingerprint } : {}),
  hostFingerprints: [...value.hostFingerprints] });
const shellQuote = value => `'${value.replaceAll("'", "'\\''")}'`;
const configQuote = value => `"${value.replaceAll('\\', '\\\\').replaceAll('"', '\\"')}"`;
const runtimeRoot = filename => {
  const components = filename.split(path.sep);
  const bundle = components.findIndex((component, index) => component.endsWith('.app') && components[index + 1] === 'Contents');
  return bundle >= 0 ? components.slice(0, bundle + 1).join(path.sep) : path.dirname(filename);
};
const moduleCodeRoot = runtimeRoot(fileURLToPath(import.meta.url));

function nativeExecute(command, args, options) {
  return new Promise((resolve, reject) => {
    const child = execFile(command, args, options, (error, stdout, stderr) => error
      ? reject(Object.assign(error, { stdout, stderr })) : resolve({ stdout, stderr }));
    // No inherited terminal or passphrase stream is supplied to ssh-add.
    child.stdin?.end();
  });
}

/** Check every component, including the leaf. Never follow a caller's link. */
async function checkedPath(filename) {
  absolute(filename);
  let current = path.parse(filename).root;
  const parts = filename.slice(current.length).split(path.sep).filter(Boolean);
  let info = await lstat(current);
  for (const part of parts) {
    current = path.join(current, part);
    info = await lstat(current);
    if (info.isSymbolicLink()) throw unsafe();
    if (current !== filename && !info.isDirectory()) throw unsafe();
  }
  if (await realpath(filename) !== filename) throw unsafe();
  return info;
}

async function checkedDirectory(directory, { privateMode = false } = {}) {
  const info = await checkedPath(directory);
  if (!info.isDirectory() || uid() !== undefined && info.uid !== uid() || info.mode & 0o022
    || privateMode && (info.mode & 0o777) !== 0o700) throw unsafe();
  return info;
}

async function privateDirectory(parent, name) {
  await checkedDirectory(parent);
  const directory = path.join(parent, name);
  try { await mkdir(directory, { mode: 0o700 }); } catch (error) { if (error.code !== 'EEXIST') throw error; }
  await checkedDirectory(directory, { privateMode: true });
  return directory;
}

async function checkedPrivateKey(filename) {
  const info = await checkedPath(filename);
  if (!info.isFile() || info.nlink !== 1 || uid() !== undefined && info.uid !== uid()
    || (info.mode & 0o777) !== PRIVATE_MODE || info.size < 1 || info.size > MAX_STORE_BYTES) throw unsafe();
  return keyIdentity(info);
}

/** Only public material and the private metadata store use this reader. */
async function safeRead(filename, limit, { privateMode = false } = {}) {
  const info = await checkedPath(filename);
  if (!info.isFile() || info.nlink !== 1 || uid() !== undefined && info.uid !== uid() || info.size > limit
    || info.mode & 0o022 || privateMode && (info.mode & 0o777) !== PRIVATE_MODE) throw unsafe();
  const handle = await open(filename, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  try {
    const before = await handle.stat();
    if (!same(keyIdentity(before), keyIdentity(info))) throw unsafe();
    const buffer = Buffer.alloc(limit + 1);
    let length = 0;
    while (length < buffer.length) {
      const { bytesRead } = await handle.read(buffer, length, buffer.length - length, null);
      if (!bytesRead) break;
      length += bytesRead;
    }
    if (length > limit || length !== before.size || !same(keyIdentity(before), keyIdentity(await handle.stat()))) throw unsafe();
    return buffer.toString('utf8', 0, length);
  } finally { await handle.close(); }
}


function trustedHostKeys(output) {
  const result = new Map();
  for (const line of String(output).split('\n')) {
    const value = line.trim();
    if (!value || value.startsWith('#')) continue;
    const fields = value.split(/\s+/);
    // Revocation and CA entries are not silently converted into plain trust.
    if (fields[0].startsWith('@')) throw fail('SSH_HOST_UNTRUSTED', '此服务器需要普通的已确认主机密钥，不能自动采用证书或撤销记录。');
    if (fields.length < 3) throw fail('SSH_HOST_UNTRUSTED', '服务器主机密钥记录无效。');
    let key;
    try { key = publicKey(`${fields[1]} ${fields[2]}`); } catch { throw fail('SSH_HOST_UNTRUSTED', '服务器主机密钥记录不受支持。'); }
    result.set(key.fingerprint, key.text);
  }
  if (!result.size) throw fail('SSH_HOST_UNTRUSTED', '宿主已知主机记录中没有此地址和端口的可信密钥；请先确认服务器身份。');
  return [...result].sort(([a], [b]) => a.localeCompare(b)).map(([fingerprint, text]) => ({ fingerprint, text }));
}

function launchScript(statePath) {
  return `import { runSshLauncher } from './terminal-ssh-command.mjs';
process.exitCode = await runSshLauncher({ statePath: ${JSON.stringify(statePath)} });
`;
}

const knownHostsText = records => records.flatMap(record => record.hostKeys.map(key => `${record.alias} ${key.text}`)).join('\n') + '\n';

function configuration(records, files, nodeExecutable) {
  return records.map(record => [
    `Host ${record.alias}`, `  HostName ${record.host}`, `  Port ${record.port}`, `  User ${record.user}`,
    `  HostKeyAlias ${record.alias}`,
    ...(authType(record) === 'password' ? ['  IdentityFile none', '  IdentityAgent none', '  IdentitiesOnly yes']
      : [`  IdentityFile ${configQuote(files.publicKeys.get(record.id))}`, `  IdentityAgent ${configQuote(files.socket)}`, '  IdentitiesOnly yes']),
    `  UserKnownHostsFile ${configQuote(files.knownHosts)}`, '  GlobalKnownHostsFile /dev/null',
    '  StrictHostKeyChecking yes', '  VerifyHostKeyDNS no', '  UpdateHostKeys no',
    ...(authType(record) === 'password'
      ? ['  PreferredAuthentications password', '  PubkeyAuthentication no', '  PasswordAuthentication yes', '  KbdInteractiveAuthentication no', '  BatchMode no', '  NumberOfPasswordPrompts 1']
      : ['  PreferredAuthentications publickey', '  PasswordAuthentication no', '  KbdInteractiveAuthentication no', '  BatchMode yes', '  NumberOfPasswordPrompts 0']),
    '  ConnectTimeout 15', '  ConnectionAttempts 1',
    '  AddKeysToAgent no', '  UseKeychain no', '  PKCS11Provider none',
    '  ForwardAgent no', '  ForwardX11 no', '  ClearAllForwardings yes',
    '  ControlMaster no', '  ControlPath none', '  ControlPersist no', '  CanonicalizeHostname no',
    '  PermitLocalCommand no', '  EnableEscapeCommandline no', '  EscapeChar none',
    '  ServerAliveInterval 30', '  ServerAliveCountMax 3',
    `  ProxyCommand ${shellQuote(nodeExecutable).replaceAll('%', '%%')} ${shellQuote(files.direct).replaceAll('%', '%%')} --alias ${record.alias}`, '',
  ].join('\n')).join('\n') + 'Host *\n  ProxyCommand /usr/bin/false\n';
}

function adHocConfiguration(files, nodeExecutable, knownHosts, environmentHome, includeEnvironmentConfig) {
  const proxy = `${shellQuote(nodeExecutable).replaceAll('%', '%%')} ${shellQuote(files.proxy).replaceAll('%', '%%')} --host '%h' --port '%p' --environment-targets`;
  const environmentSsh = path.join(environmentHome, '.ssh');
  return [...(includeEnvironmentConfig ? [`Include ${configQuote(path.join(environmentSsh, 'config'))}`] : []),
    'Host *', `  UserKnownHostsFile ${configQuote(knownHosts)}`, '  GlobalKnownHostsFile /dev/null',
    '  StrictHostKeyChecking ask', '  UseKeychain no', '  VerifyHostKeyDNS no', '  UpdateHostKeys no',
    ...['id_ed25519', 'id_ecdsa', 'id_rsa'].map(name => `  IdentityFile ${configQuote(path.join(environmentSsh, name))}`),
    '  ConnectTimeout 15', '  ServerAliveInterval 30', '  ServerAliveCountMax 3', `  ProxyCommand ${proxy}`, ''].join('\n');
}

async function adHocTrustFile(directories, environmentHome) {
  // Older injected consumers may only provide home. Production passes both
  // the environment home and the main-created config directory; no
  // renderer-selected path enters.
  if (environmentHome == null || directories?.config == null) return null;
  await checkedDirectory(absolute(directories.config), { privateMode: true });
  const filename = path.join(directories.config, 'ssh-known_hosts');
  let handle;
  try { handle = await open(filename, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), PRIVATE_MODE); }
  catch (error) { if (error.code !== 'EEXIST') throw error; }
  finally { await handle?.close(); }
  await safeRead(filename, MAX_STORE_BYTES, { privateMode: true });
  let includeEnvironmentConfig = false;
  try { includeEnvironmentConfig = (await stat(path.join(environmentHome, '.ssh', 'config'))).isFile(); }
  catch (error) { if (!['ENOENT', 'ENOTDIR'].includes(error.code)) throw error; }
  return { knownHosts: filename, includeEnvironmentConfig };
}

function transportShim(name, binDirectory) {
  const argOptions = name === 'scp' ? 'c|D|F|i|J|l|o|P|X' : 'B|b|c|D|F|i|J|l|o|P|R|s|X';
  const message = shellQuote(`Envara SSH: ${name} -S is managed by Envara and cannot be overridden.`);
  return ['#!/bin/sh',
    'skip=',
    'for arg in "$@"; do',
    '  if [ -n "$skip" ]; then skip=; continue; fi',
    '  case "$arg" in',
    '    --) break ;;',
    '    -?*)',
    '      rest=${arg#-}',
    '      while [ -n "$rest" ]; do',
    '        option=${rest%"${rest#?}"}',
    '        rest=${rest#?}',
    '        case "$option" in',
    `          S) printf '%s\\n' ${message} >&2; exit 2 ;;`,
    `          ${argOptions}) if [ -n "$rest" ]; then rest=; else skip=1; fi ;;`,
    '        esac',
    '      done ;;',
    '    *) break ;;',
    '  esac',
    'done',
    `exec /usr/bin/${name} -S ${shellQuote(path.join(binDirectory, 'ssh'))} "$@"`,
    ''].join('\n');
}

/** Private-key references stay outside the exported profile tree. Native
 * OpenSSH tools read private keys without passing private bytes to Envara.
 * File modes and unpredictable sockets do not isolate hostile same-UID host
 * processes; new terminal fences protect the returned paths and sockets. */
export class TerminalSshManager {
  #passwordGrants = new Map();
  #passwordRestoreAttempts = new Set();
  #keyIdentities = new Map();
  constructor({ dataDir, hostHome, nodeExecutable, platform = process.platform, execute = nativeExecute, spawn = spawnChild,
    now = Date.now, agentRoot = platform === 'darwin' ? `/private/tmp/envara-ssh-${uid() ?? 'unsupported'}`
      : path.join(dataDir ?? '', 'terminal', 'ssh-access-runtime'),
    createPasswordBroker = createPasswordSshBroker, createDirectTransport = createSshDirectTransport,
    resolveRoute = null, probeHost = probeSshHostKey, passwordStorage = null } = {}) {
    this.passwordStorage = createSshPasswordStorage(passwordStorage);
    this.dataDir = absolute(dataDir); this.hostHome = absolute(hostHome);
    this.nodeExecutable = nodeExecutable == null ? null : absolute(nodeExecutable);
    this.root = path.join(this.dataDir, 'terminal', 'ssh-access'); this.filename = path.join(this.root, 'connections.json');
    this.agentRoot = absolute(agentRoot); this.platform = platform; this.execute = execute; this.spawn = spawn; this.now = now;
    this.createPasswordBroker = createPasswordBroker;
    this.createDirectTransport = createDirectTransport;
    this.resolveRoute = resolveRoute; this.probeHost = probeHost; this.preparations = new Set(); this.retainedRoutes = new Set();
    this.profiles = new Map(); this.pending = new Map(); this.sessions = new Map(); this.queue = Promise.resolve();
    this.closed = false; this.supported = false; this.ready = this.initialize();
  }
  nativeEnvironment(home, socket) {
    return { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', HOME: home, LANG: 'C', LC_ALL: 'C',
      SSH_ASKPASS_REQUIRE: 'never', SSH_ASKPASS: '/usr/bin/false', ...(socket ? { SSH_AUTH_SOCK: socket } : {}) };
  }
  nativeOptions(home, socket) {
    return { env: this.nativeEnvironment(home, socket), timeout: 5000, maxBuffer: MAX_STORE_BYTES, encoding: 'utf8', windowsHide: true };
  }
  async initialize() {
    // Unsupported systems must keep their ordinary terminals working. The
    // macOS SSH feature must not impose POSIX file modes on a Windows store.
    if (this.platform !== 'darwin') return;
    await checkedDirectory(this.dataDir);
    const terminal = await privateDirectory(this.dataDir, 'terminal');
    await privateDirectory(terminal, 'ssh-access');
    try {
      const document = JSON.parse(await safeRead(this.filename, MAX_STORE_BYTES, { privateMode: true }));
      if (document?.schema !== STORE_SCHEMA || document.version !== 1 || !Array.isArray(document.profiles) || document.profiles.length > 512) throw storageInvalid();
      const connectionIds = new Set();
      for (const profile of document.profiles) {
        const profileId = id(profile?.id);
        if (this.profiles.has(profileId) || !Array.isArray(profile.connections)) throw storageInvalid();
        const names = new Set(), ids = new Set(), aliases = new Set();
        const records = profile.connections.map(record => {
          const value = this.validateRecord(record);
          if (names.has(nameKey(value.name)) || ids.has(value.id) || aliases.has(value.alias) || connectionIds.has(value.id)) throw storageInvalid();
          connectionIds.add(value.id);
          names.add(nameKey(value.name)); ids.add(value.id); aliases.add(value.alias); return value;
        });
        this.profiles.set(profileId, records);
      }
    } catch (error) {
      if (error.code !== 'ENOENT') { this.profiles.clear(); throw storageInvalid(); }
    }
    if (this.platform === 'darwin') {
      try {
        const value = await this.execute('/usr/bin/ssh', ['-V'], this.nativeOptions(this.hostHome));
        const match = /OpenSSH_(\d+)\.(\d+)/.exec(`${value.stdout ?? ''} ${value.stderr ?? ''}`);
        this.supported = Boolean(match && (Number(match[1]) > 8 || Number(match[1]) === 8 && Number(match[2]) >= 9));
      } catch { this.supported = false; }
    }
  }
  validateRecord(record) {
    const checkedTarget = target(record ?? {}), authentication = authType(record ?? {});
    if (!['publickey', 'password'].includes(authentication)) throw storageInvalid();
    if (authentication === 'password') {
      const allowed = new Set(['id', 'name', 'alias', 'host', 'port', 'user', 'authType', 'hostKeys', 'hostFingerprints', 'route', 'trustSource', 'passwordCiphertext']);
      if (Object.keys(record).some(key => !allowed.has(key))) throw storageInvalid();
    }
    if (record.passwordCiphertext !== undefined && (authentication !== 'password' || !validSshPasswordCiphertext(record.passwordCiphertext))) throw storageInvalid();
    const key = authentication === 'publickey' ? publicKey(record?.publicKey) : null;
    const value = { id: connectionId(record?.id), name: label(record?.name), alias: record?.alias, ...checkedTarget,
      authType: authentication, ...(record.passwordCiphertext === undefined ? {} : { passwordCiphertext: record.passwordCiphertext }), route: normalizeSshRoute(record.route, { legacy: true }), trustSource: trustSource(record),
      ...(key ? { keyPath: absolute(record?.keyPath), keyStat: record?.keyStat, publicKey: key.text,
        keyLabel: label(record?.keyLabel), keyFingerprint: key.fingerprint } : {}), hostKeys: record?.hostKeys };
    if (!['host-known-hosts', 'probe'].includes(value.trustSource)
      || value.route.kind === 'environment' && value.trustSource !== 'probe'
      || !/^envara-[a-f0-9]{12}$/.test(value.alias ?? '')
      || key && (!same(record.keyFingerprint, value.keyFingerprint) || !value.keyStat
        || Object.keys(value.keyStat).sort().join(',') !== 'ctimeMs,dev,ino,mtimeMs,size'
        || Object.values(value.keyStat).some(number => !Number.isFinite(number) || number < 0))
      || !Array.isArray(value.hostKeys) || !value.hostKeys.length || value.hostKeys.length > 32) throw storageInvalid();
    value.hostKeys = value.hostKeys.map(item => { const key = publicKey(item?.text); if (key.fingerprint !== item.fingerprint) throw storageInvalid(); return { fingerprint: key.fingerprint, text: key.text }; });
    value.hostKeys.sort((a, b) => a.fingerprint.localeCompare(b.fingerprint));
    value.hostFingerprints = value.hostKeys.map(item => item.fingerprint);
    if (new Set(value.hostFingerprints).size !== value.hostFingerprints.length || !same(record.hostFingerprints, value.hostFingerprints)) throw storageInvalid();
    return value;
  }
  assertOpen() { if (this.closed) throw fail('SSH_SESSION_CLOSED', 'SSH 通道已关闭，请重新打开境舱。'); }
  assertSupported() { this.assertOpen(); if (!this.supported) throw fail('SSH_UNSUPPORTED', '此系统未提供所需的受约束 OpenSSH 代理。', probeSetupFailure()); }
  async list({ id: profileId }) {
    id(profileId); await this.ready;
    this.restorePasswords(profileId);
    return { supported: this.supported, connections: (this.profiles.get(profileId) ?? [])
      .map(record => publicConnection(record, Boolean(this.passwordGrant(record.id)))) };
  }
  restorePasswords(profileId) {
    if (this.closed) return;
    // Restore only the selected environment, once per process. A locked or
    // unavailable OS store leaves ciphertext intact and asks for authorization
    // again; listing must not repeatedly prompt the OS or discard saved data.
    for (const record of this.profiles.get(profileId) ?? []) {
      if (!record.passwordCiphertext || this.#passwordRestoreAttempts.has(record.id)) continue;
      this.#passwordRestoreAttempts.add(record.id);
      try { this.grantPassword(record.id, this.passwordStorage.decrypt(profileId, record)); } catch {}
    }
  }
  passwordGrant(selectedId) {
    return this.#passwordGrants.get(selectedId);
  }
  clearPassword(selectedId) {
    const grant = this.#passwordGrants.get(selectedId);
    if (!grant) return;
    grant.secret.fill(0);
    this.#passwordGrants.delete(selectedId);
    for (const lease of this.sessions.values()) {
      if (lease.passwordGrants.has(selectedId)) this.revokeHostNetworkGrants(lease, record => record.id === selectedId);
    }
  }
  grantPassword(selectedId, secret) {
    this.clearPassword(selectedId);
    // Runtime authorization is memory-only. Persisted OS-encrypted credentials
    // are restored for a new application lifetime, never for a revoked lease.
    const grant = { secret, expiresAt: null };
    this.#passwordGrants.set(selectedId, grant);
    this.#passwordRestoreAttempts.add(selectedId);
  }
  async readTrust(checkedTarget) {
    const filename = path.join(this.hostHome, '.ssh', 'known_hosts');
    let before;
    try { before = await safeRead(filename, MAX_STORE_BYTES); } catch { throw fail('SSH_HOST_UNTRUSTED', '无法读取此地址和端口的已有可信主机密钥。', probeSetupFailure()); }
    let result;
    try { result = await this.execute('/usr/bin/ssh-keygen', ['-F', endpoint(checkedTarget), '-f', filename], this.nativeOptions(this.hostHome)); }
    catch { throw fail('SSH_HOST_UNTRUSTED', '宿主已知主机记录中没有此地址和端口的可信密钥；请先确认服务器身份。', { stage: 'ssh', reason: 'no-host-key' }); }
    try { if (before !== await safeRead(filename, MAX_STORE_BYTES)) throw identityChanged(); } catch { throw identityChanged(); }
    try { return trustedHostKeys(result.stdout); }
    catch (error) { throw Object.assign(error, { sshDiagnostic: { stage: 'ssh', reason: 'no-host-key' } }); }
  }
  async identity(keyPath) {
    keyPath = absolute(keyPath);
    let keyStat;
    try { keyStat = await checkedPrivateKey(keyPath); } catch (error) { if (error.code?.startsWith('SSH_')) throw error; throw unsafe(); }
    let publicText;
    try { publicText = await safeRead(`${keyPath}.pub`, MAX_PUBLIC_BYTES); }
    catch (error) { if (error.code === 'ENOENT') throw fail('SSH_PUBLIC_KEY_REQUIRED', '所选私钥需要同目录的 .pub 公钥文件。'); if (error.code?.startsWith('SSH_')) throw error; throw unsafe(); }
    const key = publicKey(publicText);
    try { if (!same(keyStat, await checkedPrivateKey(keyPath))) throw identityChanged(); } catch { throw identityChanged(); }
    const keyLabel = path.basename(keyPath).slice(0, 80);
    return { keyPath, keyStat, keyLabel: label(keyLabel), publicKey: key.text, keyFingerprint: key.fingerprint };
  }
  async hostSshDirectory() {
    const directory = path.join(this.hostHome, '.ssh');
    try { return await realpath(directory); }
    catch (error) { if (error.code === 'ENOENT') return directory; throw error; }
  }
  async liveKeyEligible(keyPath) {
    return inside(await this.hostSshDirectory(), await realpath(keyPath));
  }
  async routeContext(profileId, route, sessionId, signal) {
    this.assertOpen();
    let context;
    const unavailable = () => sshRouteFailure('SSH_ROUTE_UNAVAILABLE', 'SSH 所选网络不可用，未切换其他路线。', route);
    if (typeof this.resolveRoute === 'function') {
      try { context = await this.resolveRoute({ ownerProfileId: profileId, route, sessionId, signal }); }
      catch (error) {
        if (sanitizeSshDiagnostic(error?.sshDiagnostic)) throw error;
        throw sshRouteFailure(error?.code, 'SSH 所选网络不可用，未切换其他路线。', route);
      }
    } else if (route.kind === 'host') context = { route, routeIdentity: 'host', isActive: () => !this.closed, dispose: async () => {} };
    else throw unavailable();
    try {
      if (!context || !sameSshRoute(context.route, route) || typeof context.routeIdentity !== 'string'
        || !context.routeIdentity || context.routeIdentity.length > 256 || /[\x00-\x1f\x7f]/.test(context.routeIdentity)
        || typeof context.isActive !== 'function' || typeof context.dispose !== 'function') throw invalid();
      if (route.kind === 'environment') validateSshProxyUrl(context.proxyUrl);
      else if (context.proxyUrl != null) throw invalid();
      if (this.closed || signal?.aborted || !routeActive(context)) throw sshRouteFailure('SSH_ROUTE_CHANGED', 'SSH 所选网络已改变，请重新读取指纹或新建终端。', route);
      return context;
    } catch (error) {
      if (typeof context?.dispose === 'function') {
        try { await context.dispose(); } catch { this.retainedRoutes.add(context); throw fail('SSH_ROUTE_CLEANUP_FAILED', 'SSH 网络资源清理尚未确认。'); }
      }
      throw error.code === 'SSH_ROUTE_CHANGED' ? error : unavailable();
    }
  }
  async releaseRoute(context) {
    try { await context.dispose(); this.retainedRoutes.delete(context); }
    catch { this.retainedRoutes.add(context); throw fail('SSH_ROUTE_CLEANUP_FAILED', 'SSH 网络资源清理尚未确认。'); }
  }
  async releasePreparation(operation) {
    if (operation.probeCleanup) { await operation.probeCleanup(); operation.probeCleanup = null; }
    if (operation.context) { await this.releaseRoute(operation.context); operation.context = null; }
    this.preparations.delete(operation);
  }
  async withRoute(profileId, route, prefix, callback, signal) {
    const controller = new AbortController();
    const abort = () => controller.abort();
    signal?.addEventListener('abort', abort, { once: true });
    if (signal?.aborted) abort();
    let finish;
    const operation = { controller, context: null, probeCleanup: null, finished: new Promise(resolve => { finish = resolve; }) };
    this.preparations.add(operation);
    let value, failure;
    try {
      operation.context = await this.routeContext(profileId, route, `${prefix}_${randomBytes(12).toString('hex')}`, controller.signal);
      value = await callback(operation.context, controller.signal);
    } catch (error) {
      failure = error;
      if (typeof error.sshCleanup === 'function') operation.probeCleanup = error.sshCleanup;
    } finally {
      if (!operation.probeCleanup) try { await this.releasePreparation(operation); }
      catch (error) {
        const diagnostic = sanitizeSshDiagnostic(failure?.sshDiagnostic);
        failure = diagnostic ? fail(error.code, error.message, diagnostic) : error;
      }
      signal?.removeEventListener('abort', abort); finish();
    }
    if (failure) throw failure;
    return value;
  }
  async preparedTrust(profileId, checkedTarget, requestedRoute, signal) {
    if (requestedRoute === undefined) return { route: { kind: 'host' }, trustSource: 'host-known-hosts', hostKeys: await this.readTrust(checkedTarget) };
    const route = normalizeSshRoute(requestedRoute);
    return this.withRoute(profileId, route, 'sshprep', async (context, probeSignal) => {
      try {
        const parent = await checkedPath(path.dirname(this.agentRoot));
        if (!parent.isDirectory()) throw unsafe();
        try { await mkdir(this.agentRoot, { mode: 0o700 }); } catch (error) { if (error.code !== 'EEXIST') throw error; }
        await checkedDirectory(this.agentRoot, { privateMode: true });
      } catch (error) {
        if (error.code === 'SSH_UNSAFE_PATH') throw Object.assign(error, { sshDiagnostic: probeSetupFailure() });
        throw fail('SSH_HOST_PROBE_INVALID', '无法安全准备所选线路的主机指纹探测。', probeSetupFailure());
      }
      const result = await this.probeHost({ target: checkedTarget, routeBinding: context.routeIdentity,
        isActive: () => !this.closed && routeActive(context), signal: probeSignal, nodeExecutable: this.nodeExecutable,
        root: this.agentRoot, hostHome: this.hostHome,
        connector: request => {
          if (!request || !same(validateSshTarget(request.host, request.port), validateSshTarget(checkedTarget.host, checkedTarget.port))
            || request.allowHalfOpen !== true) throw invalid();
          return openSshRouteSocket({ target: checkedTarget, routeContext: context, signal: request.signal ?? probeSignal });
        } });
      const probeFailed = (stage, reason) => fail('SSH_HOST_PROBE_FAILED', '无法核验所选线路返回的主机指纹。', { stage, reason });
      if (!routeActive(context) || result?.routeBinding !== context.routeIdentity) throw probeFailed('route', 'unknown');
      if (result.unverified !== true || !Array.isArray(result.hostKeys) || !result.hostKeys.length)
        throw probeFailed('ssh', 'no-host-key');
      if (result.hostKeys.length > 32) throw probeFailed('ssh', 'unknown');
      let hostKeys;
      try {
        hostKeys = result.hostKeys.map(value => {
          const key = publicKey(value?.text);
          if (key.fingerprint !== value.fingerprint) throw invalid();
          return { fingerprint: key.fingerprint, text: key.text };
        }).sort((a, b) => a.fingerprint.localeCompare(b.fingerprint));
      } catch { throw probeFailed('ssh', 'unknown'); }
      if (new Set(hostKeys.map(key => key.fingerprint)).size !== hostKeys.length) throw probeFailed('ssh', 'unknown');
      return { route, trustSource: 'probe', routeIdentity: context.routeIdentity, hostKeys };
    }, signal);
  }
  async prepareIdentity({ id: profileId, host, port, user, keyPath, route, signal }) {
    id(profileId); await this.ready; this.assertSupported();
    const checkedTarget = target({ host, port, user });
    const identity = await this.identity(keyPath), liveEligible = await this.liveKeyEligible(identity.keyPath);
    const trust = await this.preparedTrust(profileId, checkedTarget, route, signal);
    const { hostKeys } = trust;
    this.assertOpen();
    for (const [token, item] of this.pending) if (item.expiresAt <= this.now()) this.pending.delete(token);
    if (this.pending.size >= 64) throw fail('SSH_CONNECTION_LIMIT', '待确认的 SSH 密钥过多，请稍后重试。');
    const selectionToken = `sshsel_${randomBytes(24).toString('hex')}`;
    const value = { profileId, ...checkedTarget, authType: 'publickey', ...identity, ...trust,
      hostFingerprints: hostKeys.map(item => item.fingerprint), expiresAt: this.now() + TOKEN_TTL };
    this.pending.set(selectionToken, value);
    return { selectionToken, ...checkedTarget, route: trust.route, trustSource: trust.trustSource,
      authType: 'publickey', keyLabel: identity.keyLabel, keyFingerprint: identity.keyFingerprint, hostFingerprints: [...value.hostFingerprints], liveEligible };
  }
  async preparePassword({ id: profileId, host, port, user, route, signal }) {
    id(profileId); await this.ready; this.assertSupported();
    const checkedTarget = target({ host, port, user }), trust = await this.preparedTrust(profileId, checkedTarget, route, signal);
    const { hostKeys } = trust;
    this.assertOpen();
    for (const [token, item] of this.pending) if (item.expiresAt <= this.now()) this.pending.delete(token);
    if (this.pending.size >= 64) throw fail('SSH_CONNECTION_LIMIT', '待确认的 SSH 密钥过多，请稍后重试。');
    const selectionToken = `sshsel_${randomBytes(24).toString('hex')}`;
    const value = { profileId, ...checkedTarget, authType: 'password', ...trust,
      hostFingerprints: hostKeys.map(item => item.fingerprint), expiresAt: this.now() + TOKEN_TTL };
    this.pending.set(selectionToken, value);
    return { selectionToken, ...checkedTarget, route: trust.route, trustSource: trust.trustSource,
      authType: 'password', hostFingerprints: [...value.hostFingerprints], liveEligible: true };
  }
  async revalidate(record, { trust = false, persisted = false } = {}) {
    let current;
    if (authType(record) === 'publickey') {
      try { current = await this.identity(record.keyPath); } catch { throw identityChanged(); }
      const project = persisted ? persistedKeyIdentity : value => value;
      if (!same(project(current.keyStat), project(record.keyStat)) || current.publicKey !== record.publicKey) throw identityChanged();
    }
    if (trust && trustSource(record) === 'host-known-hosts' && !same(await this.readTrust(record), record.hostKeys)) throw identityChanged();
    return current;
  }
  mutate(operation) {
    const task = this.queue.then(async () => { await this.ready; this.assertOpen(); return operation(); });
    this.queue = task.catch(() => {}); return task;
  }
  async persist(profiles) {
    const source = JSON.stringify({ schema: STORE_SCHEMA, version: 1, profiles: [...profiles]
      .map(([id, connections]) => ({ id, connections: connections.map(record => this.validateRecord(record)) })) });
    if (Buffer.byteLength(source) > MAX_STORE_BYTES) throw storageInvalid();
    await checkedDirectory(this.root, { privateMode: true });
    try { await safeRead(this.filename, MAX_STORE_BYTES, { privateMode: true }); } catch (error) { if (error.code !== 'ENOENT') throw error; }
    const temporary = path.join(this.root, `${randomUUID()}.tmp`);
    try {
      const handle = await open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
      try { await handle.writeFile(source); await handle.sync(); } finally { await handle.close(); }
      await rename(temporary, this.filename);
    } catch (error) {
      if (error.code?.startsWith('SSH_')) throw error;
      throw fail('SSH_STORAGE_UNAVAILABLE', 'SSH 连接配置未保存，请检查应用数据目录。');
    } finally { await rm(temporary, { force: true }); }
  }
  save({ id: profileId, name, selectionToken, password, hostKeyConfirmed }) {
    id(profileId); name = label(name);
    return this.mutate(async () => {
      this.assertSupported();
      if (hostKeyConfirmed !== true) throw fail('SSH_HOST_KEY_CONFIRMATION_REQUIRED', '请核对并确认主机指纹后再保存连接。');
      const selected = this.pending.get(selectionToken);
      if (!selected || selected.expiresAt <= this.now()) { this.pending.delete(selectionToken); throw fail('SSH_SELECTION_EXPIRED', '密钥选择已失效，请重新选择并核对。'); }
      if (selected.profileId !== profileId) throw fail('SSH_SELECTION_MISMATCH', '密钥选择不属于此境舱。');
      const previous = this.profiles.get(profileId) ?? [];
      if (previous.some(record => nameKey(record.name) === nameKey(name))) throw fail('SSH_NAME_EXISTS', '此境舱已存在同名 SSH 连接。');
      const retain = async () => {
        await this.revalidate(selected, { trust: true });
        const liveEligible = authType(selected) === 'password' || await this.liveKeyEligible(selected.keyPath);
        let secret;
        if (authType(selected) === 'password') secret = passwordBytes(password);
        else if (password !== undefined) throw invalid();
        const uuid = randomUUID().replaceAll('-', '');
        const { profileId: ignored, expiresAt, routeIdentity: ignoredBinding, ...identity } = selected;
        const record = { id: `ssh_${uuid}`, name, alias: `envara-${uuid.slice(0, 12)}`, ...structuredClone(identity) };
        const next = new Map(this.profiles);
        try {
          if (secret) record.passwordCiphertext = this.passwordStorage.encrypt(profileId, record, secret);
          next.set(profileId, [...previous, record]);
          await this.persist(next);
        } catch (error) { secret?.fill(0); throw error; }
        this.profiles = next; this.pending.delete(selectionToken);
        if (this.closed) { secret?.fill(0); this.assertOpen(); }
        if (authType(record) === 'publickey') this.#keyIdentities.set(record.id, { ...record.keyStat });
        if (secret) this.grantPassword(record.id, secret);
        return { record, liveEligible };
      };
      const { record, liveEligible } = trustSource(selected) !== 'probe' ? await retain()
        : await this.withRoute(profileId, normalizeSshRoute(selected.route), 'sshsave', async context => {
          if (context.routeIdentity !== selected.routeIdentity || !routeActive(context))
            throw sshRouteFailure('SSH_ROUTE_CHANGED', 'SSH 所选网络已改变，请重新读取指纹并确认。', selected.route);
          return retain();
        });
      const update = await this.extendSessions(profileId, record, liveEligible, selected.routeIdentity);
      return { ...publicConnection(record, Boolean(this.passwordGrant(record.id))), liveEligible, liveUpdate: update };
    });
  }
  setPassword({ id: profileId, connectionId: selectedId, password }) {
    id(profileId); connectionId(selectedId);
    return this.mutate(async () => {
      this.assertSupported();
      const record = (this.profiles.get(profileId) ?? []).find(record => record.id === selectedId);
      if (!record) throw fail('SSH_CONNECTION_NOT_FOUND', '此 SSH 连接已不存在。');
      if (authType(record) !== 'password') throw invalid();
      if ([...this.sessions.values()].some(session => session.profileId === profileId)) throw fail('SSH_CONNECTION_IN_USE', '请先结束使用此 SSH 连接的终端会话。');
      await this.revalidate(record, { trust: true });
      this.assertOpen();
      const secret = passwordBytes(password);
      let updated;
      try {
        updated = { ...record, passwordCiphertext: this.passwordStorage.encrypt(profileId, record, secret) };
        const next = new Map(this.profiles);
        next.set(profileId, next.get(profileId).map(item => item.id === selectedId ? updated : item));
        await this.persist(next); this.profiles = next;
        this.assertOpen();
      } catch (error) { secret.fill(0); throw error; }
      this.grantPassword(selectedId, secret);
      return publicConnection(updated, true);
    });
  }
  forgetPassword({ id: profileId, connectionId: selectedId }) {
    id(profileId); connectionId(selectedId);
    return this.mutate(async () => {
      this.assertSupported();
      const previous = this.profiles.get(profileId) ?? [];
      const record = previous.find(item => item.id === selectedId);
      if (!record) throw fail('SSH_CONNECTION_NOT_FOUND', '此 SSH 连接已不存在。');
      if (authType(record) !== 'password') throw invalid();
      if ([...this.sessions.values()].some(session => session.profileId === profileId)) throw fail('SSH_CONNECTION_IN_USE', '请先结束使用此 SSH 连接的终端会话。');
      const { passwordCiphertext, ...updated } = record;
      const next = new Map(this.profiles); next.set(profileId, previous.map(item => item.id === selectedId ? updated : item));
      await this.persist(next); this.profiles = next; this.clearPassword(selectedId);
      this.#passwordRestoreAttempts.add(selectedId);
      return publicConnection(updated, false);
    });
  }
  remove({ id: profileId, connectionId: selectedId }) {
    id(profileId); connectionId(selectedId);
    return this.mutate(async () => {
      const previous = this.profiles.get(profileId) ?? [];
      const record = previous.find(record => record.id === selectedId);
      if (!record) throw fail('SSH_CONNECTION_NOT_FOUND', '此 SSH 连接已不存在。');
      if ([...this.sessions.values()].some(session => session.records.some(record => record.id === selectedId)
        || authType(record) === 'password' && session.profileId === profileId)) throw fail('SSH_CONNECTION_IN_USE', '请先结束使用此 SSH 连接的终端会话。');
      const next = new Map(this.profiles); next.set(profileId, previous.filter(record => record.id !== selectedId));
      await this.persist(next); this.profiles = next; this.clearPassword(selectedId); this.#keyIdentities.delete(selectedId); return { removed: true };
    });
  }
  removeProfile({ id: profileId }) {
    id(profileId);
    return this.mutate(async () => {
      if ([...this.sessions.values()].some(session => session.profileId === profileId)) throw fail('SSH_CONNECTION_IN_USE', '请先结束此境舱的终端会话。');
      const previousRecords = this.profiles.get(profileId) ?? [];
      const next = new Map(this.profiles); next.delete(profileId);
      if (this.profiles.has(profileId)) { await this.persist(next); this.profiles = next; }
      for (const record of previousRecords) { this.clearPassword(record.id); this.#keyIdentities.delete(record.id); }
      for (const [token, selected] of this.pending) if (selected.profileId === profileId) this.pending.delete(token);
      return { removed: true };
    });
  }
  protection(records = [], nodeExecutable = this.nodeExecutable) {
    // A newly launched environment also protects keys selected for other
    // environments, including references outside the host's .ssh directory.
    const privateKeys = [...this.profiles.values()].flat().concat(records, [...this.pending.values()]).map(record => record.keyPath).filter(Boolean);
    const readOnlyPaths = this.platform === 'darwin' ? [...new Set([moduleCodeRoot,
      ...[this.nodeExecutable, nodeExecutable].filter(Boolean).map(filename => runtimeRoot(absolute(filename)))])] : [];
    return { protectedPaths: [...new Set([path.join(this.hostHome, '.ssh'), this.root, this.agentRoot, ...privateKeys])],
      readablePaths: [], readOnlyPaths, runtimeReadOnlyPaths: readOnlyPaths,
      agentSocket: null, allowedAgentSocket: null, agentRoot: this.agentRoot };
  }
  checkLease(lease) {
    this.assertOpen();
    if (lease.revoked || lease.controller.signal.aborted) throw fail('SSH_SESSION_CLOSED', 'SSH 会话已取消。');
  }
  agentActive(lease) {
    return !!lease.child?.pid && !lease.processError && !lease.stopped
      && lease.child.exitCode == null && lease.child.signalCode == null;
  }
  connectionActive(lease, alias) {
    if (lease.revoked || this.closed || lease.controller.signal.aborted || lease.lostRoutes.has(alias)) return false;
    const record = lease.records.find(value => value.alias === alias);
    if (!record || !routeActive(lease.routeContexts.get(alias))) return false;
    if (authType(record) === 'password') {
      const grant = lease.passwordGrants.get(record.id);
      // A replacement grant cannot resurrect a revoked session capability.
      return !!grant && this.passwordGrant(record.id) === grant;
    }
    return this.agentActive(lease);
  }
  publishHostNetworkGrants(lease) {
    if (!lease.onHostNetworkGrantsChanged || !lease.setupSucceeded) return;
    const hosts = [...new Set(lease.records.filter(record => record.route.kind === 'host'
      && !lease.revokedHostNetworkAliases.has(record.alias)
      && this.connectionActive(lease, record.alias)).map(record => record.host))];
    if (same(hosts, lease.hostNetworkGrants)) return;
    lease.onHostNetworkGrantsChanged(hosts);
    lease.hostNetworkGrants = hosts;
  }
  revokeHostNetworkGrants(lease, matches) {
    if (!lease.onHostNetworkGrantsChanged || !lease.setupSucceeded || lease.controller.signal.aborted || this.closed) return;
    const aliases = lease.records.filter(record => record.route.kind === 'host' && matches(record)
      && !lease.revokedHostNetworkAliases.has(record.alias)).map(record => record.alias);
    if (!aliases.length) return;
    for (const alias of aliases) lease.revokedHostNetworkAliases.add(alias);
    this.publishHostNetworkGrants(lease);
    // Revocation is immediate in the bridge. Serialize the CLI's metadata
    // update with the same protected writes used for hot-add and route loss.
    void this.updateSession(lease, async () => {
      const manifest = sessionManifest(lease, lease.records.filter(record => !lease.lostRoutes.has(record.alias)),
        [...lease.lostRoutes.values()].map(lost => lost.record));
      try {
        await this.replacePublicFiles(lease, new Map([[lease.files.manifest, JSON.stringify(manifest)],
          [lease.files.state, this.sessionState(lease, manifest, lease.configuredRecords)]]), new Set());
        lease.manifest = manifest;
      } catch {
        void this.disposeSession(lease).catch(() => {});
      }
    });
  }
  async verifySocket(socket) {
    const info = await checkedPath(socket);
    if (!info.isSocket() || uid() !== undefined && info.uid !== uid() || info.mode & 0o077) throw unsafe();
  }
  async startTransport(lease, records) {
    try {
      lease.directTransport = await this.createDirectTransport({ directory: lease.directory,
        connections: records.map(directTarget), token: lease.directToken, isActive: alias => this.connectionActive(lease, alias),
        openConnection: ({ alias, target: requested, signal }) => {
          const record = lease.records.find(value => value.alias === alias), context = lease.routeContexts.get(alias);
          if (!record || !this.connectionActive(lease, alias) || !same(requested, validateSshTarget(record.host, record.port)))
            throw fail('SSH_ROUTE_UNAVAILABLE', 'SSH 所选网络不可用，未切换其他路线。');
          return openSshRouteSocket({ target: { host: record.host, port: record.port }, routeContext: context, signal });
        } });
    } catch (error) {
      if (typeof error.sshCleanup === 'function') lease.directTransport = { dispose: error.sshCleanup };
      throw error;
    }
    if (lease.directTransport?.socket !== lease.files.transportSocket || lease.directTransport.token !== lease.directToken
      || typeof lease.directTransport.dispose !== 'function') throw unsafe();
    await this.verifySocket(lease.files.transportSocket);
    this.checkLease(lease);
  }
  async startPasswordBroker(lease, passwords) {
    const { files, directory, publicDirectory, nodeExecutable, proxyUrl, runtimeReadOnlyPaths, manifest } = lease;
    try {
      lease.passwordBroker = await this.createPasswordBroker({ directory, publicDirectory, nodeExecutable,
        configPath: files.config, proxyUrl, targetsPath: files.targets, manifest, passwords,
        transportSocket: lease.directTransport.socket, directToken: lease.directTransport.token,
        runtimeReadOnlyPaths, now: this.now, expiresAt: manifest.expiresAt,
        isActive: () => !lease.revoked && !this.closed && !lease.controller.signal.aborted,
        isConnectionActive: alias => this.connectionActive(lease, alias) });
    } catch (error) {
      if (typeof error.sshCleanup === 'function') lease.passwordBroker = { dispose: error.sshCleanup };
      throw error;
    } finally {
      for (const secret of passwords.values()) secret.fill(0);
    }
    if (lease.passwordBroker?.socket !== files.commandSocket || typeof lease.passwordBroker.dispose !== 'function') throw unsafe();
    await this.verifySocket(files.commandSocket);
    this.checkLease(lease);
  }
  async startAgent(lease) {
    this.checkLease(lease);
    const socket = lease.files.socket;
    const child = this.spawn('/usr/bin/ssh-agent', ['-D', '-a', socket, '-P', ''],
      { env: this.nativeEnvironment(lease.publicDirectory), stdio: ['ignore', 'ignore', 'pipe'], windowsHide: true });
    lease.child = child; lease.processError = false; lease.stopped = false;
    child.stderr?.resume();
    const revokeHostNetworkKeys = () => this.revokeHostNetworkGrants(lease, record => authType(record) === 'publickey');
    child.once('error', () => {
      if (lease.child !== child) return;
      lease.processError = true;
      if (!child.pid) lease.stopped = true;
      revokeHostNetworkKeys();
    });
    child.once('exit', () => {
      if (lease.child !== child) return;
      lease.stopped = true;
      revokeHostNetworkKeys();
    });
    const deadline = Date.now() + 3000;
    while (true) {
      this.checkLease(lease);
      if (lease.processError || lease.stopped) throw fail('SSH_AGENT_FAILED', '受保护的 SSH 签名代理无法启动。');
      try { await this.verifySocket(socket); return; }
      catch (error) { if (error.code !== 'ENOENT') throw error; }
      if (Date.now() >= deadline) throw fail('SSH_AGENT_FAILED', '受保护的 SSH 签名代理启动超时。');
      await delay(20);
    }
  }
  async stopAgent(lease) {
    const child = lease.child;
    const stopped = () => lease.stopped || child.exitCode != null || child.signalCode != null;
    const wait = async milliseconds => {
      const deadline = Date.now() + milliseconds;
      while (!stopped() && Date.now() < deadline) await delay(20);
      return stopped();
    };
    if (child && !stopped()) {
      try {
        child.kill('SIGTERM');
        if (!await wait(1500)) { child.kill('SIGKILL'); if (!await wait(1500)) throw new Error(); }
      } catch { throw fail('SSH_CLEANUP_FAILED', 'SSH 签名代理清理尚未确认，请重试结束会话。'); }
    }
    lease.child = null;
  }
  async verifyPrivateKey(lease, record) {
    // Fingerprint listing can prefer a neighbouring .pub file. Derive the
    // public key from the private file with an empty passphrase and no prompt.
    // Keys that cannot be read this way are ineligible for this live extension.
    try {
      const { stdout } = await this.execute('/usr/bin/ssh-keygen', ['-y', '-P', '', '-f', record.keyPath],
        this.nativeOptions(lease.publicDirectory));
      if (publicKey(stdout).fingerprint === record.keyFingerprint) return;
    } catch {}
    throw identityChanged();
  }
  async loadAgentKey(lease, record, group, beforeAdd) {
    await this.revalidate(record); this.checkLease(lease);
    const constraints = group.flatMap(item => ['-h', `${item.user}@${item.alias}`]);
    beforeAdd?.();
    try {
      await this.execute('/usr/bin/ssh-add', ['-q', '-k', '-H', lease.files.knownHosts, ...constraints, record.keyPath],
        this.nativeOptions(lease.publicDirectory, lease.files.socket));
    } catch {
      this.checkLease(lease);
      throw fail('SSH_KEY_LOCKED', '私钥未解锁或无法受约束加载；没有读取钥匙串，也没有改用其他密钥。');
    }
    await this.revalidate(record); this.checkLease(lease);
  }
  async loadAgentGroups(lease, records) {
    const groups = new Map();
    for (const record of records) {
      if (authType(record) !== 'publickey') continue;
      const group = groups.get(record.keyFingerprint) ?? [];
      group.push(record); groups.set(record.keyFingerprint, group);
    }
    for (const group of groups.values()) await this.loadAgentKey(lease, group[0], group);
    await this.verifyAgentKeys(lease, records);
  }
  async verifyAgentKeys(lease, records) {
    const expected = [...new Set(records.filter(record => authType(record) === 'publickey').map(record => record.keyFingerprint))].sort();
    let actual;
    try {
      const value = await this.execute('/usr/bin/ssh-add', ['-L'], this.nativeOptions(lease.publicDirectory, lease.files.socket));
      actual = value.stdout.trim().split('\n').map(line => publicKey(line).fingerprint).sort();
    } catch (error) {
      if (!expected.length && error.code === 1 && error.stdout?.trim() === 'The agent has no identities.') return;
      throw fail('SSH_AGENT_FAILED', '无法核对 SSH 签名代理中的密钥。');
    }
    if (!same(expected, actual)) throw identityChanged();
  }
  sessionState(lease, manifest, configuredRecords) {
    const aliases = manifest.connections.filter(record => record.authType === 'password').map(record => record.alias);
    return JSON.stringify({ manifest, configuredConnections: configuredRecords.map(sessionConnection),
      passwordBroker: aliases.length ? { socket: lease.files.commandSocket, aliases } : null,
      adHocConfigPath: lease.adHocConfigPath,
      childEnvironment: { home: lease.publicDirectory, targetsPath: lease.files.targets,
        ...(manifest.connections.length ? { directSocket: lease.files.transportSocket, directToken: lease.directTransport.token } : {}) } });
  }
  sessionFiles(lease, records, manifest, configuredRecords, publicKeys = lease.files.publicKeys) {
    const { files } = lease;
    const targets = [...new Map(records.map(record => [`${record.host}:${record.port}`, { host: record.host, port: record.port }])).values()];
    return new Map([[files.knownHosts, knownHostsText(records)], [files.targets, JSON.stringify(targets)],
      [files.config, configuration(records, { ...files, publicKeys }, lease.nodeExecutable)],
      [files.manifest, JSON.stringify(manifest)], [files.state, this.sessionState(lease, manifest, configuredRecords)]]);
  }
  async replacePublicFiles(lease, changes, replaced, created = new Set()) {
    const directory = await open(lease.publicDirectory, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
    const verify = async () => {
      if (!sameFile(await checkedDirectory(lease.directory, { privateMode: true }), lease.directoryIdentity)
        || !sameFile(await checkedDirectory(lease.publicDirectory), lease.publicIdentity)) throw unsafe();
    };
    try {
      const info = await directory.stat();
      if (!sameFile(info, lease.publicIdentity) || (info.mode & 0o777) !== 0o500) throw unsafe();
      await verify();
      await directory.chmod(0o700);
      try {
        for (const [filename, content] of changes) {
          const temporary = path.join(lease.publicDirectory, `.${randomUUID()}.tmp`);
          await verify();
          const previous = await checkedPath(filename).catch(error => { if (error.code !== 'ENOENT') throw error; return null; });
          if (created.has(filename) ? previous !== null
            : !previous?.isFile() || previous.nlink !== 1 || previous.uid !== info.uid || (previous.mode & 0o777) !== 0o400) throw unsafe();
          if (content === null) {
            await rm(filename);
            replaced.add(filename);
          } else {
            const handle = await open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o400);
            try {
              try { await handle.writeFile(content); } finally { await handle.close(); }
              await verify();
              await rename(temporary, filename);
              replaced.add(filename);
            } finally { await rm(temporary, { force: true }); }
          }
        }
      } finally { await directory.chmod(0o500); }
      await verify();
    } finally { await directory.close(); }
  }
  updateSession(lease, operation) {
    const task = Promise.resolve(lease.extension).catch(() => {}).then(() => lease.revoked ? 'closed' : operation());
    lease.extension = task;
    const clear = () => { if (lease.extension === task) lease.extension = null; };
    void task.then(clear, clear);
    return task;
  }
  revokeProxy(lease, proxyId) {
    if (lease.revoked) return;
    let changed = false;
    for (const record of lease.records) {
      const { alias } = record, context = lease.routeContexts.get(alias);
      if (context?.route.kind !== 'environment' || context.proxyId !== proxyId || lease.lostRoutes.has(alias)) continue;
      const lost = { record, context, grant: lease.passwordGrants.get(record.id) };
      lease.lostRoutes.set(alias, lost);
      lease.passwordGrants.delete(record.id);
      lease.directTransport.removeConnection(alias);
      lost.stopped = Promise.resolve(lease.passwordBroker?.removeConnection(alias)).then(() => true, () => false);
      changed = true;
    }
    if (!changed) return;
    lease.routeRevision++;
    return this.updateSession(lease, async () => {
      const records = lease.records.filter(record => !lease.lostRoutes.has(record.alias));
      const manifest = sessionManifest(lease, records, [...lease.lostRoutes.values()].map(lost => lost.record));
      const publicKeys = new Map(lease.files.publicKeys);
      const changes = this.sessionFiles(lease, records, manifest, lease.configuredRecords, publicKeys);
      let keysRemoved = false;
      for (const record of lease.records) {
        if (!lease.lostRoutes.has(record.alias) || !publicKeys.has(record.id)) continue;
        changes.set(publicKeys.get(record.id), null);
        publicKeys.delete(record.id);
        keysRemoved = true;
      }
      try {
        await this.replacePublicFiles(lease, changes, new Set());
        if (keysRemoved && this.agentActive(lease)) {
          await this.execute('/usr/bin/ssh-add', ['-D'], this.nativeOptions(lease.publicDirectory, lease.files.socket));
          await this.loadAgentGroups(lease, records.filter(record => !lease.lostRoutes.has(record.alias)));
        }
        lease.records = records; lease.manifest = manifest; lease.files.publicKeys = publicKeys;
      } catch {
        // A failed file update or agent reload leaves the runtime uncertain.
        void this.disposeSession(lease).catch(() => {});
        return 'failed';
      }
    });
  }
  restoreProxy(lease, proxyId) {
    const lostRoutes = [...lease.lostRoutes.values()].filter(lost => lost.context.proxyId === proxyId);
    if (!lostRoutes.length) return;
    return this.updateSession(lease, async () => {
      for (const lost of lostRoutes) {
        if (lease.revoked) break;
        if (lease.lostRoutes.get(lost.record.alias) === lost && typeof lost.context.recover === 'function' && await lost.stopped)
          // The recovered context's own isActive pins proxy, epoch and core;
          // a restarted core legitimately has a new routeIdentity.
          await this.extendSession(lease, lost.record, true, undefined, lost);
      }
    });
  }
  // Called inside save's mutation. Startup registers its snapshot before its
  // first setup await, so either that snapshot or this pass includes the save.
  async extendSessions(profileId, record, liveEligible, routeIdentity) {
    const leases = [...this.sessions.values()].filter(lease => lease.profileId === profileId && !lease.revoked);
    const results = await Promise.all(leases.map(async lease => {
      await lease.setup;
      if (!lease.setupSucceeded || lease.revoked) return 'closed';
      const eligible = liveEligible && (authType(record) !== 'publickey' || inside(lease.protectedSshDirectory, record.keyPath));
      return this.updateSession(lease, () => this.extendSession(lease, record, eligible, routeIdentity));
    }));
    const applied = results.filter(result => result === 'applied').length;
    const failed = results.filter(result => result === 'failed').length;
    if (failed) return liveUpdate('partial', applied, failed, 'SSH_LIVE_UPDATE_FAILED');
    if (applied) return liveUpdate('applied', applied);
    if (results.includes('deferred')) return liveUpdate('deferred', 0, 0, 'SSH_KEY_OUTSIDE_PROTECTED');
    return liveUpdate('none');
  }
  async extendSession(lease, record, eligible, routeIdentity, recovery) {
    const { files } = lease;
    const configured = recovery ? lease.configuredRecords : [...lease.configuredRecords, record];
    const oldFiles = this.sessionFiles(lease, lease.records, lease.manifest, configured);
    try {
      this.checkLease(lease);
      // Refuse the saved target before preparing any grant, even when this
      // lease cannot load the record and must defer it to a new terminal.
      if (!recovery) await this.replacePublicFiles(lease, new Map([[files.state, oldFiles.get(files.state)]]), new Set());
      lease.configuredRecords = configured;
    } catch {
      if (!lease.revoked) void this.disposeSession(lease).catch(() => {});
      return 'failed';
    }
    if (!eligible) return 'deferred';

    const key = authType(record) === 'publickey';
    const records = [...lease.records, record], manifest = sessionManifest(lease, records,
      [...lease.lostRoutes.values()].filter(lost => lost !== recovery).map(lost => lost.record));
    const routeRevision = lease.routeRevision;
    const publicKeys = new Map(files.publicKeys);
    const replaced = new Set(), newFiles = new Set(), revoke = [];
    const previousTransport = lease.directTransport, previousBroker = lease.passwordBroker, previousAgent = lease.child;
    let context, secret, grant, keyTouched = false;
    const check = () => {
      this.checkLease(lease);
      if (lease.routeRevision !== routeRevision || !routeActive(context) || routeIdentity !== undefined && routeIdentity !== context.routeIdentity)
        throw fail('SSH_ROUTE_CHANGED', 'SSH 所选网络已改变，请重新读取指纹并确认。');
    };
    try {
      context = recovery ? await recovery.context.recover(lease.controller.signal)
        : await this.routeContext(lease.profileId, record.route, lease.sessionId, lease.controller.signal);
      check(); await this.revalidate(record, { trust: true }); check();
      describeSshSession(manifest, this.now());
      if (key) { await this.verifyPrivateKey(lease, record); check(); }
      if (!lease.directTransport) await this.startTransport(lease, []);
      check();
      const nextFiles = new Map();
      if (key) {
        const publicKeyPath = path.join(lease.publicDirectory, `${record.id}.pub`);
        publicKeys.set(record.id, publicKeyPath); newFiles.add(publicKeyPath);
        nextFiles.set(publicKeyPath, `${record.publicKey}\n`);
      } else {
        grant = this.passwordGrant(record.id);
        if (!grant || recovery && grant !== recovery.grant) throw fail('SSH_SESSION_CLOSED', 'SSH 会话已取消。');
        secret = Buffer.from(grant.secret);
        if (!lease.passwordBroker) await this.startPasswordBroker(lease, new Map());
      }
      check();
      const publishedFiles = this.sessionFiles(lease, records, manifest, configured, publicKeys);
      // Keep the recovery refusal visible while the native signing grant is staged.
      const discovery = new Map();
      for (const [filename, content] of publishedFiles) {
        (recovery && key && [files.manifest, files.state].includes(filename) ? discovery : nextFiles).set(filename, content);
      }
      await this.replacePublicFiles(lease, nextFiles, replaced, newFiles);
      check();
      revoke.push(lease.directTransport.addConnection(directTarget(record)));
      if (lease.passwordBroker) revoke.push(lease.passwordBroker.addConnection(manifest.connections.at(-1), secret));
      if (key) {
        if (!lease.child) await this.startAgent(lease);
        // OpenSSH replaces this key's constraints. Include all committed
        // destinations and wait until the files and registrations are ready.
        const group = records.filter(item => item.keyFingerprint === record.keyFingerprint);
        await this.loadAgentKey(lease, record, group, () => {
          check();
          if (!this.agentActive(lease)) throw fail('SSH_AGENT_FAILED', '受保护的 SSH 签名代理无法启动。');
          keyTouched = true;
        });
        await this.verifyAgentKeys(lease, records);
      }
      check();
      if (discovery.size) {
        await this.replacePublicFiles(lease, discovery, replaced);
        check();
      }
      if (key ? !this.agentActive(lease) : this.passwordGrant(record.id) !== grant) throw fail('SSH_SESSION_CLOSED', 'SSH 会话已取消。');
      // Publish the routing authority together. Until this point, both
      // listeners reject the new alias even if a shim reads the new files.
      lease.routeContexts.set(record.alias, context);
      if (grant) lease.passwordGrants.set(record.id, grant);
      if (key) files.publicKeys = publicKeys;
      lease.manifest = manifest; lease.records = records;
      this.publishHostNetworkGrants(lease);
      if (recovery) {
        lease.lostRoutes.delete(record.alias);
        await this.releaseRoute(recovery.context).catch(() => {});
      }
      return 'applied';
    } catch {
      if (key && lease.child && (keyTouched || !previousAgent)) {
        try {
          if (keyTouched && !lease.controller.signal.aborted) {
            await this.execute('/usr/bin/ssh-add', ['-D'], this.nativeOptions(lease.publicDirectory, files.socket));
            await this.loadAgentGroups(lease, lease.records.filter(record => !lease.lostRoutes.has(record.alias)));
          }
          if (!previousAgent || lease.controller.signal.aborted) await this.stopAgent(lease);
        } catch {
          lease.processError = true;
          this.revokeHostNetworkGrants(lease, record => authType(record) === 'publickey');
          await this.stopAgent(lease).catch(() => {});
        }
      }
      for (const remove of revoke.reverse()) remove();
      if (!lease.revoked && replaced.size) {
        for (const filename of newFiles) oldFiles.set(filename, null);
        const restore = new Map();
        if (replaced.has(files.state)) restore.set(files.state, oldFiles.get(files.state));
        for (const filename of replaced) if (filename !== files.state) restore.set(filename, oldFiles.get(filename));
        try {
          await this.replacePublicFiles(lease, restore, new Set());
        } catch {
          // A partially restored runtime cannot keep advertising SSH.
          void this.disposeSession(lease).catch(() => {});
        }
      }
      for (const [property, previous] of [['passwordBroker', previousBroker], ['directTransport', previousTransport]]) {
        if (!previous && lease[property]) {
          try { await lease[property].dispose(); lease[property] = null; } catch {}
        }
      }
      if (context) await this.releaseRoute(context).catch(() => {});
      return 'failed';
    } finally { secret?.fill(0); }
  }
  async createSession({ profileId, sessionId, directories, proxyUrl, nodeExecutable = this.nodeExecutable, signal, onHostNetworkGrantsChanged } = {}) {
    id(profileId); id(sessionId); await this.ready; await this.queue; this.assertOpen();
    this.restorePasswords(profileId);
    const allRecords = structuredClone(this.profiles.get(profileId) ?? []), base = this.protection(allRecords, nodeExecutable);
    // Unsupported platforms remain unaffected. Supported fenced sessions always
    // receive discovery/refusal shims, including when no connection was saved.
    if (!this.supported && !allRecords.length) return { ...base, environment: {}, binDirectory: null, dispose: async () => {} };
    this.assertSupported();
    if (this.sessions.has(sessionId)) throw fail('SSH_SESSION_EXISTS', 'SSH 终端会话标识已被使用。');
    try { validateSshProxyUrl(proxyUrl); } catch { throw fail('SSH_PROXY_REQUIRED', 'SSH 需要此会话的已认证境舱代理通道。'); }
    nodeExecutable = absolute(nodeExecutable);
    const environmentHome = directories?.home == null ? null : absolute(directories.home);
    const grants = new Map(allRecords.filter(record => authType(record) === 'password')
      .map(record => [record.id, this.passwordGrant(record.id)]).filter(([, grant]) => grant));
    const candidates = allRecords.filter(record => authType(record) === 'publickey' || grants.has(record.id));
    const records = [], passwords = new Map(), controller = new AbortController();
    const abort = () => controller.abort();
    signal?.addEventListener('abort', abort, { once: true });
    if (signal?.aborted) abort();
    let settleSetup;
    const lease = { profileId, sessionId, records, configuredRecords: allRecords, nodeExecutable, proxyUrl,
      runtimeReadOnlyPaths: base.readOnlyPaths, passwordGrants: new Map(), directToken: randomBytes(32).toString('hex'),
      revoked: false, child: null, directory: null, directoryIdentity: null, publicDirectory: null, publicIdentity: null,
      binIdentity: null, processError: false, stopped: false, cleanup: null, passwordBroker: null, directTransport: null,
      routeContexts: new Map(), lostRoutes: new Map(), routeRevision: 0, controller, detachSignal: () => signal?.removeEventListener('abort', abort),
      onHostNetworkGrantsChanged, hostNetworkGrants: [], revokedHostNetworkAliases: new Set(),
      setup: new Promise(resolve => { settleSetup = resolve; }) };
    controller.signal.addEventListener('abort', () => {
      // An in-flight native command or runtime write must not delay signing
      // and proxy access revocation. Cleanup still confirms process exit.
      this.publishHostNetworkGrants(lease);
      try { lease.child?.kill('SIGTERM'); } catch {}
    }, { once: true });
    const check = () => this.checkLease(lease);
    const dispose = () => this.disposeSession(lease);
    this.sessions.set(sessionId, lease);
    let result, failure;
    try {
      const nodeInfo = await checkedPath(nodeExecutable);
      if (!nodeInfo.isFile() || !(nodeInfo.mode & 0o111)) throw unsafe();
      lease.protectedSshDirectory = await this.hostSshDirectory();
      if (!base.protectedPaths.includes(lease.protectedSshDirectory)) base.protectedPaths.push(lease.protectedSshDirectory);
      for (const record of candidates) {
        check();
        let context;
        try { context = await this.routeContext(profileId, normalizeSshRoute(record.route, { legacy: true }), sessionId, controller.signal); }
        catch (error) {
          // An unavailable saved route stays in configuredConnections below,
          // so the shim refuses it rather than treating it as an unknown host.
          check();
          if (['SSH_ROUTE_UNAVAILABLE', 'SSH_ROUTE_UNCONFIGURED', 'SSH_ROUTE_CHANGED'].includes(error.code)
            || sanitizeSshDiagnostic(error?.sshDiagnostic)?.stage === 'route') continue;
          throw error;
        }
        lease.routeContexts.set(record.alias, context); check(); records.push(record);
      }
      const keyRecords = records.filter(record => authType(record) === 'publickey');
      lease.manifest = sessionManifest(lease, records);
      describeSshSession(lease.manifest, this.now());
      for (const record of records) {
        const baseline = this.#keyIdentities.get(record.id);
        if (baseline) record.keyStat = { ...baseline };
        const current = await this.revalidate(record, { trust: true, persisted: !baseline }); check();
        if (current) {
          // Only the first restoration may disregard the saved device number.
          // Bind the full identity after trust succeeds, including when another
          // session completed restoration while this one was awaiting I/O.
          const established = this.#keyIdentities.get(record.id);
          if (established && !same(established, current.keyStat)) throw identityChanged();
          this.#keyIdentities.set(record.id, { ...current.keyStat });
          record.keyStat = { ...current.keyStat };
        }
      }
      // The stable parent is short enough for macOS Unix-domain socket paths.
      const parent = path.dirname(this.agentRoot);
      const parentInfo = await checkedPath(parent);
      if (!parentInfo.isDirectory()) throw unsafe();
      try { await mkdir(this.agentRoot, { mode: 0o700 }); } catch (error) { if (error.code !== 'EEXIST') throw error; }
      await checkedDirectory(this.agentRoot, { privateMode: true }); check();
      lease.directory = await privateDirectory(this.agentRoot, randomUUID().replaceAll('-', ''));
      lease.directoryIdentity = keyIdentity(await lstat(lease.directory));
      lease.publicDirectory = await privateDirectory(lease.directory, 'public');
      lease.publicIdentity = keyIdentity(await lstat(lease.publicDirectory));
      const binDirectory = await privateDirectory(lease.publicDirectory, 'bin');
      lease.binIdentity = keyIdentity(await lstat(binDirectory));
      const files = lease.files = { socket: path.join(lease.directory, 'agent.sock'),
        commandSocket: path.join(lease.directory, 'command.sock'), transportSocket: path.join(lease.directory, 'transport.sock'),
        knownHosts: path.join(lease.publicDirectory, 'known_hosts'), config: path.join(lease.publicDirectory, 'config'),
        targets: path.join(lease.publicDirectory, 'targets.json'), direct: path.join(lease.publicDirectory, 'terminal-ssh-direct.mjs'),
        adHocConfig: path.join(lease.publicDirectory, 'environment-ssh-config'), manifest: path.join(lease.publicDirectory, 'connections.json'),
        state: path.join(lease.publicDirectory, 'state.json'), proxy: path.join(lease.publicDirectory, 'terminal-ssh-proxy.mjs'),
        launcher: path.join(lease.publicDirectory, 'launch.mjs'), publicKeys: new Map() };
      const allowedSockets = [files.socket, files.commandSocket, files.transportSocket];
      if (allowedSockets.some(socket => Buffer.byteLength(socket) > 100)) throw unsafe();
      for (const record of keyRecords) {
        const file = path.join(lease.publicDirectory, `${record.id}.pub`); files.publicKeys.set(record.id, file);
        await writeFile(file, `${record.publicKey}\n`, { mode: 0o400, flag: 'wx' }); check();
      }
      for (const name of ['terminal-ssh-proxy.mjs', 'terminal-ssh-direct.mjs', 'terminal-ssh-command.mjs',
        'terminal-ssh-route.mjs', 'terminal-ssh-client.mjs', 'terminal-ssh-errors.mjs']) {
        await writeFile(path.join(lease.publicDirectory, name), await readFile(new URL(name, import.meta.url)), { mode: 0o400, flag: 'wx' });
      }
      const adHoc = await adHocTrustFile(directories, environmentHome); check();
      lease.adHocConfigPath = adHoc ? files.adHocConfig : null;
      if (lease.adHocConfigPath) await writeFile(lease.adHocConfigPath,
        adHocConfiguration(files, nodeExecutable, adHoc.knownHosts, environmentHome, adHoc.includeEnvironmentConfig), { mode: 0o400, flag: 'wx' });
      if (records.length) await this.startTransport(lease, records);
      for (const [filename, content] of this.sessionFiles(lease, records, lease.manifest, allRecords)) {
        await writeFile(filename, content, { mode: 0o400, flag: 'wx' }); check();
      }
      for (const record of records.filter(record => authType(record) === 'password')) {
        const grant = grants.get(record.id);
        lease.passwordGrants.set(record.id, grant);
        passwords.set(record.alias, Buffer.from(grant.secret));
      }
      if (passwords.size) await this.startPasswordBroker(lease, passwords);
      await writeFile(files.launcher, launchScript(files.state), { mode: 0o400, flag: 'wx' });
      for (const name of ['ssh', 'envara-ssh']) await writeFile(path.join(binDirectory, name), `#!/bin/sh\nexec ${shellQuote(nodeExecutable)} ${shellQuote(files.launcher)} ${shellQuote(name)} "$@"\n`, { mode: 0o500, flag: 'wx' });
      for (const name of ['scp', 'sftp']) await writeFile(path.join(binDirectory, name), transportShim(name, binDirectory), { mode: 0o500, flag: 'wx' });
      check();
      if (keyRecords.length) {
        await this.startAgent(lease);
        await this.loadAgentGroups(lease, keyRecords);
      }
      await chmod(binDirectory, 0o500); await chmod(lease.publicDirectory, 0o500);
      check();
      result = { ...base, environment: { ENVARA_SSH_CONFIG: files.config, ENVARA_SSH_CONNECTIONS: files.manifest,
        ...(keyRecords.length ? { SSH_AUTH_SOCK: files.socket } : {}), ENVARA_SSH_PROXY_URL: proxyUrl, ENVARA_SSH_TARGETS: files.targets,
        ENVARA_SSH_DIRECT_SOCKET: files.transportSocket, ENVARA_SSH_DIRECT_TOKEN: lease.directToken },
        binDirectory, readablePaths: [lease.publicDirectory], readOnlyPaths: [...new Set([lease.publicDirectory, ...base.readOnlyPaths])],
        agentSocket: files.socket, allowedAgentSocket: files.socket, allowedSockets, dispose,
        revokeProxy: proxyId => this.revokeProxy(lease, proxyId),
        restoreProxy: proxyId => this.restoreProxy(lease, proxyId),
        describe: () => {
          const records = lease.records.filter(record => !lease.lostRoutes.has(record.alias));
          const manifest = sessionManifest(lease, records, [...lease.lostRoutes.values()].map(lost => lost.record));
          return describeSshSession(manifest, this.now(), { closed: lease.revoked || this.closed,
            unavailableAliases: records.filter(record => !this.connectionActive(lease, record.alias)).map(record => record.alias) });
        } };
      lease.setupSucceeded = true;
      this.publishHostNetworkGrants(lease);
    } catch (error) {
      failure = error.code?.startsWith('SSH_') ? error : fail('SSH_AGENT_FAILED', '受保护的 SSH 通道未能创建。');
    } finally {
      for (const secret of passwords.values()) secret.fill(0);
      settleSetup();
    }
    if (failure) {
      try { await dispose(); }
      catch { failure.sshCleanup = dispose; failure.sshCleanupError = 'SSH_CLEANUP_FAILED'; }
      throw failure;
    }
    return result;
  }
  disposeSession(lease) {
    lease.revoked = true;
    lease.controller?.abort();
    if (lease.cleanup) return lease.cleanup;
    lease.cleanup = (async () => {
      await lease.setup;
      await lease.extension?.catch(() => {});
      let failure;
      if (lease.setupSucceeded && !lease.closedStateWritten) {
        const manifest = { ...sessionManifest(lease, []), closed: true };
        const { files } = lease;
        try {
          await this.replacePublicFiles(lease, new Map([[files.state, this.sessionState(lease, manifest, lease.configuredRecords)],
            [files.manifest, JSON.stringify(manifest)]]), new Set());
          lease.closedStateWritten = true;
        } catch { /* Continue removing the runtime and its capabilities. */ }
      }
      if (lease.directTransport) {
        try { await lease.directTransport.dispose(); lease.directTransport = null; }
        catch { failure = fail('SSH_CLEANUP_FAILED', 'SSH 直连通道清理尚未确认，请重试结束会话。'); }
      }
      if (lease.passwordBroker) {
        try { await lease.passwordBroker.dispose(); lease.passwordBroker = null; }
        catch { failure = fail('SSH_CLEANUP_FAILED', 'SSH 临时资料清理尚未确认，请重试结束会话。'); }
      }
      try { await this.stopAgent(lease); } catch (error) { failure = error; }
      if (!failure && lease.directory) {
        try {
          const info = await checkedPath(lease.directory);
          if (!info.isDirectory() || info.dev !== lease.directoryIdentity?.dev || info.ino !== lease.directoryIdentity?.ino || uid() !== undefined && info.uid !== uid()) throw unsafe();
          if (lease.publicDirectory) {
            const publicInfo = await checkedDirectory(lease.publicDirectory);
            if (publicInfo.dev !== lease.publicIdentity?.dev || publicInfo.ino !== lease.publicIdentity?.ino) throw unsafe();
            await chmod(lease.publicDirectory, 0o700);
            try {
              const bin = path.join(lease.publicDirectory, 'bin'), binInfo = await checkedDirectory(bin);
              if (binInfo.dev !== lease.binIdentity?.dev || binInfo.ino !== lease.binIdentity?.ino) throw unsafe();
              await chmod(bin, 0o700);
            } catch (error) { if (error.code !== 'ENOENT') throw error; }
          }
          await rm(lease.directory, { recursive: true });
        } catch (error) { if (error.code !== 'ENOENT') failure = fail('SSH_CLEANUP_FAILED', 'SSH 临时资料清理尚未确认，请重试结束会话。'); }
      }
      // The route dependency remains live until every owned transport and
      // native process has been confirmed closed. A failed disposal is retried.
      if (!failure) for (const [alias, context] of lease.routeContexts ?? []) {
        try { await this.releaseRoute(context); lease.routeContexts.delete(alias); }
        catch (error) { failure = error; }
      }
      if (failure) throw failure;
      lease.detachSignal?.();
      this.sessions.delete(lease.sessionId);
    })();
    void lease.cleanup.catch(() => { lease.cleanup = null; });
    return lease.cleanup;
  }
  async close() {
    this.closed = true; this.pending.clear(); this.#keyIdentities.clear();
    for (const operation of this.preparations) operation.controller.abort();
    for (const selectedId of this.#passwordGrants.keys()) this.clearPassword(selectedId);
    const preparations = [...this.preparations].map(async operation => { await operation.finished; await this.releasePreparation(operation); });
    const results = await Promise.allSettled([...preparations, ...[...this.sessions.values()].map(session => this.disposeSession(session))]);
    const retained = await Promise.allSettled([...this.retainedRoutes].map(context => this.releaseRoute(context)));
    const first = [...results, ...retained].find(result => result.status === 'rejected');
    if (first) throw first.reason;
  }
}
