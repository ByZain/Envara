// Shared by the main-process discovery tool and the protected terminal shim.
// The SSH command helpers are copied into each owned, read-only runtime.
// Keep their dependencies limited to those helpers and Node builtins.
import { spawn as spawnChild } from 'node:child_process';
import { constants } from 'node:fs';
import { lstat, open } from 'node:fs/promises';
import path from 'node:path';
import { sameSshTarget, validateSshProxyUrl, validateSshTarget } from './terminal-ssh-proxy.mjs';
import { runPasswordSshClient } from './terminal-ssh-client.mjs';
import { normalizeSshRoute, sameSshRoute } from './terminal-ssh-route.mjs';
import { sshCommandMessages } from './terminal-ssh-errors.mjs';

export const SSH_SESSION_SCHEMA = 'envara.ssh-session';
export const SSH_SESSION_VERSION = 2;
export const SSH_HOST_NETWORK_ACCESS = 'all-ports-via-proxy';
const MAX_CONNECTION_BYTES = 1024 * 1024;
const MAX_LAUNCH_STATE_BYTES = 4 * MAX_CONNECTION_BYTES;
const USER = /^[A-Za-z_][A-Za-z0-9_.-]{0,63}$/;
const ALIAS = /^envara-[a-f0-9]{12}$/;
const MESSAGES = Object.freeze({
  ...sshCommandMessages,
  SSH_SESSION_INVALID: 'The protected SSH session is unavailable. Start a new terminal session.',
  SSH_CONNECTIONS_EMPTY: 'No saved SSH connections are loaded in this terminal. Open Terminal > SSH connections to save a connection or unlock a password for a new terminal session.',
  SSH_SAVED_CONNECTION_UNAVAILABLE: 'This saved SSH connection is unavailable in this terminal. Unlock or load it in Terminal > SSH connections, then start a new terminal session.',
  SSH_CLIENT_UNAVAILABLE: 'The protected SSH client could not start. Start a new terminal session.',
});
const failure = code => Object.assign(new Error(MESSAGES[code] ?? MESSAGES.SSH_SESSION_INVALID), { code });
const rejectedOptionSuffix = option => typeof option === 'string' && /^-(?:[A-Za-z]|o [A-Za-z]{1,40})$/.test(option)
  ? ` Rejected option ${option}.` : '';

function unsupportedOption(argument, next) {
  const error = failure('SSH_OPTIONS_UNSUPPORTED');
  const option = argument === '-o' ? next : argument.startsWith('-o') ? argument.slice(2) : undefined;
  const key = /^([A-Za-z]{1,40})(?=[= \t]|$)/.exec(option ?? '')?.[1];
  error.rejectedOption = key ? `-o ${key}` : argument.length === 2 ? argument : undefined;
  error.message += rejectedOptionSuffix(error.rejectedOption);
  return error;
}

const usage = () => ({
  list: 'envara-ssh list [--json]',
  alias: 'ssh [-T|-t] [-v|-vv|-vvv] SAVED_ALIAS [COMMAND ...]',
  target: 'ssh [-p PORT] [-l USER] USER@HOST [COMMAND ...]',
  options: 'Connection options may also follow the destination until the first command argument. Use -- to end connection options explicitly. Later command arguments are preserved unchanged.',
  setup: 'Open Terminal > SSH connections to save or unlock a connection. A connection that cannot be loaded live requires a new terminal session. Saved connections use their selected network route. Other explicit USER@HOST destinations use the current terminal environment proxy. A failed saved route never switches to another network.',
  hostNetwork: 'A connection with hostNetworkAccess set to all-ports-via-proxy allows proxy-aware TCP traffic to its saved host over the host network on any port. Raw off-loopback traffic from tools such as ping and nc remains blocked by the network fence.',
});

const absolutePath = value => typeof value === 'string' && path.isAbsolute(value) && path.normalize(value) === value
  && value.length <= 4096 && !/[\x00-\x1f\x7f]/.test(value);

/** Native SSH receives only the owned runtime and explicitly issued session
 * capabilities. Never forward a caller's account, host identity or locale. */
export function createSshChildEnvironment({ home, proxyUrl, targetsPath, directSocket, directToken,
  askpassPath, askpassSocket, askpassToken } = {}) {
  if (!absolutePath(home)) throw failure('SSH_SESSION_INVALID');
  const environment = { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', HOME: home, LANG: 'C', LC_ALL: 'C', TERM: 'xterm-256color',
    SSH_ASKPASS_REQUIRE: 'never', SSH_ASKPASS: '/usr/bin/false' };
  if (proxyUrl !== undefined) {
    try { validateSshProxyUrl(proxyUrl); } catch { throw failure('SSH_SESSION_INVALID'); }
    environment.ENVARA_SSH_PROXY_URL = proxyUrl;
  }
  if (targetsPath !== undefined) {
    if (!absolutePath(targetsPath)) throw failure('SSH_SESSION_INVALID');
    environment.ENVARA_SSH_TARGETS = targetsPath;
  }
  const socket = value => absolutePath(value) && Buffer.byteLength(value) <= 100;
  const token = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
  if (directSocket !== undefined || directToken !== undefined) {
    if (!socket(directSocket) || !token(directToken)) throw failure('SSH_SESSION_INVALID');
    environment.ENVARA_SSH_DIRECT_SOCKET = directSocket;
    environment.ENVARA_SSH_DIRECT_TOKEN = directToken;
  }
  if (askpassPath !== undefined || askpassSocket !== undefined || askpassToken !== undefined) {
    if (!absolutePath(askpassPath) || !socket(askpassSocket) || !token(askpassToken)) throw failure('SSH_SESSION_INVALID');
    environment.SSH_ASKPASS_REQUIRE = 'force'; environment.SSH_ASKPASS = askpassPath;
    environment.ENVARA_SSH_ASKPASS_SOCKET = askpassSocket; environment.ENVARA_SSH_ASKPASS_TOKEN = askpassToken;
  }
  return environment;
}

function publicConnections(value) {
  if (!Array.isArray(value)) throw failure('SSH_SESSION_INVALID');
  const aliases = new Set(), ids = new Set(), connections = [];
  let bytes = 2;
  for (const record of value) {
    if (!record || typeof record !== 'object' || Array.isArray(record)
      || typeof record.id !== 'string' || !/^[A-Za-z0-9_-]{1,96}$/.test(record.id)
      || typeof record.name !== 'string' || !record.name.trim() || record.name.length > 80 || /[\x00-\x1f\x7f]/.test(record.name)
      || typeof record.alias !== 'string' || !ALIAS.test(record.alias)
      || typeof record.user !== 'string' || !USER.test(record.user) || !Number.isInteger(record.port)
      || ids.has(record.id) || aliases.has(record.alias)) throw failure('SSH_SESSION_INVALID');
    let target, route;
    try { target = validateSshTarget(record.host, record.port); route = normalizeSshRoute(record.route, { legacy: true }); } catch { throw failure('SSH_SESSION_INVALID'); }
    ids.add(record.id); aliases.add(record.alias);
    // Explicit projection: callers may hold private metadata, but discovery
    // never forwards paths, credentials, arbitrary usage strings or key bytes.
    const connection = { id: record.id, name: record.name, alias: record.alias, ...target, user: record.user,
      ...(Object.hasOwn(record, 'route') ? { route } : {}) };
    bytes += Buffer.byteLength(JSON.stringify(connection)) + 1;
    if (bytes > MAX_CONNECTION_BYTES) throw failure('SSH_SESSION_INVALID');
    connections.push(connection);
  }
  return connections;
}

/** Describe the session's committed manifest, never the global connection store.
 * The caller supplies lifecycle observations; ready is not reachability proof. */
export function describeSshSession(manifest, now = Date.now(), { closed = false, unavailable = false, unavailableAliases = [] } = {}) {
  if (!manifest || typeof manifest !== 'object' || Array.isArray(manifest)
    || manifest.schema !== SSH_SESSION_SCHEMA || ![1, SSH_SESSION_VERSION].includes(manifest.version)
    || !Number.isFinite(now) || typeof closed !== 'boolean' || typeof unavailable !== 'boolean') throw failure('SSH_SESSION_INVALID');
  const records = publicConnections(manifest.connections);
  const routeLost = Object.hasOwn(manifest, 'unavailableConnections') ? manifest.unavailableConnections : [];
  const lostRecords = publicConnections(routeLost);
  if (Object.hasOwn(manifest, 'closed') && (manifest.closed !== true || records.length || lostRecords.length)
      || manifest.version === 1 && (Object.hasOwn(manifest, 'closed') || lostRecords.length)
      || routeLost.some(record => record.reason !== 'route-lost' || record.route?.kind !== 'environment'
        || !['password', 'publickey'].includes(record.authType) || record.expiresAt !== null)
      || lostRecords.some(lost => records.some(record => record.alias === lost.alias || record.id === lost.id))) {
    throw failure('SSH_SESSION_INVALID');
  }
  if (!Array.isArray(unavailableAliases) || unavailableAliases.length > records.length || new Set(unavailableAliases).size !== unavailableAliases.length
    || Array.from(unavailableAliases).some(alias => typeof alias !== 'string' || !ALIAS.test(alias) || !records.some(record => record.alias === alias))) {
    throw failure('SSH_SESSION_INVALID');
  }
  const expiresAt = manifest.expiresAt;
  const deadline = value => Number.isSafeInteger(value) && value > 0;
  let connections;
  const states = records.map((record, index) => {
    const source = manifest.connections[index];
    const recordExpiry = manifest.version === 1 ? expiresAt : source.expiresAt;
    if (manifest.version === SSH_SESSION_VERSION && (!['password', 'publickey'].includes(source.authType)
      || !deadline(recordExpiry) && recordExpiry !== null)) throw failure('SSH_SESSION_INVALID');
    return unavailableAliases.includes(record.alias) ? 'unavailable'
      : recordExpiry !== null && now >= recordExpiry ? 'expired' : 'ready';
  });
  if (manifest.version === 1) {
    if (records.length ? !deadline(expiresAt) : expiresAt !== null) throw failure('SSH_SESSION_INVALID');
    connections = records;
  } else {
    const aggregate = records.length && !manifest.connections.some(record => record.expiresAt === null)
      ? Math.max(...manifest.connections.map(record => record.expiresAt)) : null;
    if (expiresAt !== aggregate) throw failure('SSH_SESSION_INVALID');
    connections = records.map((record, index) => ({ ...record, authType: manifest.connections[index].authType,
      expiresAt: manifest.connections[index].expiresAt, status: states[index], available: states[index] === 'ready',
      ...(states[index] === 'ready' && record.route?.kind === 'host'
        && manifest.connections[index].hostNetworkAccess === SSH_HOST_NETWORK_ACCESS ? { hostNetworkAccess: SSH_HOST_NETWORK_ACCESS } : {}) }));
    connections.push(...lostRecords.map((record, index) => ({ ...record, authType: routeLost[index].authType,
      expiresAt: null, status: 'unavailable', available: false, reason: 'route-lost' })));
  }
  const status = closed || manifest.closed === true ? 'closed' : unavailable ? 'unavailable'
    : states.includes('ready') ? 'ready' : states.includes('unavailable') || lostRecords.length ? 'unavailable'
      : records.length ? 'expired' : 'empty';
  const concealed = status === 'closed' || unavailable || status === 'unavailable' && !lostRecords.length;
  return { schema: SSH_SESSION_SCHEMA, version: manifest.version, status, available: status === 'ready',
    expiresAt: concealed ? null : expiresAt, connections: concealed ? [] : connections, usage: usage() };
}

function checkedArguments(argv, entry) {
  if (!['ssh', 'envara-ssh'].includes(entry) || !Array.isArray(argv) || argv.length > 512
    || argv.some(value => typeof value !== 'string' || value.includes('\0'))
    || argv.reduce((total, value) => total + Buffer.byteLength(value), 0) > 64 * 1024) throw failure('SSH_ARGUMENT_INVALID');
}

function discoveryInvocation(argv, entry) {
  checkedArguments(argv, entry);
  if (argv.length === 1 && ['help', '--help', '-h'].includes(argv[0]) || !argv.length && entry === 'envara-ssh') return { kind: 'help' };
  if (entry === 'envara-ssh' && argv[0] === 'list') {
    if (argv.length !== 1 && (argv.length !== 2 || argv[1] !== '--json')) throw failure('SSH_ARGUMENT_INVALID');
    return { kind: 'list', json: argv.length === 2 };
  }
  return null;
}

/** No caller-supplied option reaches native SSH except the small flags below.
 * Once a remote command begins, its remaining arguments are opaque data. */
export function parseSshInvocation(argv, { connections = [], entry = 'ssh', allowAdHoc = false } = {}) {
  if (typeof allowAdHoc !== 'boolean') throw failure('SSH_SESSION_INVALID');
  const discovery = discoveryInvocation(argv, entry);
  if (discovery) return discovery;
  const records = publicConnections(connections);
  if (!records.length && !allowAdHoc) throw failure('SSH_CONNECTIONS_EMPTY');
  let targetToken = null, selectedPort = null, selectedUser = null, terminalFlag = null;
  let index = 0, command = [];
  const flags = [];
  while (index < argv.length) {
    const argument = argv[index++];
    if (argument === '--') {
      if (targetToken === null) targetToken = argv[index++] ?? null;
      command = argv.slice(index);
      break;
    }
    if (argument.startsWith('-')) {
      if (argument === '-T' || argument === '-t') {
        if (terminalFlag && terminalFlag !== argument) throw failure('SSH_ARGUMENT_INVALID');
        terminalFlag = argument; flags.push(argument); continue;
      }
      if (['-v', '-vv', '-vvv'].includes(argument)) { flags.push(argument); continue; }
      if (argument === '-p' || argument.startsWith('-p')) {
        if (selectedPort !== null) throw failure('SSH_ARGUMENT_INVALID');
        const value = argument === '-p' ? argv[index++] : argument.slice(2);
        if (typeof value !== 'string' || !/^\d{1,5}$/.test(value) || Number(value) < 1 || Number(value) > 65535) throw failure('SSH_ARGUMENT_INVALID');
        selectedPort = Number(value); continue;
      }
      if (argument === '-l' || argument.startsWith('-l')) {
        if (selectedUser !== null) throw failure('SSH_ARGUMENT_INVALID');
        const value = argument === '-l' ? argv[index++] : argument.slice(2);
        if (typeof value !== 'string' || !USER.test(value)) throw failure('SSH_ARGUMENT_INVALID');
        selectedUser = value; continue;
      }
      throw unsupportedOption(argument, argv[index]);
    }
    if (targetToken === null) { targetToken = argument; continue; }
    command = argv.slice(index - 1);
    break;
  }
  if (!targetToken || targetToken.startsWith('-')) throw failure('SSH_ARGUMENT_INVALID');
  let selected = records.find(record => record.alias === targetToken);
  if (selected) {
    if (selectedPort !== null && selectedPort !== selected.port || selectedUser !== null && selectedUser !== selected.user) throw failure('SSH_TARGET_NOT_AUTHORIZED');
  } else {
    if (ALIAS.test(targetToken)) throw failure('SSH_TARGET_NOT_AUTHORIZED');
    const parts = targetToken.split('@');
    if (parts.length > 2) throw failure('SSH_ARGUMENT_INVALID');
    const user = parts.length === 2 ? parts[0] : selectedUser;
    const host = parts.at(-1);
    if (typeof user !== 'string' || !USER.test(user) || selectedUser !== null && selectedUser !== user) throw failure('SSH_ARGUMENT_INVALID');
    let target;
    try { target = validateSshTarget(host, selectedPort ?? 22); } catch { throw failure('SSH_ARGUMENT_INVALID'); }
    if (ALIAS.test(target.host)) throw failure('SSH_TARGET_NOT_AUTHORIZED');
    const matches = records.filter(record => sameSshTarget(record, target) && record.user === user);
    if (!matches.length) {
      if (!allowAdHoc || records.some(record => sameSshTarget(record, target))) throw failure('SSH_TARGET_NOT_AUTHORIZED');
      return { kind: 'connect', alias: null, target: { ...target, user }, flags, command };
    }
    if (matches.length > 1) throw failure('SSH_TARGET_AMBIGUOUS');
    [selected] = matches;
  }
  return { kind: 'connect', alias: selected.alias, flags, command };
}

function describeText(description) {
  const lines = ['Envara SSH connections loaded in this terminal:'];
  if (description.status === 'empty') lines.push(MESSAGES.SSH_CONNECTIONS_EMPTY);
  else if (description.status === 'expired') lines.push(MESSAGES.SSH_AUTHORIZATION_EXPIRED);
  else if (!description.available && !description.connections.length) lines.push(MESSAGES.SSH_SESSION_INVALID);
  for (const connection of description.connections) {
    const status = connection.reason === 'route-lost' ? ' [unavailable: route-lost]'
      : ['expired', 'unavailable'].includes(connection.status) ? ` [${connection.status}]` : '';
    lines.push(`${connection.name}: ${connection.user}@${connection.host}:${connection.port}${status}`, `  ssh ${connection.alias}`);
    if (connection.hostNetworkAccess) lines.push('  Host network access on all ports through the terminal proxy');
  }
  if (description.expiresAt !== null) {
    const date = new Date(description.expiresAt);
    const formatted = Number.isNaN(date.getTime()) ? `Unix timestamp ${description.expiresAt} ms` : date.toISOString();
    lines.push(`Authorization expires at ${formatted}.`);
  }
  return `${lines.join('\n')}\n`;
}

function helpText(description) {
  return `${describeText(description)}\nUsage:\n  ${description.usage.list}\n  ${description.usage.alias}\n  ${description.usage.target}\n${description.usage.options}\n${description.usage.hostNetwork}\n` +
    'Saved hosts, ports and users select their fixed connection. Other USER@HOST destinations use the environment proxy when this terminal supports it. An unavailable saved connection never changes routes. Without -p, a host target uses port 22; aliases keep their saved port and user. IPv6 hosts may use brackets; inline host:port is not supported.\n' +
    'Custom key/configuration/proxy options, jump hosts, forwarding, scp and sftp are not supported. No direct-network fallback is used.\n';
}

const isObject = value => !!value && typeof value === 'object' && !Array.isArray(value);
const sameFile = (a, b) => a.dev === b.dev && a.ino === b.ino && a.size === b.size
  && a.mode === b.mode && a.uid === b.uid && a.mtimeMs === b.mtimeMs && a.ctimeMs === b.ctimeMs;

async function readLaunchState(statePath) {
  if (!absolutePath(statePath)) throw failure('SSH_SESSION_INVALID');
  const directory = path.dirname(statePath);
  let current = path.parse(directory).root;
  for (const component of directory.slice(current.length).split(path.sep).filter(Boolean)) {
    current = path.join(current, component);
    if (!(await lstat(current)).isDirectory()) throw failure('SSH_SESSION_INVALID');
  }
  const handle = await open(statePath, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await handle.stat();
    if (!info.isFile() || info.nlink !== 1 || info.size < 2 || info.size > MAX_LAUNCH_STATE_BYTES
        || (info.mode & 0o7777) !== 0o400 || (process.getuid && info.uid !== process.getuid())) throw failure('SSH_SESSION_INVALID');
    const buffer = Buffer.alloc(info.size + 1);
    let length = 0;
    while (length < buffer.length) {
      const { bytesRead } = await handle.read(buffer, length, buffer.length - length, null);
      if (!bytesRead) break;
      length += bytesRead;
    }
    if (length !== info.size || !sameFile(info, await handle.stat())) throw failure('SSH_SESSION_INVALID');
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(buffer.subarray(0, length)));
  } finally { await handle.close(); }
}

function checkedConfiguredConnections(manifest, value, fallback) {
  if (value === undefined) return fallback;
  const configured = publicConnections(value);
  const byAlias = new Map(configured.map(record => [record.alias, record]));
  for (const record of publicConnections([...manifest.connections, ...(manifest.unavailableConnections ?? [])])) {
    const candidate = byAlias.get(record.alias);
    if (!candidate || candidate.id !== record.id || candidate.user !== record.user || !sameSshTarget(candidate, record)
      || !sameSshRoute(normalizeSshRoute(candidate.route, { legacy: true }), normalizeSshRoute(record.route, { legacy: true }))) {
      throw failure('SSH_SESSION_INVALID');
    }
  }
  return configured;
}

function checkPasswordBroker(passwordBroker, manifest) {
  if (passwordBroker === null) return;
  const allowed = new Set(manifest.connections.filter(record => manifest.version === 1 || record.authType === 'password')
    .map(record => record.alias));
  if (!isObject(passwordBroker) || !absolutePath(passwordBroker.socket) || Buffer.byteLength(passwordBroker.socket) > 100
    || !Array.isArray(passwordBroker.aliases) || !passwordBroker.aliases.length || passwordBroker.aliases.length > allowed.size
    || new Set(passwordBroker.aliases).size !== passwordBroker.aliases.length
    || passwordBroker.aliases.some(alias => !allowed.has(alias))) throw failure('SSH_SESSION_INVALID');
}

/** Only the protected launch script supplies statePath. The shell environment
 * supplies the ad-hoc proxy transport. Launch authority comes from state. */
export async function runSshLauncher({ statePath, argv = process.argv.slice(3), entry = process.argv[2],
  env = process.env, errorOutput = process.stderr, ...options } = {}) {
  try {
    const state = await readLaunchState(statePath);
    if (!isObject(state) || !Array.isArray(state.configuredConnections) || !isObject(state.childEnvironment)
        || !isObject(state.manifest) || state.manifest.version !== SSH_SESSION_VERSION
        || !Array.isArray(state.manifest.connections)) throw failure('SSH_SESSION_INVALID');
    const { manifest, configuredConnections, passwordBroker, childEnvironment } = state;
    const directory = path.dirname(statePath), leaseDirectory = path.dirname(directory);
    const adHocConfigPath = state.adHocConfigPath ?? undefined;
    const passwordCount = manifest.connections.filter(record => record?.authType === 'password').length;
    if (childEnvironment.home !== directory || childEnvironment.targetsPath !== path.join(directory, 'targets.json')
        || childEnvironment.directSocket !== undefined && childEnvironment.directSocket !== path.join(leaseDirectory, 'transport.sock')
        || manifest.connections.length && childEnvironment.directSocket === undefined
        || ['askpassPath', 'askpassSocket', 'askpassToken', 'proxyUrl'].some(key => Object.hasOwn(childEnvironment, key))
        || adHocConfigPath !== undefined && adHocConfigPath !== path.join(directory, 'environment-ssh-config')
        || (passwordBroker === null ? passwordCount !== 0
          : passwordBroker?.socket !== path.join(leaseDirectory, 'command.sock') || passwordBroker.aliases?.length !== passwordCount)) {
      throw failure('SSH_SESSION_INVALID');
    }
    createSshChildEnvironment(childEnvironment);
    return await runSshCommand({ ...options, argv, entry, errorOutput, manifest, configuredConnections, passwordBroker,
      childEnvironment, configPath: path.join(directory, 'config'), adHocConfigPath, adHocProxyUrl: env.ENVARA_SSH_PROXY_URL ?? null });
  } catch {
    errorOutput.write(`Envara SSH [SSH_SESSION_INVALID]: ${MESSAGES.SSH_SESSION_INVALID}\n`);
    return 2;
  }
}

export async function runSshCommand({ argv = [], entry = 'ssh', manifest, configPath,
  adHocConfigPath, configuredConnections, childEnvironment, adHocProxyUrl = childEnvironment?.proxyUrl,
  passwordBroker = null, passwordClient = runPasswordSshClient, input = process.stdin,
  unavailableAliases = [], now = Date.now, spawn = spawnChild, output = process.stdout, errorOutput = process.stderr, signals = process } = {}) {
  const writeError = (code, message = MESSAGES[code] ?? MESSAGES.SSH_SESSION_INVALID) => errorOutput.write(`Envara SSH [${code}]: ${message}\n`);
  try {
    const description = describeSshSession(manifest, typeof now === 'function' ? now() : now, { unavailableAliases });
    const configured = checkedConfiguredConnections(manifest, configuredConnections, description.connections);
    checkPasswordBroker(passwordBroker, manifest);
    const discovery = discoveryInvocation(argv, entry);
    if (discovery) {
      output.write(discovery.kind === 'help' ? helpText(description)
        : discovery.json ? `${JSON.stringify(description)}\n` : describeText(description));
      return 0;
    }
    if (adHocConfigPath !== undefined && !absolutePath(adHocConfigPath)) throw failure('SSH_SESSION_INVALID');
    if (description.status === 'empty' && !adHocConfigPath && !configured.length) throw failure('SSH_CONNECTIONS_EMPTY');
    if (description.status === 'closed' || description.status === 'unavailable' && !description.connections.length) throw failure('SSH_SESSION_INVALID');
    const invocation = parseSshInvocation(argv, { connections: configured, entry, allowAdHoc: adHocConfigPath !== undefined });
    const selected = description.connections.find(record => record.alias === invocation.alias);
    if (invocation.alias && !selected) throw failure('SSH_SAVED_CONNECTION_UNAVAILABLE');
    const selectedStatus = !selected ? 'ready' : description.version === 1
      ? unavailableAliases.includes(invocation.alias) ? 'unavailable' : description.status : selected.status;
    if (selectedStatus === 'expired') throw failure('SSH_AUTHORIZATION_EXPIRED');
    if (selectedStatus === 'unavailable') throw failure(selected.reason === 'route-lost' ? 'SSH_ROUTE_LOST' : 'SSH_SESSION_INVALID');
    if (!absolutePath(configPath)) throw failure('SSH_SESSION_INVALID');
    if (passwordBroker?.aliases.includes(invocation.alias)) {
      return await passwordClient({ socket: passwordBroker.socket, argv: [...argv], input, output, errorOutput, signals,
        tty: !invocation.flags.includes('-T') && (invocation.flags.includes('-t')
          || !invocation.command.length && input.isTTY === true && output.isTTY === true),
        cols: Number.isInteger(output.columns) && output.columns >= 1 && output.columns <= 1000 ? output.columns : 80,
        rows: Number.isInteger(output.rows) && output.rows >= 1 && output.rows <= 1000 ? output.rows : 24 });
    }
    if (selected?.authType === 'password') throw failure('SSH_SESSION_INVALID');
    const nativeConfig = selected ? configPath : adHocConfigPath;
    if (!absolutePath(nativeConfig)) throw failure('SSH_SESSION_INVALID');
    const childContext = childEnvironment ?? { home: path.dirname(nativeConfig) };
    const nativeEnvironment = createSshChildEnvironment(selected ? childContext : { ...childContext, proxyUrl: adHocProxyUrl });
    const nativeTarget = selected ? [invocation.alias]
      : [invocation.target.host];
    const nativeArguments = ['-F', nativeConfig, ...invocation.flags,
      ...(!selected && (input.isTTY !== true || output.isTTY !== true) ? ['-oBatchMode=yes'] : []),
      ...(!selected ? ['-p', String(invocation.target.port), '-l', invocation.target.user] : []), '--', ...nativeTarget, ...invocation.command];
    return await new Promise(resolve => {
      let child, settled = false;
      const listeners = new Map();
      const finish = code => {
        if (settled) return;
        settled = true;
        for (const [signal, handler] of listeners) signals.off(signal, handler);
        resolve(code);
      };
      try {
        child = spawn('/usr/bin/ssh', nativeArguments, {
          stdio: 'inherit', env: nativeEnvironment,
        });
        for (const signal of ['SIGTERM', 'SIGINT', 'SIGHUP']) {
          const handler = () => { try { child.kill(signal); } catch {} };
          listeners.set(signal, handler); signals.on(signal, handler);
        }
        child.once('error', () => { writeError('SSH_CLIENT_UNAVAILABLE'); finish(1); });
        child.once('exit', (code, signal) => finish(!signal && Number.isInteger(code) ? code : 1));
      } catch { writeError('SSH_CLIENT_UNAVAILABLE'); finish(1); }
    });
  } catch (error) {
    const code = Object.hasOwn(MESSAGES, error?.code ?? '') ? error.code : 'SSH_SESSION_INVALID';
    writeError(code, code === 'SSH_OPTIONS_UNSUPPORTED' ? MESSAGES[code] + rejectedOptionSuffix(error.rejectedOption) : undefined);
    return 2;
  }
}
