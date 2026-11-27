import assert from 'node:assert/strict';
import { execFile } from 'node:child_process';
import { EventEmitter } from 'node:events';
import { chmod, link, mkdir, mkdtemp, realpath, rename, rm, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { promisify } from 'node:util';
import { runSshLauncher, SSH_SESSION_SCHEMA, SSH_SESSION_VERSION } from '../electron/terminal-ssh-command.mjs';

const execute = promisify(execFile);
const key = { id: 'fixture_key', name: 'Fixture key', alias: 'envara-000000000001', host: 'fixture-key.invalid',
  port: 2222, user: 'fixture', authType: 'publickey', expiresAt: null, route: { kind: 'host' } };
const password = { ...key, id: 'fixture_password', alias: 'envara-000000000002', host: 'fixture-password.invalid', authType: 'password' };

async function fixture(t) {
  const tempDirectory = process.platform === 'darwin' ? '/private/tmp' : os.tmpdir();
  const directory = await realpath(await mkdtemp(path.join(tempDirectory, 'envara-ssh-launcher-')));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const publicDirectory = path.join(directory, 'public');
  await mkdir(publicDirectory, { mode: 0o700 });
  const statePath = path.join(publicDirectory, 'state.json');
  const proxyUrl = 'http://fixture:protected@127.0.0.1:48123';
  const directSocket = path.join(directory, 'transport.sock'), commandSocket = path.join(directory, 'command.sock');
  const state = (records = []) => ({
    manifest: { schema: SSH_SESSION_SCHEMA, version: SSH_SESSION_VERSION, expiresAt: null, connections: records },
    configuredConnections: records,
    childEnvironment: { home: publicDirectory, targetsPath: path.join(publicDirectory, 'targets.json'),
      ...(records.length ? { directSocket, directToken: '1'.repeat(64) } : {}) },
    passwordBroker: records.includes(password) ? { socket: commandSocket, aliases: [password.alias] } : null,
  });
  const writeState = async (state, mode = 0o400) => {
    const temp = path.join(publicDirectory, 'state.tmp');
    await writeFile(temp, typeof state === 'string' ? state : JSON.stringify(state), { mode, flag: 'wx' });
    await rename(temp, statePath);
  };
  return { directory, publicDirectory, statePath, state, writeState, proxyUrl, directSocket, commandSocket };
}

test('the same launcher reopens the fixed state path and discovers the newly committed aliases', async t => {
  const f = await fixture(t);
  const commandModule = new URL('../electron/terminal-ssh-command.mjs', import.meta.url);
  const launcher = path.join(f.publicDirectory, 'launch.mjs'), forged = path.join(f.publicDirectory, 'forged.json');
  await writeFile(launcher, `import { runSshLauncher } from ${JSON.stringify(commandModule.href)};
process.exitCode = await runSshLauncher({ statePath: ${JSON.stringify(f.statePath)} });\n`, { mode: 0o400 });
  await writeFile(forged, JSON.stringify(f.state([password])), { mode: 0o400 });
  const run = async () => JSON.parse((await execute(process.execPath, [launcher, 'envara-ssh', 'list', '--json'], {
    env: { PATH: '/usr/bin:/bin', ENVARA_SSH_CONNECTIONS: forged, ENVARA_SSH_STATE: forged, ENVARA_SSH_PROXY_URL: 'invalid' },
  })).stdout);
  await f.writeState(f.state());
  assert.deepEqual((await run()).connections, []);
  await f.writeState(f.state([key, password]));
  assert.deepEqual((await run()).connections.map(record => record.alias), [key.alias, password.alias]);
});

test('the live launcher dispatches through the protected child environment and command socket', async t => {
  const f = await fixture(t);
  await f.writeState(f.state([key, password]));
  const options = { statePath: f.statePath, entry: 'ssh', signals: new EventEmitter(), env: {
    ENVARA_SSH_PROXY_URL: 'invalid', ENVARA_SSH_DIRECT_SOCKET: '/tmp/other.sock', ENVARA_SSH_DIRECT_TOKEN: '2'.repeat(64),
  } };
  let nativeCalls = 0, passwordCalls = 0;
  const spawn = (command, args, { env }) => {
    nativeCalls++;
    assert.equal(command, '/usr/bin/ssh');
    assert.deepEqual(args, ['-F', path.join(f.publicDirectory, 'config'), '--', key.alias, 'id']);
    assert.equal(env.ENVARA_SSH_PROXY_URL, undefined);
    assert.equal(env.ENVARA_SSH_DIRECT_SOCKET, f.directSocket);
    assert.equal(env.ENVARA_SSH_DIRECT_TOKEN, '1'.repeat(64));
    const child = new EventEmitter();
    queueMicrotask(() => child.emit('exit', 0));
    return child;
  };
  const passwordClient = async ({ socket, argv }) => {
    passwordCalls++;
    assert.equal(socket, f.commandSocket);
    assert.deepEqual(argv, [password.alias]);
    return 0;
  };
  assert.equal(await runSshLauncher({ ...options, argv: [key.alias, 'id'], spawn, passwordClient }), 0);
  assert.equal(await runSshLauncher({ ...options, argv: [password.alias], spawn, passwordClient }), 0);
  assert.deepEqual([nativeCalls, passwordCalls], [1, 1]);
});

test('the launcher uses the shell proxy for ad-hoc transport after checking saved targets in state', async t => {
  const f = await fixture(t), adHocConfigPath = path.join(f.publicDirectory, 'environment-ssh-config');
  await f.writeState({ ...f.state(), adHocConfigPath, configuredConnections: [key] });
  let nativeCalls = 0, stderr = '';
  const options = { statePath: f.statePath, signals: new EventEmitter(), input: {}, output: {},
    errorOutput: { write: text => { stderr += text; } }, spawn: (command, args, { env }) => {
      nativeCalls++;
      assert.equal(command, '/usr/bin/ssh');
      assert.deepEqual(args, ['-F', adHocConfigPath, '-oBatchMode=yes', '-p', '22', '-l', 'fixture', '--', 'ad-hoc.invalid']);
      assert.equal(env.ENVARA_SSH_PROXY_URL, f.proxyUrl);
      assert.equal(env.ENVARA_SSH_DIRECT_SOCKET, undefined);
      const child = new EventEmitter();
      queueMicrotask(() => child.emit('exit', 0));
      return child;
    } };
  for (const env of [{}, { ENVARA_SSH_PROXY_URL: 'invalid' }, { ENVARA_SSH_PROXY_URL: f.proxyUrl }]) {
    assert.equal(await runSshLauncher({ ...options, env, argv: ['-p2222', `${key.user}@${key.host}`] }), 2);
    assert.match(stderr, /SSH_SAVED_CONNECTION_UNAVAILABLE/); stderr = '';
  }
  assert.equal(await runSshLauncher({ ...options, env: { ENVARA_SSH_PROXY_URL: f.proxyUrl }, argv: ['fixture@ad-hoc.invalid'] }), 0);
  for (const env of [{}, { ENVARA_SSH_PROXY_URL: 'invalid' }]) {
    assert.equal(await runSshLauncher({ ...options, env, argv: ['fixture@ad-hoc.invalid'] }), 2);
    assert.match(stderr, /SSH_SESSION_INVALID/); stderr = '';
  }
  assert.equal(nativeCalls, 1);
});

test('missing, replaced or malformed live state cannot dispatch SSH or be used for discovery', async t => {
  const f = await fixture(t);
  const refuse = async () => {
    for (const [entry, argv] of [['ssh', [password.alias]], ['envara-ssh', ['list', '--json']]]) {
      let stdout = '', stderr = '', launches = 0;
      const launch = () => { launches++; };
      assert.equal(await runSshLauncher({ statePath: f.statePath, entry, argv, spawn: launch, passwordClient: launch,
        output: { write: text => { stdout += text; } }, errorOutput: { write: text => { stderr += text; } } }), 2);
      assert.equal(launches, 0);
      assert.equal(stdout, '');
      assert.match(stderr, /^Envara SSH \[SSH_SESSION_INVALID\]:/);
    }
  };
  await refuse();
  const valid = f.state([password]);
  for (const bad of ['not JSON', { ...valid, manifest: {} }, { ...valid, configuredConnections: [] },
    { ...valid, configuredConnections: [{ ...password, route: { kind: 'environment', profileId: 'fixture-other' } }] },
    { ...valid, passwordBroker: null }, { ...valid, passwordBroker: { ...valid.passwordBroker, socket: '/tmp/other.sock' } },
    { ...valid, childEnvironment: { ...valid.childEnvironment, directSocket: '/tmp/other.sock' } },
    { ...valid, childEnvironment: { ...valid.childEnvironment, proxyUrl: f.proxyUrl } },
    { ...valid, adHocConfigPath: '/tmp/other-config' }]) {
    await f.writeState(bad);
    await refuse();
  }
  await f.writeState(valid, 0o600);
  await refuse();
  await chmod(f.statePath, 0o400);
  const outside = path.join(f.directory, 'forged.json');
  await link(f.statePath, outside);
  await refuse();
  await rm(f.statePath);
  await symlink(outside, f.statePath);
  await refuse();
});
