import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import vm from 'node:vm';
import { sanitizeSshDiagnostic } from '../shared/ssh-diagnostic.mjs';

const accepted = [
  { stage: 'setup', reason: 'setup-failed' },
  { stage: 'connect', reason: 'refused', errno: 'ECONNREFUSED' },
  { stage: 'route', reason: 'proxy-rejected', httpStatus: 407 },
  { stage: 'ssh', reason: 'host-key-algorithm', offered: ['ssh-rsa', 'ssh-dss'] },
  { stage: 'ssh', reason: 'kex-algorithm', offered: ['diffie-hellman-group14-sha1', 'curve25519-sha256@libssh.org'] },
];
const invalid = [null, [], {}, { stage: 'connect' }, { reason: 'timeout' },
  { ...accepted[1], errno: 'EAI_AGAIN' }, { ...accepted[1], errno: 'EPERM\n' },
  { ...accepted[1], errno: 'fixture.invalid:2222' }, { ...accepted[1], host: 'fixture.invalid' },
  { ...accepted[1], stage: 'fixture.invalid' }, { ...accepted[1], reason: 'fixture.invalid' },
  { ...accepted[1], [Symbol('private')]: '/private/fixture' },
  ...[99, 600, 407.5, '407'].map(httpStatus => ({ ...accepted[2], httpStatus })),
  ...['127.0.0.1', 'fixture.invalid', 'alice@fixture.invalid', 'syntheticUser', '0123456789abcdef',
    '/private/fixture', 'SSH-2.0-fixture-banner', 'ssh-rsa\n'].map(algorithm => ({ ...accepted[3], offered: [algorithm] })),
  { ...accepted[3], offered: ['ssh-rsa', 'fixture.invalid'] },
  { ...accepted[3], offered: 'ssh-rsa' },
  { ...accepted[3], offered: Array(17).fill('ssh-rsa') },
  { ...accepted[3], offered: Array(1) },
  { ...accepted[3], offered: Object.assign(['ssh-rsa'], { private: 'fixture.invalid' }) },
];

test('SSH diagnostic sanitizer strictly projects allowlisted fields and rejects unsafe values', () => {
  for (const diagnostic of accepted) {
    const safe = sanitizeSshDiagnostic(diagnostic);
    assert.deepEqual(safe, diagnostic);
    assert.notEqual(safe, diagnostic);
    if (safe.offered) assert.notEqual(safe.offered, diagnostic.offered);
  }
  for (const diagnostic of invalid) assert.equal(sanitizeSshDiagnostic(diagnostic), null);
  let accessorReads = 0;
  const unexpectedRead = () => { accessorReads++; };
  for (const diagnostic of [
    Object.defineProperty({ ...accepted[1] }, 'errno', { get: unexpectedRead }),
    { ...accepted[3], offered: Object.defineProperty(['ssh-rsa'], '0', { get: unexpectedRead }) },
  ]) assert.equal(sanitizeSshDiagnostic(diagnostic), null);
  assert.equal(accessorReads, 0);
});

test('sandboxed preload applies the same SSH sanitizer to its IPC error payload', async () => {
  let api, diagnostic;
  const preload = await readFile(new URL('../electron/preload.cjs', import.meta.url), 'utf8');
  vm.runInNewContext(preload, { require(name) {
    assert.equal(name, 'electron', 'The sandboxed preload cannot load a local module');
    return { contextBridge: { exposeInMainWorld(_name, value) { api = value; } },
      ipcRenderer: { on() {}, invoke: async () => ({ ok: false,
        error: { code: 'SSH_HOST_PROBE_FAILED', message: 'Synthetic failure', sshDiagnostic: diagnostic },
      }) } };
  } });
  for (const candidate of [...accepted, ...invalid]) {
    diagnostic = candidate;
    const expected = sanitizeSshDiagnostic(candidate);
    await assert.rejects(api.call('prepareTerminalSshPassword'), error => {
      assert.equal(error.code, 'SSH_HOST_PROBE_FAILED');
      assert.equal(JSON.stringify(error.sshDiagnostic ?? null), JSON.stringify(expected));
      return true;
    });
  }
});
