import test from 'node:test';
import assert from 'node:assert/strict';
import path from 'node:path';
import os from 'node:os';
import * as filesystem from 'node:fs/promises';
import { HostNetworkTakeover } from '../electron/host-network-takeover.mjs';

const defaults = { version: 1, enabled: false };
async function fixture(t, io = filesystem) {
  const dataDir = await filesystem.mkdtemp(path.join(os.tmpdir(), 'envara-host-takeover-'));
  t.after(() => filesystem.rm(dataDir, { recursive: true, force: true }));
  const file = path.join(dataDir, 'host-network-takeover.json');
  return { dataDir, file, store: new HostNetworkTakeover({ dataDir, filesystem: io }) };
}
const deferred = () => { let resolve; const promise = new Promise(done => { resolve = done; }); return { promise, resolve }; };

test('missing, malformed, wrong version and non-boolean files all load as disabled without rewriting', async t => {
  for (const [name, saved] of [
    ['missing', null],
    ['malformed', '{'],
    ['null', 'null'],
    ['array', '[{"version":1,"enabled":true}]'],
    ['old-version', JSON.stringify({ version: 0, enabled: true })],
    ['new-version', JSON.stringify({ version: 2, enabled: true })],
    ['string-version', JSON.stringify({ version: '1', enabled: true })],
    ['missing-version', JSON.stringify({ enabled: true })],
    ['string-enabled', JSON.stringify({ version: 1, enabled: 'true' })],
    ['number-enabled', JSON.stringify({ version: 1, enabled: 1 })],
    ['null-enabled', JSON.stringify({ version: 1, enabled: null })],
    ['missing-enabled', JSON.stringify({ version: 1 })],
  ]) await t.test(name, async subtest => {
    const f = await fixture(subtest);
    if (saved !== null) await filesystem.writeFile(f.file, saved);
    assert.deepEqual(await f.store.load(), defaults);
    assert.deepEqual(f.store.snapshot(), defaults);
    if (saved === null) await assert.rejects(filesystem.access(f.file), { code: 'ENOENT' });
    else assert.equal(await filesystem.readFile(f.file, 'utf8'), saved);
  });
});

test('a valid saved grant loads as enabled without rewriting the source', async t => {
  const f = await fixture(t);
  const original = `${JSON.stringify({ version: 1, enabled: true })}\n`;
  await filesystem.writeFile(f.file, original);
  assert.deepEqual(await f.store.load(), { version: 1, enabled: true });
  assert.deepEqual(f.store.snapshot(), { version: 1, enabled: true });
  assert.equal(await filesystem.readFile(f.file, 'utf8'), original);
});

test('setEnabled commits a private atomic file under dataDir and returns a detached snapshot', async t => {
  const f = await fixture(t);
  const value = await f.store.setEnabled(true);
  assert.deepEqual(value, { version: 1, enabled: true });
  value.enabled = false;
  const snapshot = f.store.snapshot();
  snapshot.enabled = false;
  assert.deepEqual(f.store.snapshot(), { version: 1, enabled: true });
  assert.deepEqual(JSON.parse(await filesystem.readFile(f.file, 'utf8')), { version: 1, enabled: true });
  if (process.platform !== 'win32') assert.equal((await filesystem.stat(f.file)).mode & 0o777, 0o600);
  assert.deepEqual(await filesystem.readdir(f.dataDir), ['host-network-takeover.json']);
  assert.deepEqual(await new HostNetworkTakeover({ dataDir: f.dataDir }).load(), { version: 1, enabled: true });
  assert.deepEqual(await f.store.setEnabled(false), { version: 1, enabled: false });
  assert.deepEqual(JSON.parse(await filesystem.readFile(f.file, 'utf8')), { version: 1, enabled: false });
});

test('only booleans are accepted and rejected writes leave memory and disk untouched', async t => {
  const f = await fixture(t);
  await filesystem.writeFile(f.file, `${JSON.stringify({ version: 1, enabled: true })}\n`);
  await f.store.load();
  for (const value of [undefined, null, 0, 1, 'true', 'false', [], {}, new Boolean(true)]) {
    await assert.rejects(f.store.setEnabled(value), { code: 'HOST_NETWORK_TAKEOVER_INVALID' });
  }
  assert.deepEqual(f.store.snapshot(), { version: 1, enabled: true });
  assert.deepEqual(JSON.parse(await filesystem.readFile(f.file, 'utf8')), { version: 1, enabled: true });
  assert.deepEqual(await filesystem.readdir(f.dataDir), ['host-network-takeover.json']);
});

for (const operation of ['writeFile', 'rename']) test(`${operation} failure preserves disk and memory, removes staging and permits retry`, async t => {
  let reject = true;
  const io = { ...filesystem, [operation]: async (...args) => {
    if (reject) {
      if (operation === 'writeFile') await filesystem.writeFile(...args);
      throw Object.assign(new Error('private-endpoint-or-token-must-not-escape'), { code: 'EIO' });
    }
    return filesystem[operation](...args);
  } };
  const f = await fixture(t, io), original = `${JSON.stringify(defaults)}\n`;
  await filesystem.writeFile(f.file, original);
  await f.store.load();
  await assert.rejects(f.store.setEnabled(true), error => error.code === 'HOST_NETWORK_TAKEOVER_SAVE_FAILED'
    && !error.message.includes('private-endpoint-or-token'));
  assert.deepEqual(f.store.snapshot(), defaults);
  assert.equal(await filesystem.readFile(f.file, 'utf8'), original);
  assert.deepEqual(await filesystem.readdir(f.dataDir), ['host-network-takeover.json']);
  reject = false;
  assert.deepEqual(await f.store.setEnabled(true), { version: 1, enabled: true });
  assert.deepEqual(JSON.parse(await filesystem.readFile(f.file, 'utf8')), { version: 1, enabled: true });
});

test('concurrent writes commit in order and never expose pending state', async t => {
  const entered = deferred(), proceed = deferred();
  let calls = 0;
  const f = await fixture(t, { ...filesystem, rename: async (...args) => {
    if (++calls === 1) { entered.resolve(); await proceed.promise; }
    return filesystem.rename(...args);
  } });
  const first = f.store.setEnabled(true);
  await entered.promise;
  const second = f.store.setEnabled(false);
  assert.deepEqual(f.store.snapshot(), defaults);
  await assert.rejects(filesystem.access(f.file), { code: 'ENOENT' });
  proceed.resolve();
  assert.deepEqual(await first, { version: 1, enabled: true });
  assert.deepEqual(await second, { version: 1, enabled: false });
  assert.deepEqual(JSON.parse(await filesystem.readFile(f.file, 'utf8')), f.store.snapshot());
});

test('a queued write ignores a failed update and late load cannot overwrite committed state', async t => {
  let first = true;
  const f = await fixture(t, { ...filesystem, rename: async (...args) => {
    if (first) { first = false; throw Object.assign(new Error('fixture'), { code: 'EIO' }); }
    return filesystem.rename(...args);
  } });
  const failed = assert.rejects(f.store.setEnabled(true), { code: 'HOST_NETWORK_TAKEOVER_SAVE_FAILED' });
  const success = f.store.setEnabled(false);
  await failed;
  assert.deepEqual(await success, { version: 1, enabled: false });
  assert.deepEqual(await f.store.load(), { version: 1, enabled: false });
  assert.deepEqual(JSON.parse(await filesystem.readFile(f.file, 'utf8')), { version: 1, enabled: false });
});

test('cleanup failure cannot misreport a successful rename or hide the persistence error', async t => {
  let renameFails = true;
  const f = await fixture(t, { ...filesystem,
    rename: async (...args) => { if (renameFails) throw Object.assign(new Error('primary'), { code: 'EIO' }); return filesystem.rename(...args); },
    rm: async (...args) => { await filesystem.rm(...args); throw Object.assign(new Error('cleanup'), { code: 'EIO' }); },
  });
  await assert.rejects(f.store.setEnabled(true), { code: 'HOST_NETWORK_TAKEOVER_SAVE_FAILED' });
  assert.deepEqual(f.store.snapshot(), defaults);
  renameFails = false;
  assert.deepEqual(await f.store.setEnabled(true), { version: 1, enabled: true });
  assert.deepEqual(JSON.parse(await filesystem.readFile(f.file, 'utf8')), { version: 1, enabled: true });
});
