import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, readFile, readdir, stat, symlink, rm, realpath, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { NotionDiagnosticsStore } from '../electron/notion-diagnostics-store.mjs';
const runId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
const environmentId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
const record = { applicationId: 'app_fixture', runId, environmentId, phase: 'cleanup-required', active: false,
  initialFailure: { stage: 'cold-stage', code: 'APPLICATION_APP_NATIVE_REFUSED', native: { stage: 'guardian', reason: 'NATIVE_OPERATION_REFUSED', error: 13 } },
  cleanupFailure: { stage: 'cleanup', code: 'APPLICATION_APP_CLEANUP_UNCONFIRMED' },
  events: [{ sequence: 1, stage: 'failed', code: 'APPLICATION_APP_NATIVE_REFUSED', nativeStage: 'guardian', nativeReason: 'NATIVE_OPERATION_REFUSED', errno: 13 }],
  message: 'private-token-fixture', route: { password: 'private-token-fixture' }, path: '/private/fixture' };

test('support reads do not create absent history directories or change existing records', async () => {
  const root = await realpath(await mkdtemp(path.join(os.tmpdir(), 'envara-diagnostics-read-fixture-')));
  try {
    const store = new NotionDiagnosticsStore(path.join(root, 'history'));
    assert.equal(await store.readExisting(record.applicationId), null);
    assert.deepEqual(await readdir(root), []);
    await store.save(record);
    const file = path.join(root, 'history', `${record.applicationId}.json`), before = await readFile(file, 'utf8');
    assert.equal((await store.readExisting(record.applicationId)).phase, record.phase);
    assert.equal(await store.readExisting('other_fixture'), null);
    assert.equal(await readFile(file, 'utf8'), before);
    assert.deepEqual(await readdir(path.join(root, 'history')), [`${record.applicationId}.json`]);
    await symlink(path.join(root, 'history'), path.join(root, 'linked'));
    await assert.rejects(new NotionDiagnosticsStore(path.join(root, 'linked')).readExisting(record.applicationId));
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('persisted diagnostic survives restart without private input or routing authority', async () => {
  const root = await realpath(await mkdtemp(path.join(os.tmpdir(), 'envara-diagnostics-')));
  try {
    const directory = path.join(root, 'history');
    const first = new NotionDiagnosticsStore(directory);
    await first.save(record);
    const file = path.join(directory, 'app_fixture.json');
    assert.equal((await stat(file)).mode & 0o777, 0o600);
    assert.equal((await stat(directory)).mode & 0o777, 0o700);
    assert.equal((await readFile(file, 'utf8')).includes('private-token-fixture'), false);
    const restarted = new NotionDiagnosticsStore(directory);
    const history = await restarted.read('app_fixture');
    assert.deepEqual(history.initialFailure, record.initialFailure);
    assert.deepEqual(history.cleanupFailure, record.cleanupFailure);
    assert.equal(history.diagnosticOnly, true);
    assert.equal(history.ready, false);
    assert.equal(history.protected, false);
    assert.equal(await restarted.read('../fixture'), null);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('serialized updates remain readable and symlink history is rejected', async () => {
  const root = await realpath(await mkdtemp(path.join(os.tmpdir(), 'envara-diagnostics-')));
  try {
    const store = new NotionDiagnosticsStore(path.join(root, 'history'));
    await Promise.all([store.save(record), store.save({ ...record, phase: 'cleaned', cleanupComplete: true, cleanupUncertain: false })]);
    assert.equal((await store.read('app_fixture')).phase, 'cleaned');
    await symlink(path.join(root, 'history'), path.join(root, 'link'));
    await assert.rejects(new NotionDiagnosticsStore(path.join(root, 'link')).save(record));
    await assert.rejects(store.save({ ...record, runId: 'invalid' }));
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('cleanup facts retain only the bounded first/latest diagnostic across restart', async () => {
  const root = await realpath(await mkdtemp(path.join(os.tmpdir(), 'envara-diagnostics-')));
  try {
    const first = { cleanupAttempt: 0, denyVerified: true, frontClosedVerified: true, familyStoppedVerified: false,
      familyFailureReason: 'token', familyFailureErrno: 13, familyFailureMach: 5 };
    const cleanupPending = { first, latest: { ...first, cleanupAttempt: 2 } };
    const directory = path.join(root, 'history'), store = new NotionDiagnosticsStore(directory);
    await store.save({ ...record, sessionDiagnostics: { cleanupPending } });
    const restarted = new NotionDiagnosticsStore(directory), history = await restarted.read(record.applicationId);
    assert.deepEqual(history.cleanupPending, cleanupPending);
    assert.deepEqual(history.sessionDiagnostics.cleanupPending, cleanupPending);
    assert.deepEqual(history.initialFailure, record.initialFailure); assert.deepEqual(history.cleanupFailure, record.cleanupFailure);
    assert.equal(history.cleanupComplete, false); assert.equal(history.ready, false); assert.equal(history.protected, false);
    await store.save({ ...record, cleanupPending: { ...cleanupPending, unboundedHistory: [first] },
      sessionDiagnostics: { cleanupPending: { first, latest: { ...first, path: '/private/secret-sentinel' } } } });
    const rejected = await restarted.read(record.applicationId);
    assert.equal(Object.hasOwn(rejected, 'cleanupPending'), false);
    assert.equal(Object.hasOwn(rejected.sessionDiagnostics, 'cleanupPending'), false);
    assert.equal((await readFile(path.join(directory, 'app_fixture.json'), 'utf8')).includes('secret-sentinel'), false);
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('Windows and macOS diagnostics retain their allowlisted schema and profile across restart', async () => {
  const root = await realpath(await mkdtemp(path.join(os.tmpdir(), 'envara-diagnostics-identity-')));
  try {
    const directory = path.join(root, 'history'), store = new NotionDiagnosticsStore(directory);
    const windows = { ...record, schema: 'envara.windows-transparent-tun-diagnostics/v1', profile: 'wintun-job-split' };
    const savedWindows = await store.save(windows);
    assert.equal(savedWindows.schema, windows.schema);
    assert.equal(savedWindows.profile, windows.profile);
    const restarted = new NotionDiagnosticsStore(directory);
    const readWindows = await restarted.read(record.applicationId);
    assert.equal(readWindows.schema, windows.schema);
    assert.equal(readWindows.profile, windows.profile);
    assert.deepEqual(readWindows.events, record.events);
    assert.deepEqual(readWindows.initialFailure, record.initialFailure);
    assert.deepEqual(readWindows.cleanupFailure, record.cleanupFailure);
    assert.equal((await readFile(path.join(directory, `${record.applicationId}.json`), 'utf8')).includes('private-token-fixture'), false);

    const legacy = { ...record, applicationId: 'legacy_fixture',
      schema: 'envara.macos-pf-notion-trial-diagnostics/v1', profile: 'seatbelt-front-only' };
    await store.save(legacy);
    const readLegacy = await restarted.read(legacy.applicationId);
    assert.equal(readLegacy.schema, 'envara.macos-pf-notion-trial-diagnostics/v1');
    assert.equal(readLegacy.profile, 'seatbelt-front-only');
    const unspecified = await store.save({ ...record, applicationId: 'default_fixture' });
    assert.equal(unspecified.schema, 'envara.macos-pf-notion-trial-diagnostics/v1');
    assert.equal(unspecified.profile, 'seatbelt-front-only');
    const readDefault = await restarted.read('default_fixture');
    assert.equal(readDefault.schema, 'envara.macos-pf-notion-trial-diagnostics/v1');
    assert.equal(readDefault.profile, 'seatbelt-front-only');

    const transparent = { ...record, applicationId: 'transparent_fixture',
      schema: 'envara.macos-transparent-pf-diagnostics/v1', profile: 'utun-gid-split' };
    await store.save(transparent);
    const readTransparent = await restarted.read(transparent.applicationId);
    assert.equal(readTransparent.schema, transparent.schema);
    assert.equal(readTransparent.profile, 'utun-gid-split');
    const transparentDefault = { ...record, applicationId: 'transparent_default_fixture',
      schema: 'envara.macos-transparent-pf-diagnostics/v1' };
    const savedTransparentDefault = await store.save(transparentDefault);
    assert.equal(savedTransparentDefault.profile, 'transparent-pf');
    assert.equal((await restarted.read(transparentDefault.applicationId)).profile, 'transparent-pf');
  } finally { await rm(root, { recursive: true, force: true }); }
});

test('unknown schemas and profiles are refused on save and ignored on read', async () => {
  const root = await realpath(await mkdtemp(path.join(os.tmpdir(), 'envara-diagnostics-allowlist-')));
  try {
    const directory = path.join(root, 'history'), store = new NotionDiagnosticsStore(directory);
    const refused = { code: 'PF_NOTION_DIAGNOSTICS_UNAVAILABLE' };
    await assert.rejects(store.save({ ...record, schema: 'envara.unknown-diagnostics/v1' }), refused);
    await assert.rejects(store.save({ ...record, profile: 'unknown-profile' }), refused);
    await assert.rejects(store.save({ ...record, schema: 42 }), refused);
    await assert.rejects(store.save({ ...record, profile: 'seatbelt-front-only', applicationId: '../fixture' }), refused);
    await store.save(record);
    const file = path.join(directory, `${record.applicationId}.json`);
    await writeFile(file, JSON.stringify({ ...record, schema: 'envara.unknown-diagnostics/v1', profile: 'seatbelt-front-only' }), { mode: 0o600 });
    assert.equal(await store.read(record.applicationId), null);
    await writeFile(file, JSON.stringify({ ...record, schema: 'envara.macos-pf-notion-trial-diagnostics/v1', profile: 'unknown-profile' }), { mode: 0o600 });
    assert.equal(await store.read(record.applicationId), null);
    await writeFile(file, JSON.stringify({ ...record, schema: 'envara.windows-transparent-tun-diagnostics/v1', profile: 'not-allowed' }), { mode: 0o600 });
    assert.equal(await store.read(record.applicationId), null);
  } finally { await rm(root, { recursive: true, force: true }); }
});
