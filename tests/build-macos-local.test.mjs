import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { buildMacLocal, missingPreparationScripts, parseLocalBuildArgs } from '../scripts/build-macos-local.mjs';

test('local macOS build CLI parses supported options and rejects unknown flags', () => {
  assert.deepEqual(parseLocalBuildArgs([]), { prepare: false, skipFrontend: false, zip: false, zipOnly: false, help: false });
  assert.deepEqual(parseLocalBuildArgs(['--prepare', '--skip-frontend', '--zip']), { prepare: true, skipFrontend: true, zip: true, zipOnly: false, help: false });
  assert.deepEqual(parseLocalBuildArgs(['--zip-only']), { prepare: false, skipFrontend: false, zip: true, zipOnly: true, help: false });
  assert.deepEqual(parseLocalBuildArgs(['--help']), { prepare: false, skipFrontend: false, zip: false, zipOnly: false, help: true });
  assert.throws(() => parseLocalBuildArgs(['--unknown']), /Unknown option/);
});

test('missingPreparationScripts skips already-prepared native outputs unless forced', async t => {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'envara-local-prep-test-'));
  t.after(() => fs.rm(root, { recursive: true, force: true }));
  const all = await missingPreparationScripts(root);
  assert.ok(all.includes('native:prepare'));
  assert.ok(all.includes('backend:prepare'));
  assert.ok(all.includes('routing:prepare:mac:package'));

  for (const relative of [
    'build/native/licenses/manifest.json',
    'build/claude-keychain/darwin-arm64/envara-claude-keychain',
    'build/updater/darwin-arm64/EnvaraUpdater',
    'build/backend/BrowseForge-sidecar',
    'build/backend/playwright-driver/node',
    'build/proxy-core/mihomo',
    'build/app-routing/macos/EnvaraAppRouting.app',
    'build/app-routing/macos-local/EnvaraPeerVerifier',
    'build/app-routing/macos-link-router/Contents/MacOS/EnvaraLinkRouter',
    'build/app-routing/macos-transparent-pf/EnvaraTransparentPF',
    'build/app-routing/macos-transparent-pf/EnvaraTunRouter',
    'build/package-resources/local-authorization',
  ]) {
    const full = path.join(root, relative);
    await fs.mkdir(path.dirname(full), { recursive: true });
    await fs.writeFile(full, 'fixture');
  }
  assert.deepEqual(await missingPreparationScripts(root), []);
  assert.deepEqual(await missingPreparationScripts(root, { force: true }), all);

  // When build/app-routing/macos-pf/manifest.json changes, stale local-authorization must trigger routing:prepare:mac:package.
  const pfManifest = path.join(root, 'build/app-routing/macos-pf/manifest.json');
  await fs.mkdir(path.dirname(pfManifest), { recursive: true });
  await fs.writeFile(pfManifest, '{"schema":"fixture","v":2}\n');
  assert.deepEqual(await missingPreparationScripts(root), ['routing:prepare:mac:package']);
});

test('buildMacLocal refuses to overwrite a currently running release/Envara.app', { skip: process.platform !== 'darwin' || process.arch !== 'arm64' }, async () => {
  const root = '/fixture/envara-local';
  const executable = path.join(root, 'release/Envara.app/Contents/MacOS/Envara');
  await assert.rejects(
    buildMacLocal({
      root,
      run: async (cmd) => {
        assert.equal(cmd, '/bin/ps');
        return { code: 0, stdout: `12345 ${executable}\n`, stderr: '' };
      },
    }),
    /正在运行/,
  );
});
