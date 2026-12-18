import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { chmod, mkdir, mkdtemp, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { minimatch } from 'minimatch';
import { getFileMatchers } from 'app-builder-lib/out/fileMatcher.js';
import { bundledPFRoutingPaths } from '../electron/macos-pf-resources.mjs';
import { PF_NOTION_TRIAL_CARRIER } from '../electron/macos-pf-notion-trial.mjs';
import { PF_AUTHORIZATION_PACKAGE_DIRECTORY } from '../scripts/macos-pf-package-contract.mjs';
import { inspectUnpackedNativeResources, packagedResourceEntries } from '../scripts/verify-package-resources.mjs';

const root = path.resolve(import.meta.dirname, '..');
const config = JSON.parse(await readFile(path.join(root, 'package.json'), 'utf8')).build;
const includes = (entry, name) => entry.filter.some(pattern => !pattern.startsWith('!') && minimatch(name, pattern)) &&
  !entry.filter.some(pattern => pattern.startsWith('!') && minimatch(name, pattern.slice(1)));

test('release routing and authorization use the same pinned complete payload; development retains its build path', () => {
  const resources = path.join(root, 'owned-fixture/Contents/Resources');
  const release = bundledPFRoutingPaths(resources);
  assert.equal(release.authorizerPath, path.join(resources, PF_NOTION_TRIAL_CARRIER));
  assert.equal(release.installerPath, release.authorizerPath);
  assert.equal(release.helperPath, path.join(path.dirname(release.authorizerPath), 'EnvaraPFHelper'));
  const development = bundledPFRoutingPaths(path.join(root, 'build'), { packaged: false });
  assert.equal(development.directory, path.join(root, 'build/app-routing/macos-pf'));
  assert.equal(development.authorizerPath, path.join(root, 'build', PF_NOTION_TRIAL_CARRIER));
});

test('macOS ships NE/link alternatives and one authorization payload, excluding duplicate PF and Windows artifacts', () => {
  const entries = packagedResourceEntries(config, 'darwin', 'arm64');
  const routing = entries.filter(entry => entry.to === 'app-routing'); assert.equal(routing.length, 1);
  for (const name of ['macos/EnvaraAppRouting.app/Contents/MacOS/EnvaraAppRoutingHelper',
    'macos-local/Resources/Mitmproxy Redirector.app/Contents/MacOS/Mitmproxy Redirector', 'macos-link-router/Contents/MacOS/EnvaraLinkRouter']) assert.equal(includes(routing[0], name), true, name);
  for (const name of ['macos-pf/node', 'macos-pf-before-performance-91b62a/node', 'win32/x64/EnvaraAppRouting.exe', 'win32/arm64/EnvaraAppRouting.exe', 'macos/.swift-build/debug/tool']) assert.equal(includes(routing[0], name), false, name);
  assert.equal(entries.filter(entry => entry.to === 'local-authorization').length, 1);
  assert.equal(entries.find(entry => entry.to === 'local-authorization').from, PF_AUTHORIZATION_PACKAGE_DIRECTORY);
});

test('Windows selects its own routing architecture, while Linux carries neither platform-specific payload', () => {
  for (const arch of ['x64', 'arm64']) {
    const entries = packagedResourceEntries(config, 'win32', arch);
    const routing = entries.find(entry => entry.to === 'app-routing');
    assert.equal(includes(routing, `win32/${arch}/EnvaraAppRouting.exe`), true);
    assert.equal(includes(routing, `win32/${arch === 'x64' ? 'arm64' : 'x64'}/EnvaraAppRouting.exe`), false);
    assert.equal(includes(routing, 'macos-pf/node'), false);
    assert.equal(entries.some(entry => entry.to === 'local-authorization'), false);
  }
  assert.equal(packagedResourceEntries(config, 'linux', 'x64').some(entry => ['app-routing', 'local-authorization'].includes(entry.to)), false);
});

test('resource verification follows electron-builder common plus platform entry merging and architecture expansion', () => {
  for (const [platform, key, arch] of [['darwin', 'mac', 'arm64'], ['win32', 'win', 'x64'], ['linux', 'linux', 'x64']]) {
    const destination = path.join(root, 'owned-output/resources');
    const actual = getFileMatchers(config, 'extraResources', destination, { defaultSrc: root, globalOutDir: path.join(root, 'release'),
      macroExpander: value => value.replaceAll('${arch}', arch), customBuildOptions: config[key] });
    const expected = packagedResourceEntries(config, platform, arch);
    assert.deepEqual(actual.map(entry => [entry.from, entry.to, entry.patterns]), expected.map(entry => [path.join(root, entry.from), path.join(destination, entry.to), entry.filter ?? []]));
  }
});

test('unpacked native resource verification requires executable spawn-helper and unpacked executables on Unix', { skip: process.platform === 'win32' }, async t => {
  const tempRoot = await mkdtemp(path.join(os.tmpdir(), 'envara-unpacked-check-'));
  t.after(() => rm(tempRoot, { recursive: true, force: true }));
  const sourceRoot = path.join(tempRoot, 'src');
  const resources = path.join(tempRoot, 'resources');
  const unpacked = path.join(resources, 'app.asar.unpacked');
  const write = async (base, relative, content, fileMode) => {
    const full = path.join(base, relative);
    await mkdir(path.dirname(full), { recursive: true });
    await writeFile(full, content);
    await chmod(full, fileMode);
    return full;
  };
  await write(sourceRoot, 'node_modules/node-pty/package.json', '{"name":"node-pty","version":"1.1.0"}\n', 0o644);
  await write(sourceRoot, 'node_modules/node-pty/build/Release/spawn-helper', '#!/bin/sh\n', 0o755);
  await write(sourceRoot, 'node_modules/node-pty/prebuilds/darwin-arm64/spawn-helper', '#!/bin/sh\n', 0o755);
  await write(sourceRoot, 'node_modules/playwright-core/cli.js', '#!/usr/bin/env node\n', 0o755);
  await write(unpacked, 'node_modules/node-pty/package.json', '{"name":"node-pty","version":"1.1.0"}\n', 0o644);
  const releaseHelper = await write(unpacked, 'node_modules/node-pty/build/Release/spawn-helper', '#!/bin/sh\n', 0o755);
  const prebuildHelper = await write(unpacked, 'node_modules/node-pty/prebuilds/darwin-arm64/spawn-helper', '#!/bin/sh\n', 0o755);
  const cli = await write(unpacked, 'node_modules/playwright-core/cli.js', '#!/usr/bin/env node\n', 0o755);

  const ok = await inspectUnpackedNativeResources({ resources, platform: 'darwin', arch: 'arm64', sourceRoot });
  assert.equal(ok.verified, true);
  assert.equal(ok.spawnHelpers.length, 2);
  assert.equal(ok.executableCount, 3);

  // Losing +x on spawn-helper is the exact failure mode that triggers node-pty's "posix_spawnp failed."
  await chmod(releaseHelper, 0o644);
  await assert.rejects(
    inspectUnpackedNativeResources({ resources, platform: 'darwin', arch: 'arm64', sourceRoot }),
    /node_modules\/node-pty\/build\/Release\/spawn-helper must be executable/,
  );
  await chmod(releaseHelper, 0o755);

  // Losing +x on any other unpacked executable must also fail closed.
  await chmod(cli, 0o644);
  await assert.rejects(
    inspectUnpackedNativeResources({ resources, platform: 'darwin', arch: 'arm64', sourceRoot }),
    /node_modules\/playwright-core\/cli\.js lost executable permissions/,
  );
  await chmod(cli, 0o755);

  // Removing both target spawn-helper binaries must fail closed.
  await rm(releaseHelper);
  await rm(prebuildHelper);
  await assert.rejects(
    inspectUnpackedNativeResources({ resources, platform: 'darwin', arch: 'arm64', sourceRoot }),
    /Missing unpacked node-pty spawn-helper for darwin-arm64/,
  );

  // Replacing spawn-helper with a symlink must fail closed.
  await symlink(cli, releaseHelper);
  await assert.rejects(
    inspectUnpackedNativeResources({ resources, platform: 'darwin', arch: 'arm64', sourceRoot }),
    /Unpacked spawn-helper must be a regular file/,
  );
});
