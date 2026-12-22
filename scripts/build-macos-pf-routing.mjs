import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash, randomUUID } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { execFile as execFileCallback } from 'node:child_process';
import { promisify } from 'node:util';
import { access, copyFile, mkdir, readFile, readdir, rename, rm, writeFile } from 'node:fs/promises';
import { driverArtifacts, tarGzFiles, NODE_VERSION } from './prepare-playwright-driver.mjs';
import { PROXY_CORE_VERSION, PROXY_CORE_COMMIT, SOURCE_ARCHIVE_METADATA_POLICY, proxyCoreArtifacts } from './prepare-proxy-core.mjs';
import { inspectSourceArchive } from './source-archive.mjs';

const execute = promisify(execFileCallback);
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
async function fileDigest(filename) { const hash = createHash('sha256'); for await (const bytes of createReadStream(filename)) hash.update(bytes); return hash.digest('hex'); }
async function exists(filename) { try { await access(filename); return true; } catch { return false; } }

// Shared source-only contracts. Runtime modules are copied/hash-pinned payload
// files; dependency preparers are build inputs, not native compiler sources.
export const PF_RUNTIME_MODULE_FILES = Object.freeze(['helper.mjs', 'controller.mjs',
  'helper-production-native.mjs', 'notion-front-service.mjs', 'notion-socks-front.mjs', 'notion-socks-reader.mjs',
  'policy.mjs', 'stateless-verifier.mjs']);
export const PF_BUILD_DEPENDENCY_INPUTS = Object.freeze(['scripts/prepare-playwright-driver.mjs', 'scripts/prepare-proxy-core.mjs',
  'scripts/create-source-archive.mjs', 'scripts/source-archive.mjs']);

/** Build resources only. This never installs a helper, opens utun, or invokes PF. */
export async function buildMacOSPF({ root = ROOT, output = path.join(root, 'build/app-routing/macos-pf'),
  platform = process.platform, arch = process.arch, exec = execute } = {}) {
  if (platform !== 'darwin' || platform !== process.platform || arch !== process.arch) throw new Error('Build the PF helper on its native macOS architecture.');
  const source = path.join(root, 'native/macos-pf-routing');
  const fixtureNames = ['Entry.swift', 'FixtureRuntime.swift', 'FixtureProbe.swift', 'FixtureProtocol.swift', 'ProcessIdentity.swift'];
  const nativeInputs = [
    'Makefile',
    'native.h',
    'main.c',
    'launcher.c',
    'tunnel.c',
    'transport.c',
    'authorize-install.c',
    'pf-hook.c',
    'pf-hook.h',
    'pf-hook-abi.h',
    'pf-run-ledger.c',
    'pf-run-ledger.h',
    'pf-filter-command.c',
    'pf-filter-command.h',
    'pf-filter-transaction.c',
    'pf-filter-transaction.h',
    'app-command.c',
    'app-command.h',
    'app-control.c',
    'app-control.h',
    'app-ticket.c',
    'app-ticket.h',
    'app-registry.c',
    'app-registry.h',
    'app-supervisor.c',
    'app-supervisor.h',
    'gui-launch.m',
    'gui-launch.h',
    'launch-guardian.c',
    'launch-guardian.h',
    'app-family.c',
    'app-family.h',
    'pf-production-filter.c',
    'pf-production-filter.h',
    'app-native-factory.m',
    'app-native-factory.h',
    'app-keychain.m',
    'app-keychain.h',
    'journal-retirement.c',
    'journal-retirement.h',
    'app-scope-proof.c',
    'app-scope-proof.h',
    'app-transport.c',
    'app-transport.h',
    'transport-session.h',
    'notion-launch.m',
    'notion-launch.h',
    ...fixtureNames.map(name => 'fixture/' + name)];
  const sourceSnapshot = {};
  for (const name of [...nativeInputs, ...PF_RUNTIME_MODULE_FILES]) sourceSnapshot[path.join(source, name)] = await fileDigest(path.join(source, name));
  for (const name of ['scripts/build-macos-pf-routing.mjs', 'LICENSE', ...PF_BUILD_DEPENDENCY_INPUTS]) {
    sourceSnapshot[path.join(root, name)] = await fileDigest(path.join(root, name));
  }
  const stage = output + '.stage-' + randomUUID(), previous = output + '.previous-' + randomUUID();
  let moved = false;
  await mkdir(stage, { recursive: true, mode: 0o755 });
  try {
    const nodeArtifact = driverArtifacts(platform, arch);
    const cache = path.join(root, '.cache/pf-routing');
    await mkdir(cache, { recursive: true });
    const archivePath = path.join(cache, nodeArtifact.nodeArchiveSha256);
    if (!await exists(archivePath)) {
      const downloaded = await exec('/usr/bin/curl', ['--fail', '--location', '--silent', '--show-error',
        '--connect-timeout', '15', '--max-time', '180', nodeArtifact.nodeUrl], { encoding: null, maxBuffer: 100 * 1024 * 1024 });
      if (sha256(downloaded.stdout) !== nodeArtifact.nodeArchiveSha256) throw new Error('Pinned Node archive hash does not match.');
      await writeFile(archivePath, downloaded.stdout, { flag: 'wx', mode: 0o644 });
    }
    const nodeArchive = await readFile(archivePath);
    if (sha256(nodeArchive) !== nodeArtifact.nodeArchiveSha256) throw new Error('Cached Node archive hash does not match.');
    const files = tarGzFiles(nodeArchive);
    for (const [entry, name] of [[nodeArtifact.nodeArchiveExecutable, 'node'], [nodeArtifact.nodeArchiveLicense, 'node-LICENSE']]) {
      if (!files.has(entry)) throw new Error('Pinned Node archive is incomplete.');
      await writeFile(path.join(stage, name), files.get(entry), { flag: 'wx', mode: name === 'node' ? 0o755 : 0o644 });
    }
    files.clear();
    const nodeCheck = await exec(path.join(stage, 'node'), ['-p', 'JSON.stringify({version:process.version,platform:process.platform,arch:process.arch})'], { timeout: 15000 });
    const nodeInfo = JSON.parse(nodeCheck.stdout);
    if (nodeInfo.version !== 'v' + NODE_VERSION || nodeInfo.platform !== platform || nodeInfo.arch !== arch) throw new Error('Node runtime architecture/version mismatch.');
    const coreDir = path.join(root, 'build/proxy-core'), artifact = proxyCoreArtifacts(platform, arch);
    const core = JSON.parse(await readFile(path.join(coreDir, 'provenance.json'), 'utf8'));
    if (core.core !== 'mihomo' || core.version !== PROXY_CORE_VERSION || core.commit !== PROXY_CORE_COMMIT ||
        core.platform !== platform || core.arch !== arch || core.sha256?.archive !== artifact.archiveSha256 ||
        core.sha256?.sourceArchive !== artifact.sourceSha256) throw new Error('Mihomo provenance does not match the pinned native dependency.');
    if (core.source?.archiveMetadata?.policy !== SOURCE_ARCHIVE_METADATA_POLICY) throw new Error('Mihomo source archive requires clean metadata preparation.');
    for (const [name, hash, target] of [[artifact.binaryName, core.sha256.binary, 'mihomo'],
      [core.correspondingSource, core.sha256.correspondingSource, 'mihomo-corresponding-source.tar.gz'], ['LICENSE', core.sha256.license, 'mihomo-LICENSE']]) {
      await copyFile(path.join(coreDir, name), path.join(stage, target));
      if (await fileDigest(path.join(stage, target)) !== hash) throw new Error('Pinned Mihomo file hash does not match.');
    }
    await inspectSourceArchive(path.join(stage, 'mihomo-corresponding-source.tar.gz'));
    await copyFile(path.join(coreDir, 'SOURCE.md'), path.join(stage, 'mihomo-SOURCE.md'));
    const native = path.join(stage, 'envara-pf-native');
    await exec('/usr/bin/make', ['OUT=' + native], { cwd: source, timeout: 60000, maxBuffer: 1024 * 1024 });
    for (const name of PF_RUNTIME_MODULE_FILES) await copyFile(path.join(source, name), path.join(stage, name));
    await mkdir(path.join(stage, 'fixtures'), { mode: 0o755 });
    const fixtureSources = fixtureNames.map(name => path.join(source, 'fixture', name));
    await exec('/usr/bin/xcrun', ['swiftc', '-O', '-parse-as-library', '-target', arch === 'arm64' ? 'arm64-apple-macos13.0' : 'x86_64-apple-macos13.0',
      ...fixtureSources, '-o', path.join(stage, 'fixtures/EnvaraRoutingAcceptanceFixture')], { timeout: 60000, maxBuffer: 1024 * 1024 });
    const wrapper = '#!/bin/sh\nset -eu\nENVARA_PF_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)\nexec /usr/bin/env -i PATH=/usr/bin:/bin:/usr/sbin:/sbin "$ENVARA_PF_DIR/node" --no-addons --disable-proto=throw "$ENVARA_PF_DIR/helper.mjs" "$@"\n';
    await writeFile(path.join(stage, 'EnvaraPFHelper'), wrapper, { flag: 'wx', mode: 0o755 });
    await copyFile(path.join(root, 'LICENSE'), path.join(stage, 'LICENSE'));
    const inventory = ['node', 'node-LICENSE', 'mihomo', 'mihomo-LICENSE', 'mihomo-SOURCE.md', 'mihomo-corresponding-source.tar.gz',
      'envara-pf-native', ...PF_RUNTIME_MODULE_FILES, 'EnvaraPFHelper', 'LICENSE', 'fixtures/EnvaraRoutingAcceptanceFixture'];
    const digests = {};
    for (const name of inventory) digests[name] = await fileDigest(path.join(stage, name));
    const fixtureInputs = (await readdir(path.join(source, 'fixture'))).filter(name => name.endsWith('.swift')).sort();
    if (fixtureInputs.join('|') !== [...fixtureNames].sort().join('|')) throw new Error('PF fixture input inventory is ambiguous.');
    const nativeSourceFiles = {};
    for (const name of nativeInputs) nativeSourceFiles['native/macos-pf-routing/' + name] = await fileDigest(path.join(source, name));
    nativeSourceFiles['scripts/build-macos-pf-routing.mjs'] = await fileDigest(path.join(root, 'scripts/build-macos-pf-routing.mjs'));
    const manifest = { schema: 'envara.macos-pf-installation/v1', component: 'envara-pf-routing', version: '1', backend: 'pf-utun', platform, arch,
      ready: false, nativeAcceptance: false, node: { version: NODE_VERSION, archiveSha256: nodeArtifact.nodeArchiveSha256, source: nodeArtifact.nodeUrl },
      mihomo: { version: core.version, commit: core.commit, sourceArchiveSha256: artifact.sourceSha256 },
      files: digests, nativeSourceFiles };
    await writeFile(path.join(stage, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n', { flag: 'wx', mode: 0o644 });
    const executableFiles = new Set(['node', 'mihomo', 'envara-pf-native', 'EnvaraPFHelper', 'fixtures/EnvaraRoutingAcceptanceFixture']);
    const installFiles = [...Object.entries(digests), ['manifest.json', await fileDigest(path.join(stage, 'manifest.json'))]];
    // The installer resolves its held executable's own directory at runtime.
    // A build-machine path is neither a resource location nor a trust input.
    const header = '#define ENVARA_PF_INSTALL_MANIFEST_SHA256 ' + JSON.stringify(await fileDigest(path.join(stage, 'manifest.json'))) + '\n' +
      'typedef struct { const char *name; const char *sha256; unsigned int mode; } EnvaraPFInstallFile;\n' +
      'static const EnvaraPFInstallFile ENVARA_PF_INSTALL_FILES[] = {\n' + installFiles.map(([name, hash]) =>
        '{' + JSON.stringify(name) + ',' + JSON.stringify(hash) + ',' + (executableFiles.has(name) ? '0755' : '0644') + '}').join(',\n') +
      '\n};\n#define ENVARA_PF_INSTALL_FILE_COUNT (sizeof(ENVARA_PF_INSTALL_FILES)/sizeof(ENVARA_PF_INSTALL_FILES[0]))\n';
    const headerPath = path.join(stage, 'installer-manifest.h');
    await writeFile(headerPath, header, { flag: 'wx', mode: 0o600 });
    await exec('/usr/bin/clang', ['-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-I', stage,
      path.join(source, 'authorize-install.c'), '-framework', 'Security', '-o', path.join(stage, 'EnvaraPFInstall')], { timeout: 30000, maxBuffer: 1024 * 1024 });
    await rm(headerPath);
    await exec(native, ['fixture'], { timeout: 15000, maxBuffer: 1024 * 1024 });
    for (const [filename, initialDigest] of Object.entries(sourceSnapshot)) {
      if (await fileDigest(filename) !== initialDigest) throw new Error('PF source changed during the build; keep the previous complete payload.');
    }
    if (await exists(output)) { await rename(output, previous); moved = true; }
    await rename(stage, output);
    if (moved) await rm(previous, { recursive: true, force: true });
    return { output, helperPath: path.join(output, 'EnvaraPFHelper'), installerPath: path.join(output, 'EnvaraPFInstall'), manifest, systemInstalled: false, nativeAcceptance: false };
  } catch (error) {
    await rm(stage, { recursive: true, force: true });
    if (moved && !await exists(output)) await rename(previous, output);
    throw error;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try { const result = await buildMacOSPF(); console.log(JSON.stringify({ output: result.output, built: true, systemInstalled: false, nativeAcceptance: false })); }
  catch { console.error('PF resource build failed; no system installation or network activation was performed.'); process.exitCode = 1; }
}
