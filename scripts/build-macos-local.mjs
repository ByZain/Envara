// Fast local macOS Apple Silicon packaging for day-to-day testing.
// Reuses already-prepared native build/ artifacts, packs via electron-builder
// (preserving app.asar.unpacked permissions), ad-hoc signs the 9 Electron
// targets, verifies unpacked spawn-helper permissions and a real PTY spawn,
// and delivers release/Envara.app (plus optional --zip).
// For official GitHub Release artifacts (DMG + ZIP + full GUI acceptance),
// continue using `npm run dist:mac`.
import { createHash } from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { candidateSigningOptions, command, signingTargets, zipArchiveArguments } from './build-macos-release.mjs';
import { inspectUnpackedNativeResources } from './verify-package-resources.mjs';

const repository = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const adhocIdentity = Object.freeze({ mode: 'adhoc', identity: '-', team: null });

const REQUIRED_NATIVE_OUTPUTS = Object.freeze([
  { path: 'build/native/licenses/manifest.json', scripts: ['native:prepare'] },
  { path: 'build/claude-keychain/darwin-arm64/envara-claude-keychain', scripts: ['claude:keychain:prepare'] },
  { path: 'build/updater/darwin-arm64/EnvaraUpdater', scripts: ['updater:prepare'] },
  { path: 'build/backend/BrowseForge-sidecar', scripts: ['backend:prepare'] },
  { path: 'build/backend/playwright-driver/node', scripts: ['backend:prepare'] },
  { path: 'build/proxy-core/mihomo', scripts: ['proxy:prepare'] },
  { path: 'build/app-routing/macos/EnvaraAppRouting.app', scripts: ['routing:build:mac'] },
  { path: 'build/app-routing/macos-local/EnvaraPeerVerifier', scripts: ['routing:build:mac:local'] },
  { path: 'build/app-routing/macos-link-router/Contents/MacOS/EnvaraLinkRouter', scripts: ['routing:build:mac:link-router'] },
  { path: 'build/app-routing/macos-transparent-pf/EnvaraTransparentPF', scripts: ['routing:build:mac:transparent-pf'] },
  { path: 'build/app-routing/macos-transparent-pf/EnvaraTunRouter', scripts: ['routing:build:mac:transparent-pf'] },
  { path: 'build/package-resources/local-authorization', scripts: ['routing:build:mac:pf', 'routing:prepare:mac:package'] },
]);

export function parseLocalBuildArgs(argv) {
  const options = { prepare: false, skipFrontend: false, zip: false, zipOnly: false, help: false };
  for (const arg of argv) {
    if (arg === '--prepare') options.prepare = true;
    else if (arg === '--skip-frontend') options.skipFrontend = true;
    else if (arg === '--zip') options.zip = true;
    else if (arg === '--zip-only') { options.zip = true; options.zipOnly = true; }
    else if (arg === '--help' || arg === '-h') options.help = true;
    else throw new Error(`Unknown option: ${arg}`);
  }
  return options;
}

async function isPFAuthorizationPackageCurrent(root) {
  const sourceManifest = path.join(root, 'build/app-routing/macos-pf/manifest.json');
  let sourceBytes;
  try { sourceBytes = await fs.readFile(sourceManifest); }
  catch (error) { if (error.code === 'ENOENT') return false; throw error; }
  const hash = createHash('sha256').update(sourceBytes).digest('hex');
  const packagedManifest = path.join(
    root,
    'build/package-resources/local-authorization',
    `EnvaraPFAuthorization-${hash.slice(0, 12)}.app`,
    'Contents/Resources/app-routing/macos-pf/manifest.json',
  );
  try {
    const packagedBytes = await fs.readFile(packagedManifest);
    return createHash('sha256').update(packagedBytes).digest('hex') === hash;
  } catch (error) {
    if (error.code === 'ENOENT' || error.code === 'ENOTDIR') return false;
    throw error;
  }
}

export async function missingPreparationScripts(root, { force = false } = {}) {
  const scripts = [];
  const add = name => { if (!scripts.includes(name)) scripts.push(name); };
  for (const item of REQUIRED_NATIVE_OUTPUTS) {
    let present = false;
    if (!force) {
      try { await fs.lstat(path.join(root, item.path)); present = true; }
      catch (error) { if (error.code !== 'ENOENT') throw error; }
    }
    if (!present) for (const script of item.scripts) add(script);
  }
  if (!force && !scripts.includes('routing:prepare:mac:package')) {
    const hasBuiltPF = await fs.lstat(path.join(root, 'build/app-routing/macos-pf/manifest.json')).then(() => true, () => false);
    if (hasBuiltPF && !(await isPFAuthorizationPackageCurrent(root))) add('routing:prepare:mac:package');
  }
  return scripts;
}

async function ensureSpawnHelperPermissions(directory) {
  let entries;
  try { entries = await fs.readdir(directory, { withFileTypes: true }); }
  catch (error) { if (error.code === 'ENOENT') return; throw error; }
  for (const entry of entries) {
    const full = path.join(directory, entry.name);
    if (entry.isDirectory()) await ensureSpawnHelperPermissions(full);
    else if (entry.isFile() && entry.name === 'spawn-helper') await fs.chmod(full, 0o755);
  }
}

async function assertNotRunning(targetApp, run) {
  const result = await run('/bin/ps', ['-axo', 'pid=,comm='], {
    timeout: 10000,
    env: { PATH: '/usr/bin:/bin', LANG: 'C', LC_ALL: 'C' },
  });
  if (result.code !== 0) throw new Error('Unable to inspect running processes.');
  const executable = path.join(targetApp, 'Contents/MacOS/Envara');
  for (const line of result.stdout.split('\n')) {
    if (line.includes(executable)) {
      throw new Error(`检测到 ${targetApp} 正在运行，请先退出后再打包。`);
    }
  }
}

function field(text, name) {
  const lines = text.split(/\r?\n/).filter(line => line.startsWith(`${name}=`));
  if (lines.length !== 1) throw new Error(`Missing or ambiguous signing field: ${name}`);
  return lines[0].slice(name.length + 1);
}

async function adhocSignApp(app, workDir, run) {
  const checked = async (cmd, args) => {
    const result = await run(cmd, args);
    if (result.code !== 0) throw new Error(`${path.basename(cmd)} failed (${result.code}): ${result.stderr.trim()}`);
    return result;
  };
  for (const [index, relative] of signingTargets.entries()) {
    const bundle = path.resolve(app, relative);
    const display = await checked('/usr/bin/codesign', ['--display', '--verbose=4', bundle]);
    const text = display.stdout + display.stderr;
    const flagsMatch = text.match(/^CodeDirectory.*flags=(0x[A-Fa-f0-9]+)/m);
    if (!flagsMatch) throw new Error(`Missing signing flags for ${relative}`);
    const identifier = relative === '.' ? 'io.envara.desktop' : field(text, 'Identifier');
    const entitlements = (await checked('/usr/bin/codesign', ['--display', '--entitlements', '-', '--xml', bundle])).stdout.trim();
    const { args } = candidateSigningOptions(adhocIdentity, Number(flagsMatch[1]), identifier);
    if (entitlements) {
      const entitlementsPath = path.join(workDir, `entitlements-${index}.plist`);
      await fs.writeFile(entitlementsPath, `${entitlements}\n`, { mode: 0o600 });
      args.push('--entitlements', entitlementsPath);
    }
    await checked('/usr/bin/codesign', [...args, bundle]);
  }
  await checked('/usr/bin/codesign', ['--verify', '--deep', '--strict', app]);
}

async function verifyPackagedPtySpawn(app, run) {
  const executable = path.join(app, 'Contents/MacOS/Envara');
  const ptyPath = path.join(app, 'Contents/Resources/app.asar/node_modules/node-pty');
  const script = `
    const pty = require(${JSON.stringify(ptyPath)});
    const term = pty.spawn('/bin/sh', ['-c', 'printf ENVARA_LOCAL_PTY_OK'], { cols: 80, rows: 24 });
    let out = '';
    term.onData(chunk => { out += chunk; });
    term.onExit(() => {
      if (!out.includes('ENVARA_LOCAL_PTY_OK')) { console.error('PTY_OUTPUT_MISSING'); process.exit(1); }
      console.log('PTY_SMOKE_OK');
      process.exit(0);
    });
  `;
  const result = await run(executable, ['-e', script], {
    timeout: 15000,
    env: { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', HOME: os.homedir(), ELECTRON_RUN_AS_NODE: '1' },
  });
  if (result.code !== 0 || !result.stdout.includes('PTY_SMOKE_OK')) {
    throw new Error(`Packaged PTY smoke check failed: ${(result.stderr || result.stdout).trim()}`);
  }
}

export async function buildMacLocal({ root = repository, outputApp = null, prepare = false, skipFrontend = false, zip = false, zipOnly = false, run = command } = {}) {
  if (process.platform !== 'darwin' || process.arch !== 'arm64') {
    throw new Error('Local macOS packaging currently supports Apple Silicon macOS only.');
  }
  const startedAt = Date.now();
  const buildEnv = { ...process.env, CSC_IDENTITY_AUTO_DISCOVERY: 'false', COPYFILE_DISABLE: '1', DITTONORSRC: '1' };
  const checked = async (cmd, args, options = {}) => {
    const result = await run(cmd, args, { cwd: root, env: buildEnv, ...options });
    if (result.code !== 0) {
      throw new Error(`${path.basename(cmd)} ${args.join(' ')} failed (${result.code}): ${result.stderr.trim() || result.stdout.trim()}`);
    }
    return result;
  };
  const targetApp = outputApp ? path.resolve(outputApp) : path.join(root, 'release', 'Envara.app');
  const releaseDir = path.dirname(targetApp);
  const produceZip = zip || zipOnly;
  if (!zipOnly) await assertNotRunning(targetApp, run);
  await ensureSpawnHelperPermissions(path.join(root, 'node_modules/node-pty'));

  const prepScripts = await missingPreparationScripts(root, { force: prepare });
  for (const script of prepScripts) await checked('npm', ['run', script]);

  const clientIndex = path.join(root, 'dist/client/index.html');
  let hasFrontend = false;
  try { await fs.lstat(clientIndex); hasFrontend = true; } catch {}
  if (!skipFrontend || !hasFrontend) await checked('npm', ['run', 'build']);

  const pkg = JSON.parse(await fs.readFile(path.join(root, 'package.json'), 'utf8'));
  const stageRoot = await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(), 'envara-local-mac-')));
  const stageOut = path.join(stageRoot, 'out');
  await fs.mkdir(stageOut, { mode: 0o700 });
  try {
    const localBuildConfig = { ...pkg.build };
    delete localBuildConfig.beforePack;
    localBuildConfig.directories = { ...localBuildConfig.directories, output: stageOut };
    localBuildConfig.mac = { ...localBuildConfig.mac, identity: null, notarize: false };
    const configPath = path.join(stageRoot, 'builder-local.json');
    await fs.writeFile(configPath, JSON.stringify(localBuildConfig, null, 2), { mode: 0o600 });

    await checked(path.join(root, 'node_modules/.bin/electron-builder'), ['--mac', '--arm64', '--dir', '--config', configPath]);
    const stagedApp = path.join(stageOut, 'mac-arm64/Envara.app');
    await adhocSignApp(stagedApp, stageRoot, (cmd, args) => run(cmd, args, { cwd: root, env: buildEnv }));
    const unpacked = await inspectUnpackedNativeResources({
      resources: path.join(stagedApp, 'Contents/Resources'),
      platform: 'darwin',
      arch: 'arm64',
      sourceRoot: root,
    });
    await verifyPackagedPtySpawn(stagedApp, run);

    await fs.mkdir(releaseDir, { recursive: true });
    let zipSource = stagedApp;
    if (!zipOnly) {
      await assertNotRunning(targetApp, run);
      const backupApp = path.join(releaseDir, `.Envara.app.prev-${process.pid}`);
      let hadPrevious = false;
      try { await fs.lstat(targetApp); hadPrevious = true; } catch {}
      if (hadPrevious) await fs.rename(targetApp, backupApp);
      try {
        try {
          await fs.rename(stagedApp, targetApp);
        } catch (error) {
          if (error.code !== 'EXDEV') throw error;
          await checked('/usr/bin/ditto', ['--noqtn', '--norsrc', '--noextattr', stagedApp, targetApp]);
        }
        if (hadPrevious) await fs.rm(backupApp, { recursive: true, force: true });
      } catch (error) {
        if (hadPrevious) {
          await fs.rm(targetApp, { recursive: true, force: true }).catch(() => {});
          await fs.rename(backupApp, targetApp).catch(() => {});
        }
        throw error;
      }
      zipSource = targetApp;
    }

    let zipPath = null;
    if (produceZip) {
      const shortCommit = (await checked('git', ['rev-parse', '--short', 'HEAD'])).stdout.trim();
      const dirty = Boolean((await checked('git', ['status', '--porcelain'])).stdout.trim());
      const suffix = dirty ? `${shortCommit}-dirty` : shortCommit;
      zipPath = path.join(releaseDir, `Envara-${pkg.version}-mac-arm64-local-${suffix}.zip`);
      const tempZip = path.join(stageRoot, path.basename(zipPath));
      await checked('/usr/bin/ditto', zipArchiveArguments(zipSource, tempZip));
      try {
        await fs.rename(tempZip, zipPath);
      } catch (error) {
        if (error.code !== 'EXDEV') throw error;
        await fs.copyFile(tempZip, zipPath);
      }
    }

    return {
      ok: true,
      mode: 'local-adhoc',
      version: pkg.version,
      ...(!zipOnly ? { app: targetApp } : {}),
      ...(zipPath ? { zip: zipPath } : {}),
      preparedNative: prepScripts,
      unpackedSpawnHelpers: unpacked.spawnHelpers,
      ptySmokePassed: true,
      durationMs: Date.now() - startedAt,
    };
  } finally {
    await fs.rm(stageRoot, { recursive: true, force: true });
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    const options = parseLocalBuildArgs(process.argv.slice(2));
    if (options.help) {
      console.log('Usage: npm run dist:mac:local -- [--prepare] [--skip-frontend] [--zip] [--zip-only]');
    } else {
      console.log(JSON.stringify(await buildMacLocal(options), null, 2));
    }
  } catch (error) {
    console.error(JSON.stringify({ ok: false, error: error.message }));
    process.exitCode = 1;
  }
}
