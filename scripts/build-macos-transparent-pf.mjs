// Build the minimal macOS transparent PF + utun + dedicated-GID helper bundle.
import { execFileSync } from 'node:child_process';
import { chmod, copyFile, mkdir } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sourceDir = path.join(root, 'native/macos-transparent-pf');
const outDir = path.join(root, 'build/app-routing/macos-transparent-pf');
const binaryPath = path.join(outDir, 'EnvaraTransparentPF');
const daemonDest = path.join(outDir, 'root-daemon.mjs');

if (process.platform !== 'darwin') {
  console.log(JSON.stringify({ ok: true, skipped: true, reason: 'not-darwin' }));
  process.exit(0);
}

await mkdir(outDir, { recursive: true, mode: 0o755 });
execFileSync('clang', [
  '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror',
  '-Wno-deprecated-declarations',
  path.join(sourceDir, 'main.c'),
  '-framework', 'Security',
  '-o', binaryPath,
], { stdio: 'inherit' });
await chmod(binaryPath, 0o755);
await copyFile(path.join(sourceDir, 'root-daemon.mjs'), daemonDest);
await chmod(daemonDest, 0o644);
console.log(JSON.stringify({ ok: true, output: outDir, binary: binaryPath, daemon: daemonDest }));
