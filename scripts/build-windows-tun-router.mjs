// Build the zero-PF, zero-WinDivert Windows transparent Wintun + Job Object router:
//   - EnvaraWinTunRouter.exe (Go): sing-tun (embedded WHQL-signed Wintun) + gVisor
//     + Windows Job Object process attribution + TLS SNI/HTTP Host sniffing
//     + TUN route conflict watchdog + suspended non-elevated process spawner.
import { execFileSync } from 'node:child_process';
import { mkdir, stat } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sourceDir = path.join(root, 'native/windows-tun-router');
const arch = process.env.ENVARA_WIN_ARCH || (process.arch === 'arm64' ? 'arm64' : 'x64');
const goArch = arch === 'arm64' ? 'arm64' : 'amd64';
const outDir = path.join(root, 'build/app-routing/win32', arch);
const binaryPath = path.join(outDir, 'EnvaraWinTunRouter.exe');

await mkdir(outDir, { recursive: true });
execFileSync('go', [
  'build',
  '-tags', 'with_gvisor',
  '-trimpath',
  '-ldflags=-s -w',
  '-o', binaryPath,
  '.',
], {
  cwd: sourceDir,
  stdio: 'inherit',
  env: {
    ...process.env,
    GOOS: 'windows',
    GOARCH: goArch,
    CGO_ENABLED: '0',
  },
});

const info = await stat(binaryPath);
console.log(JSON.stringify({ ok: true, arch, output: outDir, binary: binaryPath, bytes: info.size }));
