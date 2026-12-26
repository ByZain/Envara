// Build the x64 Windows privacy hook DLL (COM ILocation + WinRT Geolocator + Wi-Fi/TZ/GeoID).
// Mirrors scripts/build-windows-tun-router.mjs and requires Visual Studio 2022 MSVC x64 tools.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sourceDir = path.join(root, 'native/windows-privacy-hook');
const outDir = path.join(root, 'build/app-routing/win32/x64');
const binaryPath = path.join(outDir, 'EnvaraPrivacyHook.dll');
const arch = 'x64';

const hookSources = [
  'hook_config.cpp',
  'iat_hook.cpp',
  'fingerprint_hooks.cpp',
  'locale_identity_hooks.cpp',
  'dns_hooks.cpp',
  'link_hooks.cpp',
  'wifi_tz_hooks.cpp',
  'geo_com_winrt.cpp',
  'dllmain.cpp',
];

function fail(message) {
  throw new Error(message);
}

function parseArgs(argv) {
  let probePath = null;
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    if (arg === '--build-probe') {
      const value = argv[index + 1];
      if (!value || value.startsWith('--')) fail('--build-probe requires an output executable path.');
      probePath = path.resolve(value);
      index += 1;
    } else if (arg.startsWith('--build-probe=')) {
      const value = arg.slice('--build-probe='.length);
      if (!value) fail('--build-probe requires an output executable path.');
      probePath = path.resolve(value);
    } else {
      fail(`Unknown argument: ${arg}`);
    }
  }
  return { probePath };
}

function findVisualStudio() {
  const programFilesX86 = process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)';
  const vswhere = path.join(programFilesX86, 'Microsoft Visual Studio', 'Installer', 'vswhere.exe');
  if (!existsSync(vswhere)) fail(`vswhere.exe was not found at ${vswhere}.`);
  const result = spawnSync(vswhere, [
    '-latest',
    '-products', '*',
    '-requires', 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64',
    '-property', 'installationPath',
  ], { encoding: 'utf8', windowsHide: true });
  if (result.error || result.status !== 0) {
    fail(`vswhere.exe failed to locate Visual Studio 2022 MSVC x64 tools: ${result.error ? result.error.message : result.stderr || ''}`);
  }
  const installPath = (result.stdout || '').split(/\r?\n/).map(line => line.trim()).find(Boolean);
  if (!installPath) fail('Visual Studio 2022 with MSVC x64 tools was not found.');
  const vcvars = path.join(installPath, 'VC', 'Auxiliary', 'Build', 'vcvars64.bat');
  if (!existsSync(vcvars)) fail(`vcvars64.bat was not found at ${vcvars}.`);
  return vcvars;
}

function quote(arg) {
  return /[\s"&()^<>|]/.test(arg) ? `"${arg}"` : arg;
}

function runCl(vcvars, args, cwd) {
  const command = `"${vcvars}" && cl.exe ${args.map(quote).join(' ')}`;
  const result = spawnSync(process.env.ComSpec || 'cmd.exe', ['/d', '/s', '/c', `"${command}"`], {
    cwd,
    encoding: 'utf8',
    windowsVerbatimArguments: true,
    windowsHide: true,
    maxBuffer: 16 * 1024 * 1024,
  });
  if (result.error || result.status !== 0) {
    const output = `${result.stdout || ''}${result.stderr || ''}`.trim();
    if (output) process.stderr.write(`${output}\n`);
    fail(`cl.exe failed with exit code ${result.status ?? 'unknown'}: ${result.error ? result.error.message : ''}`);
  }
}

function checkPeX64(file) {
  const bytes = readFileSync(file);
  if (bytes.length < 0x40 || bytes.subarray(0, 2).toString() !== 'MZ') {
    fail(`Invalid Windows PE image: ${path.basename(file)}`);
  }
  const peOffset = bytes.readUInt32LE(0x3c);
  if (peOffset + 6 > bytes.length || bytes.readUInt32LE(peOffset) !== 0x4550 || bytes.readUInt16LE(peOffset + 4) !== 0x8664) {
    fail(`Expected an x64 Windows PE image: ${path.basename(file)}`);
  }
  return bytes;
}

function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex');
}

function describeBinary(file) {
  const bytes = checkPeX64(file);
  return { binary: file, bytes: statSync(file).size, sha256: sha256(bytes) };
}

const { probePath } = parseArgs(process.argv.slice(2));
const vcvars = findVisualStudio();
mkdirSync(outDir, { recursive: true });
if (probePath) mkdirSync(path.dirname(probePath), { recursive: true });

const objectsDir = mkdtempSync(path.join(os.tmpdir(), 'envara-privacy-hook-'));
try {
  const commonFlags = [
    '/nologo', '/O2', '/MT', '/EHsc', '/std:c++17', '/W3', '/DUNICODE', '/D_UNICODE',
  ];
  runCl(vcvars, [
    ...commonFlags,
    '/LD',
    `/I${sourceDir}`,
    `/Fe${binaryPath}`,
    ...hookSources.map(name => path.join(sourceDir, name)),
    '/link',
    'ole32.lib', 'oleaut32.lib', 'advapi32.lib', 'psapi.lib', 'runtimeobject.lib',
    'ws2_32.lib', 'iphlpapi.lib', 'user32.lib',
  ], objectsDir);

  const result = { ok: true, arch, ...describeBinary(binaryPath) };
  if (probePath) {
    runCl(vcvars, [
      ...commonFlags,
      path.join(sourceDir, 'probe.cpp'),
      `/Fe${probePath}`,
      '/link',
      '/DELAYLOAD:shell32.dll',
      'shell32.lib', 'delayimp.lib',
      'ole32.lib', 'oleaut32.lib', 'runtimeobject.lib', 'wlanapi.lib', 'locationapi.lib',
      'ws2_32.lib', 'iphlpapi.lib', 'user32.lib', 'advapi32.lib',
    ], objectsDir);
    result.probe = describeBinary(probePath);
  }
  console.log(JSON.stringify(result));
} finally {
  rmSync(objectsDir, { recursive: true, force: true });
}
