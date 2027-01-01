import fsPromises from 'node:fs/promises';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFile as execFileCallback } from 'node:child_process';
import { promisify } from 'node:util';

const execFile = promisify(execFileCallback);

const MSIX_PATTERN = /^(?<root>.+?\\WindowsApps)\\(?<packageName>[A-Za-z0-9._-]+)_(?<version>\d+(?:\.\d+){1,3})_(?<arch>x64|arm64|x86|neutral)_(?<resourceId>[A-Za-z0-9._-]*)_(?<publisherId>[a-z0-9]{13})\\(?<relativePath>.+)$/i;
const SQUIRREL_PATTERN = /^(?<appRoot>.+?)\\app-(?<version>\d+(?:\.\d+){1,3})\\(?<relativePath>.+)$/i;
const SQUIRREL_DIRECTORY_PATTERN = /^app-(\d+(?:\.\d+){1,3})$/i;

export function compareDottedVersions(left, right) {
  const leftParts = String(left ?? '').trim().split('.').map((part) => {
    const value = Number.parseInt(part, 10);
    return Number.isFinite(value) ? value : 0;
  });
  const rightParts = String(right ?? '').trim().split('.').map((part) => {
    const value = Number.parseInt(part, 10);
    return Number.isFinite(value) ? value : 0;
  });
  const length = Math.max(leftParts.length, rightParts.length);
  for (let index = 0; index < length; index += 1) {
    const leftValue = leftParts[index] ?? 0;
    const rightValue = rightParts[index] ?? 0;
    if (leftValue !== rightValue) return leftValue > rightValue ? 1 : -1;
  }
  return 0;
}

export function parseWindowsVersionedExecutable(targetPath) {
  if (typeof targetPath !== 'string') return null;
  const normalized = targetPath.replace(/\//g, '\\').trim();
  const msix = MSIX_PATTERN.exec(normalized);
  if (msix) {
    const { root, packageName, version, arch, resourceId, publisherId, relativePath } = msix.groups;
    return {
      kind: 'msix',
      root,
      packageName,
      version,
      arch,
      resourceId,
      publisherId,
      packageFamily: `${packageName}_${publisherId}`,
      relativePath,
      stableKey: `msix:${packageName.toLowerCase()}|${publisherId.toLowerCase()}|${arch.toLowerCase()}|${relativePath.toLowerCase()}`,
    };
  }
  const squirrel = SQUIRREL_PATTERN.exec(normalized);
  if (squirrel) {
    const { appRoot, version, relativePath } = squirrel.groups;
    return {
      kind: 'squirrel',
      appRoot,
      version,
      relativePath,
      stableKey: `squirrel:${appRoot.toLowerCase()}|${relativePath.toLowerCase()}`,
    };
  }
  return null;
}

function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

export function stableWindowsApplicationIdentity(targetPath) {
  const parsed = parseWindowsVersionedExecutable(targetPath);
  if (!parsed) return null;
  return `${parsed.kind}:${sha256(parsed.stableKey)}`;
}

export function matchesWindowsApplicationIdentity(stored, local) {
  if (stored?.identity && local?.identity && stored.identity === local.identity) return true;
  const storedPath = stored?.executablePath || stored?.path;
  const localPath = local?.executablePath || local?.path;
  const storedParsed = parseWindowsVersionedExecutable(storedPath);
  const localParsed = parseWindowsVersionedExecutable(localPath);
  return Boolean(
    storedParsed &&
      localParsed &&
      storedParsed.kind === localParsed.kind &&
      storedParsed.stableKey === localParsed.stableKey,
  );
}

async function defaultQueryAppxInstallLocation(parsed) {
  const { stdout } = await execFile(
    'powershell.exe',
    [
      '-NoProfile',
      '-NonInteractive',
      '-Command',
      '(Get-AppxPackage -Name $env:ENVARA_APPX_NAME | Where-Object { $_.PackageFamilyName -ieq $env:ENVARA_APPX_FAMILY } | Sort-Object { [version]$_.Version } -Descending | Select-Object -First 1).InstallLocation',
    ],
    {
      env: {
        ...process.env,
        ENVARA_APPX_NAME: parsed.packageName,
        ENVARA_APPX_FAMILY: parsed.packageFamily,
      },
      timeout: 5000,
    },
  );
  return String(stdout ?? '').trim();
}

async function pathExists(fs, targetPath) {
  try {
    await fs.access(targetPath);
    return true;
  } catch {
    return false;
  }
}

function entryName(entry) {
  return typeof entry === 'string' ? entry : entry?.name;
}

function isDirectoryEntry(entry) {
  return typeof entry === 'string' ? true : typeof entry?.isDirectory !== 'function' || entry.isDirectory();
}

function sameMsixApplication(left, right, { includeResourceId = true } = {}) {
  if (!left || !right || left.kind !== 'msix' || right.kind !== 'msix') return false;
  if (left.packageName.toLowerCase() !== right.packageName.toLowerCase()) return false;
  if (left.arch.toLowerCase() !== right.arch.toLowerCase()) return false;
  if (left.publisherId.toLowerCase() !== right.publisherId.toLowerCase()) return false;
  if (includeResourceId && left.resourceId.toLowerCase() !== right.resourceId.toLowerCase()) return false;
  return true;
}

export async function resolveWindowsVersionedExecutable(targetPath, options = {}) {
  const fs = options.fs ?? fsPromises;
  const queryAppxInstallLocation = options.queryAppxInstallLocation ?? defaultQueryAppxInstallLocation;

  if (typeof targetPath !== 'string' || !targetPath.trim()) return targetPath;
  if (await pathExists(fs, targetPath)) return targetPath;

  const parsed = parseWindowsVersionedExecutable(targetPath);
  if (!parsed) return targetPath;

  if (parsed.kind === 'msix') {
    let best = null;
    try {
      const entries = await fs.readdir(parsed.root, { withFileTypes: true });
      for (const entry of entries) {
        if (!isDirectoryEntry(entry)) continue;
        const name = entryName(entry);
        if (!name) continue;
        const candidatePath = path.win32.join(parsed.root, name, parsed.relativePath);
        const candidate = parseWindowsVersionedExecutable(candidatePath);
        if (!sameMsixApplication(candidate, parsed)) continue;
        if (!(await pathExists(fs, candidatePath))) continue;
        if (!best || compareDottedVersions(candidate.version, best.parsed.version) > 0) {
          best = { parsed: candidate, targetPath: candidatePath };
        }
      }
    } catch {
      // WindowsApps commonly rejects directory listing; fall through to Appx lookup.
    }
    if (best) return best.targetPath;

    let installLocation;
    try {
      installLocation = await queryAppxInstallLocation(parsed);
    } catch {
      return targetPath;
    }
    if (typeof installLocation !== 'string' || !installLocation.trim()) return targetPath;
    installLocation = installLocation.trim();

    const candidatePath = path.win32.join(installLocation, parsed.relativePath);
    const queried = parseWindowsVersionedExecutable(candidatePath);
    if (!sameMsixApplication(queried, parsed, { includeResourceId: false })) return targetPath;
    if (!(await pathExists(fs, candidatePath))) return targetPath;
    return candidatePath;
  }

  if (parsed.kind === 'squirrel') {
    let entries;
    try {
      entries = await fs.readdir(parsed.appRoot, { withFileTypes: true });
    } catch {
      return targetPath;
    }

    const directories = [];
    for (const entry of entries) {
      if (!isDirectoryEntry(entry)) continue;
      const name = entryName(entry);
      if (typeof name !== 'string') continue;
      const match = SQUIRREL_DIRECTORY_PATTERN.exec(name);
      if (!match) continue;
      directories.push({ name, version: match[1] });
    }
    directories.sort((left, right) => compareDottedVersions(right.version, left.version));

    for (const directory of directories) {
      const candidatePath = path.win32.join(parsed.appRoot, directory.name, parsed.relativePath);
      if (await pathExists(fs, candidatePath)) return candidatePath;
    }
    return targetPath;
  }

  return targetPath;
}