import path from 'node:path';
import os from 'node:os';
import { execFile } from 'node:child_process';
import { lstat, open, opendir, readFile, realpath } from 'node:fs/promises';
import { inspectLocalApplication } from './application-service.mjs';
import { inspectApplicationCompatibility } from './application-compatibility.mjs';

const supported = platform => ['darwin', 'win32'].includes(platform);
const invalid = () => Object.assign(new Error('本地软件列表的查询参数无效。'), { code: 'APPLICATION_CATALOG_INVALID_QUERY' });
const contained = (root, filename) => {
  const relative = path.relative(root, filename);
  return relative === '' || (!relative.startsWith(`..${path.sep}`) && relative !== '..' && !path.isAbsolute(relative));
};
const validPath = value => typeof value === 'string' && path.isAbsolute(value) && value.length <= 8192 && !/[\0\r\n]/.test(value);

/** Windows installation folders also hold executables nobody launches directly:
 * uninstallers, installers, updaters, crash reporters and helper processes.
 * They are omitted by file name. The list is conservative: anything not
 * clearly auxiliary stays listed, and selection is re-inspected anyway. */
const WINDOWS_AUXILIARY_EXECUTABLE = new RegExp('^(?:' + [
  'unins\\d*', 'uninst(?:all(?:er)?)?\\d*(?:[-_ ].*)?', '.*[-_ ]uninstall(?:er)?', 'setup(?:[-_ ].*)?', '.*[-_ ]?setup', 'install(?:er)?', '.*[-_ ]installer',
  'update', 'updater', '.*[-_ ]?update(?:r|check)?(?:32|64)?', 'squirrel', 'maintenancetool',
  'crashpad_handler', '.*crash[-_ ]?(?:handler|report(?:er)?|pad)', '.*[-_ ]?reporter', 'werfault',
  '.*[-_ ]?helper', '.*[-_ ]service', 'elevation_service', 'notification_helper', '.*subprocess',
  'vc_?redist.*', '.*redist', 'dxsetup', 'dotnet', 'node', 'python[w0-9.]*', 'java[w]?', 'msedgewebview2',
].join('|') + ')\\.exe$', 'i');

export const windowsAuxiliaryExecutable = name => WINDOWS_AUXILIARY_EXECUTABLE.test(name);

// Folders of Windows itself and shared runtimes under Program Files. They hold
// system services and components, not applications a user attaches, and they
// are large enough to exhaust the bounded scan before real applications.
const WINDOWS_COMPONENT_DIRECTORIES = new Set(['common files', 'internet explorer', 'microsoft update health tools', 'modifiablewindowsapps',
  'msbuild', 'reference assemblies', 'uninstall information', 'windows defender', 'windows defender advanced threat protection',
  'windows mail', 'windows media player', 'windows multimedia platform', 'windows nt', 'windows photo viewer', 'windows portable devices',
  'windows security', 'windows sidebar', 'windowsapps', 'windowspowershell', 'windows kits', 'wsl', 'dotnet', 'microsoft.net', 'packagemanagement']);

export const windowsComponentDirectory = name => WINDOWS_COMPONENT_DIRECTORIES.has(String(name).toLowerCase());

/** PE optional-header subsystem of a Windows executable header, or null.
 * 2 is a desktop (GUI) program and 3 a console program. */
export function peSubsystem(header) {
  if (!Buffer.isBuffer(header) || header.length < 0x40 || header.readUInt16LE(0) !== 0x5a4d) return null;
  const pe = header.readUInt32LE(0x3c);
  if (pe + 24 + 70 > header.length || header.readUInt32LE(pe) !== 0x00004550) return null;
  const optional = pe + 24, magic = header.readUInt16LE(optional);
  if (magic !== 0x10b && magic !== 0x20b) return null;
  return header.readUInt16LE(optional + 68);
}

// Attached applications are desktop programs. Console tools (Git's usr\bin,
// runtimes, CLIs) fill Program Files and crowd real applications out of the
// bounded scan, so only GUI-subsystem executables are listed on Windows.
async function windowsDesktopExecutable(filename) {
  let handle;
  try {
    handle = await open(filename, 'r');
    const header = Buffer.alloc(4096), { bytesRead } = await handle.read(header, 0, header.length, 0);
    return peSubsystem(header.subarray(0, bytesRead)) === 2;
  } catch { return false; }
  finally { await handle?.close().catch(() => {}); }
}

/** Fixed installation roots only; renderer requests cannot select a scan directory. */
export function localApplicationRoots({ platform = process.platform, home = os.homedir(), environment = process.env } = {}) {
  if (platform === 'darwin') return ['/Applications', path.join(home, 'Applications')].filter(validPath);
  if (platform === 'win32') return [...new Set([
    environment.LOCALAPPDATA && path.join(environment.LOCALAPPDATA, 'Programs'),
    environment.LOCALAPPDATA && path.join(environment.LOCALAPPDATA, 'AnthropicClaude'),
    environment.ProgramFiles,
    environment['ProgramFiles(x86)'],
  ].filter(validPath))];
  return [];
}

const APPX_CACHE_MS = 60000;
let appxPackageCache = null;

/** Read-only query of non-system Windows MSIX/Appx packages (e.g. Claude Desktop, Codex). */
async function queryWindowsAppxPackages() {
  if (appxPackageCache && Date.now() - appxPackageCache.at < APPX_CACHE_MS) return appxPackageCache.items;
  const script = "Get-AppxPackage | Where-Object { $_.InstallLocation -and -not $_.IsFramework -and -not $_.IsResourcePackage -and $_.SignatureKind -ne 'System' -and $_.Name -notmatch '^(Microsoft\\.|MicrosoftWindows\\.|MicrosoftCorporationII\\.|Windows\\.)' } | Select-Object Name, InstallLocation | ConvertTo-Json -Compress";
  try {
    const stdout = await new Promise((resolve, reject) =>
      execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', script],
        { timeout: 3500, maxBuffer: 2 * 1024 * 1024, windowsHide: true },
        (err, out) => err ? reject(err) : resolve(String(out ?? ''))));
    const trimmed = stdout.trim();
    const parsed = trimmed ? JSON.parse(trimmed) : [];
    const list = (Array.isArray(parsed) ? parsed : [parsed])
      .filter(item => item && typeof item.InstallLocation === 'string' && validPath(item.InstallLocation))
      .map(item => ({ name: typeof item.Name === 'string' ? item.Name : '', installLocation: item.InstallLocation }));
    appxPackageCache = { at: Date.now(), items: list };
    return list;
  } catch {
    return appxPackageCache?.items ?? [];
  }
}

/** Extract user-visible desktop application executables & friendly DisplayName from an MSIX AppxManifest.xml. */
export function parseAppxManifestApplications(xmlText) {
  if (typeof xmlText !== 'string' || !xmlText) return [];
  const pkgDisplayMatch = /<Properties[\s\S]*?<DisplayName>([^<]+)<\/DisplayName>/i.exec(xmlText);
  const pkgDisplay = pkgDisplayMatch?.[1]?.trim() ?? '';
  const cleanDisplay = value => {
    const text = String(value ?? '').trim();
    if (!text || /^ms-resource:/i.test(text) || text.length > 128 || /[\0\r\n]/.test(text)) return '';
    return text;
  };
  const fallbackName = cleanDisplay(pkgDisplay);
  const results = [];
  const seen = new Set();
  const appRegex = /<Application\b([^>]*)>([\s\S]*?)<\/Application>/gi;
  let match;
  while ((match = appRegex.exec(xmlText)) !== null) {
    const attrs = match[1] ?? '', body = match[2] ?? '';
    const exeMatch = /\bExecutable="([^"]+)"/i.exec(attrs);
    if (!exeMatch) continue;
    if (/\bAppListEntry="none"/i.test(body)) continue;
    const relExe = exeMatch[1].trim();
    if (!relExe || !/\.exe$/i.test(relExe) || path.isAbsolute(relExe) || relExe.includes('..') || /[\0\r\n]/.test(relExe)) continue;
    const key = relExe.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    const veDisplayMatch = /<uap:VisualElements\b[^>]*\bDisplayName="([^"]+)"/i.exec(body)
      ?? /<VisualElements\b[^>]*\bDisplayName="([^"]+)"/i.exec(body);
    const displayName = cleanDisplay(veDisplayMatch?.[1]) || fallbackName;
    results.push({ executable: relExe, displayName });
  }
  return results;
}

function queryOptions(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).some(key => !['query', 'limit'].includes(key))) throw invalid();
  const query = value.query ?? '', limit = value.limit ?? 200;
  if (typeof query !== 'string' || query.length > 256 || /[\0\r\n]/.test(query) || !Number.isSafeInteger(limit) || limit < 1 || limit > 500) throw invalid();
  return { query: query.trim().normalize('NFKC').toLowerCase(), limit };
}

async function bundleIsBounded(bundle) {
  for (const suffix of ['Contents', 'Contents/MacOS']) {
    const directory = path.join(bundle, suffix), info = await lstat(directory);
    if (!info.isDirectory() || info.isSymbolicLink() || !contained(bundle, await realpath(directory))) return false;
  }
  const metadata = path.join(bundle, 'Contents/Info.plist'), info = await lstat(metadata);
  return info.isFile() && !info.isSymbolicLink() && info.size > 0 && info.size <= 1024 * 1024 && contained(bundle, await realpath(metadata));
}

/** Read-only, bounded discovery. Selection is re-inspected by ApplicationService before binding/launch. */
export class LocalApplicationCatalog {
  constructor({ platform = process.platform, roots, inspectApplication = inspectLocalApplication,
    inspectCompatibility = inspectApplicationCompatibility, desktopExecutable = windowsDesktopExecutable,
    windowsAppxPackages,
    cacheMs = 15000, timeoutMs = 4000, maxEntries = 4096, maxDirectories = platform === 'win32' ? 512 : 256, maxCandidates = 750, now = Date.now } = {}) {
    const usingDefaultRoots = roots === undefined;
    const resolvedRoots = usingDefaultRoots ? localApplicationRoots({ platform }) : roots;
    if (!Array.isArray(resolvedRoots) || resolvedRoots.length > 8 || resolvedRoots.some(root => !validPath(root)) || typeof inspectApplication !== 'function' || typeof inspectCompatibility !== 'function' || typeof now !== 'function' ||
        ![cacheMs, timeoutMs, maxEntries, maxDirectories, maxCandidates].every(value => Number.isSafeInteger(value) && value > 0) ||
        cacheMs > 60000 || timeoutMs > 10000 || maxEntries > 8192 || maxDirectories > 512 || maxCandidates > 1000) throw invalid();
    this.desktopExecutable = desktopExecutable;
    this.windowsAppxPackages = typeof windowsAppxPackages === 'function'
      ? windowsAppxPackages
      : (platform === 'win32' && usingDefaultRoots ? queryWindowsAppxPackages : null);
    this.platform = platform; this.roots = [...new Set(resolvedRoots)]; this.inspectApplication = inspectApplication; this.inspectCompatibility = inspectCompatibility;
    this.cacheMs = cacheMs; this.timeoutMs = timeoutMs; this.maxEntries = maxEntries; this.maxDirectories = maxDirectories;
    this.maxCandidates = maxCandidates; this.now = now; this.cached = null; this.pending = null;
  }

  async list(input = {}) {
    const { query, limit } = queryOptions(input);
    if (!supported(this.platform)) return { applications: [], platform: this.platform, available: false, scanComplete: true, truncated: false };
    if (!this.cached || this.now() - this.cached.at >= this.cacheMs) {
      this.pending ??= this.scan().then(value => { this.cached = { ...value, at: this.now() }; return this.cached; }).finally(() => { this.pending = null; });
      await this.pending;
    }
    const matches = this.cached.applications.filter(item => !query || `${item.name}\n${path.basename(item.path)}`.normalize('NFKC').toLowerCase().includes(query));
    return { applications: matches.slice(0, limit).map(item => ({ ...item, compatibility: { ...item.compatibility } })), platform: this.platform, available: true,
      scanComplete: this.cached.scanComplete, truncated: !this.cached.scanComplete || matches.length > limit };
  }

  /** Whether the last scan listed this exact bundle; never scans. */
  knows(target) { return validPath(target) && this.cached?.applications.some(item => item.path === target) === true; }

  async scanWindowsAppx(applications, identities, paths) {
    if (this.platform !== 'win32' || typeof this.windowsAppxPackages !== 'function') return;
    let packages;
    try { packages = await this.windowsAppxPackages(); } catch { return; }
    if (!Array.isArray(packages)) return;
    for (const pkg of packages.slice(0, 64)) {
      const installDir = pkg?.installLocation;
      if (!validPath(installDir)) continue;
      try {
        const rootCanonical = await realpath(installDir);
        const manifestPath = path.join(rootCanonical, 'AppxManifest.xml');
        const mStat = await lstat(manifestPath);
        if (!mStat.isFile() || mStat.isSymbolicLink() || mStat.size > 1024 * 1024) continue;
        const xml = await readFile(manifestPath, 'utf8');
        const entries = parseAppxManifestApplications(xml);
        for (const entry of entries) {
          const exePath = path.join(rootCanonical, entry.executable);
          const exeName = path.basename(exePath);
          if (windowsAuxiliaryExecutable(exeName)) continue;
          const item = await lstat(exePath);
          if (!item.isFile() || item.isSymbolicLink()) continue;
          if (!await this.desktopExecutable(exePath)) continue;
          const canonical = await realpath(exePath);
          if (!contained(rootCanonical, canonical)) continue;
          const inspected = await this.inspectApplication(canonical, { platform: 'win32' });
          if (!validPath(inspected.path) || !validPath(inspected.executablePath) || !contained(rootCanonical, inspected.path) ||
              typeof inspected.identity !== 'string' || inspected.identity.length > 300 || !/^(bundle:[A-Za-z0-9._-]+|path:[a-f0-9]{64}|msix:[a-f0-9]{64}|squirrel:[a-f0-9]{64})$/.test(inspected.identity)) continue;
          if (identities.has(inspected.identity) || paths.has(inspected.path)) continue;
          const compatibility = await this.inspectCompatibility(inspected, { platform: 'win32', verifySignature: false });
          const friendlyName = entry.displayName || inspected.name;
          if (typeof friendlyName !== 'string' || !friendlyName.trim() || friendlyName.length > 128 || /[\0\r\n]/.test(friendlyName)) continue;
          identities.add(inspected.identity); paths.add(inspected.path);
          applications.push({ path: inspected.path, executablePath: inspected.executablePath, name: friendlyName, identity: inspected.identity,
            compatibility: { supported: compatibility.supported === true, adapter: compatibility.supported === true ? 'chromium-front' : 'unsupported',
              reasonCode: compatibility.supported === true ? null : 'APPLICATION_ADAPTER_UNSUPPORTED', dataScope: compatibility.supported === true ? 'environment' : 'unavailable', verification: 'pending' } });
        }
      } catch { /* Unreadable or non-desktop MSIX packages are omitted cleanly. */ }
    }
  }

  async scan() {
    const applications = [], identities = new Set(), paths = new Set(), queue = [];
    const appxPromise = this.scanWindowsAppx(applications, identities, paths);
    const deadline = this.now() + this.timeoutMs, maxDepth = this.platform === 'darwin' ? 2 : 3;
    let entries = 0, directories = 0, candidates = 0, scanComplete = true;
    const expired = () => this.now() >= deadline || entries >= this.maxEntries || candidates >= this.maxCandidates;
    for (const root of this.roots) {
      try {
        const info = await lstat(root);
        if (!info.isDirectory() || info.isSymbolicLink()) { scanComplete = false; continue; }
        queue.push({ root: await realpath(root), directory: await realpath(root), depth: 0 });
      } catch (error) { if (error.code !== 'ENOENT') scanComplete = false; }
    }
    while (queue.length) {
      if (expired() || directories >= this.maxDirectories) { scanComplete = false; break; }
      const { root, directory, depth } = queue.shift();
      let handle;
      try {
        const info = await lstat(directory), canonical = await realpath(directory);
        if (!info.isDirectory() || info.isSymbolicLink() || canonical !== directory || !contained(root, canonical)) { scanComplete = false; continue; }
        handle = await opendir(directory); directories++;
        const names = [];
        while (!expired()) {
          const entry = await handle.read(); if (!entry) break;
          entries++; if (!entry.name.startsWith('.')) names.push(entry.name);
        }
        if (expired()) scanComplete = false;
        names.sort((left, right) => left.localeCompare(right, 'en'));
        for (const name of names) {
          if (this.now() >= deadline || candidates >= this.maxCandidates) { scanComplete = false; break; }
          const filename = path.join(directory, name);
          try {
            const item = await lstat(filename);
            if (item.isSymbolicLink()) continue;
            const isApplication = this.platform === 'darwin' ? item.isDirectory() && /\.app$/i.test(name)
              : item.isFile() && /\.exe$/i.test(name) && !windowsAuxiliaryExecutable(name) && await this.desktopExecutable(filename);
            if (isApplication) {
              candidates++;
              const canonical = await realpath(filename);
              if (!contained(root, canonical) || this.platform === 'darwin' && !await bundleIsBounded(canonical)) continue;
              const inspected = await this.inspectApplication(canonical, { platform: this.platform });
              if (!validPath(inspected.path) || !validPath(inspected.executablePath) || !contained(root, inspected.path) ||
                  this.platform === 'darwin' && !contained(inspected.path, inspected.executablePath) ||
                  typeof inspected.name !== 'string' || !inspected.name.trim() || inspected.name.length > 128 || /[\0\r\n]/.test(inspected.name) ||
                  typeof inspected.identity !== 'string' || inspected.identity.length > 300 || !/^(bundle:[A-Za-z0-9._-]+|path:[a-f0-9]{64}|msix:[a-f0-9]{64}|squirrel:[a-f0-9]{64})$/.test(inspected.identity)) continue;
              if (identities.has(inspected.identity) || paths.has(inspected.path)) continue;
              // Eligibility is a bounded metadata hint, never a routing or
              // signature acceptance. Launch rechecks the selected application.
              const compatibility = await this.inspectCompatibility(inspected, { platform: this.platform, verifySignature: false });
              identities.add(inspected.identity); paths.add(inspected.path);
              applications.push({ path: inspected.path, executablePath: inspected.executablePath, name: inspected.name, identity: inspected.identity,
                compatibility: { supported: compatibility.supported === true, adapter: compatibility.supported === true ? 'chromium-front' : 'unsupported',
                  reasonCode: compatibility.supported === true ? null : 'APPLICATION_ADAPTER_UNSUPPORTED', dataScope: compatibility.supported === true ? 'environment' : 'unavailable', verification: 'pending' } });
            } else if (item.isDirectory() && depth < maxDepth && !(this.platform === 'win32' && depth === 0 && windowsComponentDirectory(name))) queue.push({ root, directory: filename, depth: depth + 1 });
          } catch { /* Broken or changing bundles are omitted; no file contents or paths are logged. */ }
        }
      } catch { scanComplete = false; }
      finally { await handle?.close().catch(() => {}); }
    }
    await appxPromise;
    applications.sort((left, right) => left.name.localeCompare(right.name, 'en') || left.path.localeCompare(right.path, 'en'));
    return { applications, scanComplete };
  }
}
