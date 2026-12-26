import path from 'node:path';
import { randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { mkdir, lstat, realpath, open, rename, unlink } from 'node:fs/promises';
import { exportPFNotionTrialDiagnostics } from './macos-pf-notion-trial.mjs';
import { accessibleByOthers } from './file-trust.mjs';

const applicationId = value => typeof value === 'string' && /^[A-Za-z0-9_-]{1,128}$/.test(value);
const refused = () => Object.assign(new Error('试运行诊断无法保存或读取。'), { code: 'PF_NOTION_DIAGNOSTICS_UNAVAILABLE' });

const legacySchema = 'envara.macos-pf-notion-trial-diagnostics/v1';
const schemaProfiles = new Map([
  [legacySchema, 'seatbelt-front-only'],
  ['envara.windows-transparent-tun-diagnostics/v1', 'wintun-job-split'],
  ['envara.macos-transparent-pf-diagnostics/v1', 'transparent-pf'],
]);
const profiles = new Set(['seatbelt-front-only', 'wintun-job-split', 'utun-gid-split', 'transparent-pf']);

// Validate the schema/profile allowlist, then reuse the strict bounded projection.
function projectDiagnostics(value) {
  if (!value || typeof value !== 'object') return null;
  const schema = value.schema ?? legacySchema;
  if (!schemaProfiles.has(schema)) return null;
  const profile = value.profile ?? schemaProfiles.get(schema);
  if (!profiles.has(profile)) return null;
  const report = exportPFNotionTrialDiagnostics(value);
  return report ? { ...report, schema, profile } : null;
}

// User-owned history is explanatory only. It lives outside the privileged run
// directory and is never consumed as cleanup or launch authority.
export class NotionDiagnosticsStore {
  constructor(directory) {
    if (!path.isAbsolute(directory)) throw refused();
    this.directory = directory;
    this.pending = Promise.resolve();
  }
  async prepare() {
    await mkdir(this.directory, { recursive: true, mode: 0o700 });
    await this.inspectDirectory();
  }
  async inspectDirectory() {
    const info = await lstat(this.directory);
    if (!info.isDirectory() || info.isSymbolicLink() || accessibleByOthers(info) ||
        typeof process.getuid === 'function' && info.uid !== process.getuid() ||
        await realpath(this.directory) !== this.directory) throw refused();
  }
  save(value) {
    const report = projectDiagnostics(value);
    if (!report) return Promise.reject(refused());
    const task = this.pending.catch(() => {}).then(async () => {
      await this.prepare();
      const target = path.join(this.directory, `${report.applicationId}.json`);
      const temporary = path.join(this.directory, `.${randomUUID()}.tmp`);
      let handle;
      try {
        handle = await open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
        await handle.writeFile(`${JSON.stringify(report, null, 2)}\n`);
        await handle.sync(); await handle.close(); handle = null;
        await rename(temporary, target);
      } finally { await handle?.close().catch(() => {}); await unlink(temporary).catch(() => {}); }
      return report;
    });
    this.pending = task;
    return task;
  }
  read(id) { return this.readRecord(id, true); }
  readExisting(id) { return this.readRecord(id, false); }
  async readRecord(id, createDirectory) {
    if (!applicationId(id)) return null;
    await this.pending.catch(() => {});
    let handle;
    try {
      if (createDirectory) await this.prepare();
      else await this.inspectDirectory();
      handle = await open(path.join(this.directory, `${id}.json`), constants.O_RDONLY | constants.O_NOFOLLOW);
      const info = await handle.stat();
      if (!info.isFile() || info.nlink !== 1 || accessibleByOthers(info) || info.size > 131072 ||
          typeof process.getuid === 'function' && info.uid !== process.getuid()) throw refused();
      const parsed = JSON.parse(await handle.readFile('utf8'));
      if (parsed.applicationId !== id) return null;
      return projectDiagnostics(parsed);
    } catch (error) { if (error.code === 'ENOENT') return null; throw refused(); }
    finally { await handle?.close(); }
  }
}
