import path from 'node:path';
import { randomUUID } from 'node:crypto';
import * as filesystem from 'node:fs/promises';

const defaults = () => ({ version: 1, enabled: false });
const normalize = saved => ({
  version: 1,
  enabled: saved?.version === 1 && typeof saved?.enabled === 'boolean' ? saved.enabled : false,
});
const failure = code => Object.assign(new Error(code === 'HOST_NETWORK_TAKEOVER_INVALID'
  ? '本机网络接管设置无效。' : '本机网络接管设置保存失败，请重试。'), { code });

/** One main-process instance owns the committed host-network grant and write queue. */
export class HostNetworkTakeover {
  #state = defaults();
  #queue = Promise.resolve();
  #loaded = false;
  #file;
  #filesystem;
  constructor({ dataDir, file, filesystem: io = filesystem } = {}) {
    const target = typeof file === 'string' ? file
      : typeof dataDir === 'string' ? path.join(dataDir, 'host-network-takeover.json') : null;
    if (target === null) throw failure('HOST_NETWORK_TAKEOVER_INVALID');
    this.#file = target;
    this.#filesystem = io;
  }
  snapshot() { return { ...this.#state }; }
  #filename() {
    const filename = this.#file;
    if (typeof filename !== 'string' || !path.isAbsolute(filename) || /[\0\r\n]/.test(filename)) throw failure('HOST_NETWORK_TAKEOVER_INVALID');
    return filename;
  }
  #serialize(operation) {
    const pending = this.#queue.then(operation);
    this.#queue = pending.catch(() => {});
    return pending;
  }
  async #load() {
    if (this.#loaded) return;
    const filename = this.#filename();
    try { this.#state = normalize(JSON.parse(await this.#filesystem.readFile(filename, 'utf8'))); }
    catch { this.#state = defaults(); }
    this.#loaded = true;
  }
  load() { return this.#serialize(async () => { await this.#load(); return this.snapshot(); }); }
  async setEnabled(enabled) {
    if (typeof enabled !== 'boolean') throw failure('HOST_NETWORK_TAKEOVER_INVALID');
    return this.#serialize(async () => {
      await this.#load();
      const next = { version: 1, enabled };
      const filename = this.#filename(), temporary = `${filename}.tmp-${randomUUID()}`;
      try {
        await this.#filesystem.writeFile(temporary, `${JSON.stringify(next, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
        await this.#filesystem.rename(temporary, filename);
        this.#state = next;
        return this.snapshot();
      } catch { throw failure('HOST_NETWORK_TAKEOVER_SAVE_FAILED'); }
      finally {
        // Rename is the commit point. Cleanup cannot turn a committed write into
        // a rejected operation or hide the original persistence failure.
        await this.#filesystem.rm(temporary, { force: true }).catch(() => {});
      }
    });
  }
}
