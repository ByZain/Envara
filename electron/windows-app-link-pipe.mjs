/* Authenticated named pipe used by the Windows attached-application privacy hook
 * to hand URL opens back to the Envara main process. Each connection carries one
 * JSON line with the per-listener random token, the application ids and the URL.
 * Only an authenticated, well-formed request from an actively running
 * application reaches the link router; everything else is refused fail-closed. */
import net from 'node:net';
import { randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';

const SOCKET_TIMEOUT_MS = 4000;
const MAX_REQUEST_BYTES = 16 * 1024;
const MAX_LINK_LENGTH = 4096;

function validLinkUrl(value) {
  if (typeof value !== 'string' || !value || value.length > MAX_LINK_LENGTH) return false;
  if (/[\x00-\x1f\x7f]/.test(value)) return false;
  if (!/^https?:\/\//i.test(value)) return false;
  try {
    const url = new URL(value);
    return ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password;
  } catch { return false; }
}

function validProtocolCallbackUrl(value) {
  if (typeof value !== 'string' || value.length < 1 || value.length > MAX_LINK_LENGTH) return false;
  if (/[\x00-\x20\x7f"']/.test(value)) return false;
  return /^(claude|vscode|vscode-insiders|cursor|notion|obsidian):\/\//i.test(value);
}

export class WindowsAppLinkPipe {
  constructor({ resolveApplication, onLink, onProtocolCallback = null, log = () => {}, pipeName = null } = {}) {
    if (typeof resolveApplication !== 'function') throw new TypeError('WindowsAppLinkPipe requires a resolveApplication handler.');
    if (typeof onLink !== 'function') throw new TypeError('WindowsAppLinkPipe requires an onLink handler.');
    this.resolveApplication = resolveApplication;
    this.onLink = onLink;
    this.onProtocolCallback = typeof onProtocolCallback === 'function' ? onProtocolCallback : null;
    this.log = typeof log === 'function' ? log : () => {};
    this.pipeName = typeof pipeName === 'string' && pipeName ? pipeName : null;
    this.server = null;
    this.pipePath = null;
    this.token = null;
    this.listening = false;
    this.closing = false;
    this.closed = null;
    this.sockets = new Set();
  }

  /* The pipe path and token are handed to the launcher only while the listener
   * is actually accepting connections. */
  config() {
    return this.listening && this.pipePath && this.token ? { pipePath: this.pipePath, token: this.token } : null;
  }

  async listen() {
    if (this.closed) await this.closed;
    if (this.listening && this.server) return this.config();
    this.closing = false;
    this.closed = null;
    const token = randomBytes(32).toString('hex');
    const pipePath = this.pipeName ?? `\\\\.\\pipe\\envara-applink-${randomUUID()}`;
    const server = net.createServer({ allowHalfOpen: true }, socket => this.handleConnection(socket));
    try {
      await new Promise((resolve, reject) => {
        const onError = error => { server.off('listening', onListening); reject(error); };
        const onListening = () => { server.off('error', onError); resolve(); };
        server.once('error', onError);
        server.once('listening', onListening);
        server.listen(pipePath);
      });
    } catch (error) {
      this.log(`app link pipe listen failed: ${error?.message ?? error}`);
      try { server.close(() => {}); } catch {}
      throw error;
    }
    this.server = server;
    this.pipePath = pipePath;
    this.token = token;
    this.listening = true;
    server.on('error', error => {
      this.log(`app link pipe error: ${error?.message ?? error}`);
      if (this.server === server) { this.listening = false; this.server = null; }
    });
    server.on('close', () => {
      if (this.server === server) { this.listening = false; this.server = null; }
    });
    return this.config();
  }

  async close() {
    this.closing = true;
    this.listening = false;
    if (this.closed) return this.closed;
    for (const socket of this.sockets) { try { socket.destroy(); } catch {} }
    this.sockets.clear();
    const server = this.server;
    this.server = null;
    this.pipePath = null;
    this.token = null;
    this.closed = (async () => {
      if (!server) return;
      await new Promise(resolve => { try { server.close(() => resolve()); } catch { resolve(); } });
    })().finally(() => { this.closed = null; });
    return this.closed;
  }

  handleConnection(socket) {
    if (this.closing) { socket.destroy(); return; }
    this.sockets.add(socket);
    let settled = false;
    let sawLine = false;
    let buffer = Buffer.alloc(0);

    const finish = payload => {
      if (settled) return;
      settled = true;
      try { socket.setTimeout(0); } catch {}
      try { socket.end(`${JSON.stringify(payload)}\n`); } catch { try { socket.destroy(); } catch {} }
    };
    const refuse = () => finish({ ok: false, action: 'refused' });

    socket.setTimeout(SOCKET_TIMEOUT_MS, refuse);
    socket.on('error', () => { this.sockets.delete(socket); try { socket.destroy(); } catch {} });
    socket.once('close', () => { this.sockets.delete(socket); });
    socket.on('data', chunk => {
      if (settled || sawLine) return;
      buffer = buffer.length ? Buffer.concat([buffer, chunk]) : chunk;
      if (buffer.length > MAX_REQUEST_BYTES) { refuse(); return; }
      const newline = buffer.indexOf(0x0a);
      if (newline === -1) return;
      sawLine = true;
      const line = buffer.subarray(0, newline).toString('utf8').replace(/\r$/, '');
      void this.processLine(line).then(finish, refuse);
    });
    socket.on('end', () => { if (!settled && !sawLine) refuse(); });
  }

  validToken(value) {
    if (typeof value !== 'string' || typeof this.token !== 'string' || !this.token) return false;
    const expected = Buffer.from(this.token, 'utf8');
    const actual = Buffer.from(value, 'utf8');
    return expected.length === actual.length && timingSafeEqual(expected, actual);
  }

  async processLine(line) {
    let payload;
    try { payload = JSON.parse(line); } catch { return { ok: false, action: 'refused' }; }
    if (!payload || typeof payload !== 'object' || Array.isArray(payload)) return { ok: false, action: 'refused' };
    if (!this.validToken(payload.token)) return { ok: false, action: 'refused' };
    const url = typeof payload.url === 'string' ? payload.url : '';
    const profileId = typeof payload.profileId === 'string' && payload.profileId ? payload.profileId : null;
    if (payload.kind === 'protocol-callback') {
      if (!validProtocolCallbackUrl(url)) return { ok: false, action: 'refused' };
      if (this.onProtocolCallback) {
        try { await this.onProtocolCallback({ profileId, url }); }
        catch (error) { this.log(`app protocol callback handling failed: ${error?.message ?? error}`); }
      }
      return { ok: true, action: 'handled' };
    }
    if (!validLinkUrl(url)) return { ok: false, action: 'refused' };
    const applicationId = typeof payload.applicationId === 'string' && payload.applicationId.trim() ? payload.applicationId : null;
    if (!applicationId) return { ok: false, action: 'refused' };
    let application = null;
    try { application = await this.resolveApplication({ applicationId, profileId }); }
    catch (error) { this.log(`app link resolve failed: ${error?.message ?? error}`); application = null; }
    if (!application) return { ok: false, action: 'refused' };
    let result = null;
    try { result = await this.onLink({ application, url }); }
    catch (error) { this.log(`app link handling failed: ${error?.message ?? error}`); result = null; }
    if (result?.opened === 'environment') return { ok: true, action: 'handled' };
    if (result?.opened === 'default') return { ok: true, action: 'passthrough' };
    return { ok: false, action: 'refused' };
  }
}
