const { contextBridge, ipcRenderer, webUtils } = require('electron');
const args = typeof process === 'object' && Array.isArray(process.argv) ? process.argv : [];
const argument = name => args.find(value => value.startsWith(`--${name}=`))?.split('=')[1];
const validAppearance = value => value && ['system', 'light', 'dark'].includes(value.preference) && ['light', 'dark'].includes(value.effective);
let appearance = { preference: argument('envara-appearance'), effective: argument('envara-theme') };
if (!validAppearance(appearance)) appearance = null;
const appearanceListeners = new Set();
const attachmentUploads = new Map();
const attachmentBasename = value => value.split(/[\\/]/).filter(Boolean).pop() || 'attachment';
// The sandboxed preload cannot import local modules. Keep this validator
// in sync with shared/ssh-diagnostic.mjs.
const stages = new Set(['setup', 'route', 'connect', 'ssh']);
const reasons = new Set(['timeout', 'refused', 'host-unreachable', 'network-unreachable', 'permission-denied',
  'dns-failed', 'reset', 'closed', 'proxy-rejected', 'proxy-unavailable', 'not-ssh', 'host-key-algorithm',
  'kex-algorithm', 'no-host-key', 'setup-failed', 'unknown']);
const fields = new Set(['stage', 'reason', 'errno', 'httpStatus', 'offered']);

// SSH name-lists are supplied by the peer. A syntactically valid name can
// still be an address, username or secret. Report recognized algorithms only.
const algorithms = [
  /^(?:ssh-(?:rsa|dss|ed25519|ed448)|rsa-sha2-(?:256|512)|ecdsa-sha2-nistp(?:256|384|521))(?:-cert-v01@openssh\.com)?$/,
  /^(?:sk-ssh-ed25519|sk-ecdsa-sha2-nistp256)(?:-cert-v01)?@openssh\.com$/,
  /^webauthn-sk-ecdsa-sha2-nistp256@openssh\.com$/,
  /^(?:diffie-hellman-group(?:1-sha1|14-sha1|14-sha256|15-sha512|16-sha512|17-sha512|18-sha512|-exchange-sha1|-exchange-sha256)|rsa(?:1024-sha1|2048-sha256))$/,
  /^(?:ecdh-sha2-nistp(?:256|384|521)|curve25519-sha256(?:@libssh\.org)?|curve448-sha512|sntrup761x25519-sha512(?:@openssh\.com)?|mlkem768x25519-sha256)$/,
  /^(?:[34]des-cbc|aes(?:128|192|256)-(?:cbc|ctr)|aes(?:128|256)-gcm@openssh\.com|chacha20-poly1305@openssh\.com|(?:blowfish|cast128)-cbc|arcfour(?:128|256)?|rijndael-cbc@lysator\.liu\.se|none)$/,
  /^(?:hmac-(?:sha1(?:-96)?|sha2-(?:256|512)|md5(?:-96)?|ripemd160)(?:-etm@openssh\.com)?|hmac-ripemd160@openssh\.com|umac-(?:64|128)(?:-etm)?@openssh\.com)$/,
];
const isSshDiagnosticAlgorithm = value => typeof value === 'string' && /^[A-Za-z0-9@._+-]{1,64}$/.test(value)
  && algorithms.some(pattern => pattern.test(value));

function sanitizeSshDiagnostic(value) {
  try {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
    const keys = Reflect.ownKeys(value);
    if (keys.some(key => !fields.has(key))) return null;
    const read = key => Object.getOwnPropertyDescriptor(value, key)?.value;
    const stage = read('stage'), reason = read('reason');
    if (!stages.has(stage) || !reasons.has(reason)) return null;
    const result = { stage, reason };
    if (keys.includes('errno')) {
      const errno = read('errno');
      if (typeof errno !== 'string' || !/^E[A-Z0-9]{2,20}$/.test(errno)) return null;
      result.errno = errno;
    }
    if (keys.includes('httpStatus')) {
      const httpStatus = read('httpStatus');
      if (!Number.isInteger(httpStatus) || httpStatus < 100 || httpStatus > 599) return null;
      result.httpStatus = httpStatus;
    }
    if (keys.includes('offered')) {
      const offered = read('offered');
      if (!Array.isArray(offered) || offered.length > 16 || Reflect.ownKeys(offered).length !== offered.length + 1) return null;
      result.offered = [];
      for (let i = 0; i < offered.length; i++) {
        const algorithm = Object.getOwnPropertyDescriptor(offered, i)?.value;
        if (!isSshDiagnosticAlgorithm(algorithm)) return null;
        result.offered.push(algorithm);
      }
    }
    return result;
  } catch { return null; }
}

async function invoke(method, args) {
  const result = await ipcRenderer.invoke('envara:call', { method, args });
  if (!result.ok) {
    const sshDiagnostic = sanitizeSshDiagnostic(result.error.sshDiagnostic);
    throw { name: 'Error', message: result.error.message, code: result.error.code, keychainDiagnostic: result.error.keychainDiagnostic,
      ...(sshDiagnostic ? { sshDiagnostic } : {}) };
  }
  return result.value;
}
ipcRenderer.on('envara:appearance', (_event, value) => {
  if (!validAppearance(value)) return;
  appearance = Object.freeze({ preference: value.preference, effective: value.effective });
  for (const listener of appearanceListeners) listener(appearance);
});

contextBridge.exposeInMainWorld('envara', Object.freeze({
  isDesktop: true,
  getAppearance: () => appearance,
  onAppearance: listener => {
    if (typeof listener !== 'function') throw new TypeError('外观监听器必须是函数。');
    appearanceListeners.add(listener);
    if (appearance) listener(appearance);
    return () => appearanceListeners.delete(listener);
  },
  call: async (method, args = {}) => {
    if (method === 'stageTerminalAttachments') throw new Error('附件必须来自粘贴或拖入的文件。');
    if (method === 'cancelTerminalAttachments') { const pending = attachmentUploads.get(args.transferId); if (pending) pending.cancelled = true; }
    return invoke(method, args);
  },
  stageTerminalAttachments: async ({ sessionId, transferId }, files) => {
    if (!Array.isArray(files) || !files.length || files.length > 8) throw new Error('每次最多添加 8 个文件，单个不超过 20 MB，总计不超过 50 MB。');
    if (attachmentUploads.has(transferId) || attachmentUploads.size >= 8) throw new Error('正在处理附件，请稍候再输入。');
    const pending = { cancelled: false }; attachmentUploads.set(transferId, pending);
    try {
    let total = 0; const selected = [];
    for (const file of files) {
      // webUtils rejects synthetic objects. The renderer never supplies a path.
      const source = webUtils.getPathForFile(file);
      if (typeof source === 'string' && source) {
        selected.push({ name: file.name || attachmentBasename(source), path: source });
      } else {
        if (!Number.isSafeInteger(file.size) || file.size < 0 || file.size > 20 * 1024 * 1024 || (total += file.size) > 50 * 1024 * 1024) throw new Error('每次最多添加 8 个文件，单个不超过 20 MB，总计不超过 50 MB。');
        selected.push({ name: file.name || 'screenshot.png', bytes: new Uint8Array(await file.arrayBuffer()) });
      }
      if (pending.cancelled) throw new Error('附件传输已取消。');
    }
    return await invoke('stageTerminalAttachments', { sessionId, transferId, files: selected });
    } finally { attachmentUploads.delete(transferId); }
  },
  subscribe: (listener) => {
    const handler = (_event, snapshot) => listener(snapshot);
    ipcRenderer.on('envara:snapshot', handler);
    return () => ipcRenderer.removeListener('envara:snapshot', handler);
  },
  /* Where a link from an environment went, so the page can say so. */
  onLinkEvent: (listener) => {
    if (typeof listener !== 'function') throw new TypeError('链接监听器必须是函数。');
    const handler = (_event, message) => listener(message);
    ipcRenderer.on('envara:link-event', handler);
    return () => ipcRenderer.removeListener('envara:link-event', handler);
  },
  onTerminalEvent: (listener) => {
    if (typeof listener !== 'function') throw new TypeError('终端监听器必须是函数。');
    const handler = (_event, message) => listener(message);
    ipcRenderer.on('envara:terminal-event', handler);
    return () => ipcRenderer.removeListener('envara:terminal-event', handler);
  },
}));
