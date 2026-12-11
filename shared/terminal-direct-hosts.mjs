// Shared by the main process (authority) and the renderer (form feedback).
// A direct host is an exact domain name, IP literal or CIDR range that a terminal's
// main-process bridge connects to through the host network instead of the
// environment proxy. Wildcards, ports, local names and loopback are refused.

export const MAX_TERMINAL_DIRECT_HOSTS = 64;

const invalid = (message, code = 'TERMINAL_DIRECT_HOST_INVALID') => Object.assign(new Error(message), { code });

function ipv4(value) {
  const parts = value.split('.');
  if (parts.length !== 4 || parts.some(part => !/^(?:0|[1-9]\d{0,2})$/.test(part) || Number(part) > 255)) return null;
  return parts.map(Number);
}

function unbracketed(value) {
  return value.startsWith('[') && value.endsWith(']') ? value.slice(1, -1) : value;
}

function ipv6Words(host) {
  const [left, right] = host.split('::');
  const leading = left ? left.split(':') : [], trailing = right ? right.split(':') : [];
  return right === undefined ? leading.map(word => parseInt(word, 16))
    : [...leading, ...Array(8 - leading.length - trailing.length).fill('0'), ...trailing].map(word => parseInt(word, 16));
}

// A CIDR range: IPv4 /8–/32 or IPv6 /16–/128, host bits cleared. Ranges that
// contain loopback or the unspecified address are refused.
function normalizeRange(raw) {
  const slash = raw.indexOf('/');
  const address = raw.slice(0, slash), prefixText = raw.slice(slash + 1);
  if (!/^\d{1,3}$/.test(prefixText)) throw invalid('IP 段格式无效，例如 10.0.0.0/8。');
  const prefix = Number(prefixText);
  const v4 = ipv4(address);
  if (v4) {
    if (prefix < 8 || prefix > 32) throw invalid('IPv4 段的前缀需在 /8 到 /32 之间。');
    const value = v4.reduce((total, part) => total * 256 + part, 0);
    const size = 2 ** (32 - prefix);
    const network = Math.floor(value / size) * size;
    const first = network >>> 24;
    if (first === 127 || first === 0) throw invalid('不能把本机地址设为直连。');
    return `${[24, 16, 8, 0].map(shift => Math.floor(network / 2 ** shift) % 256).join('.')}/${prefix}`;
  }
  let host;
  try { host = new URL(`http://[${unbracketed(address)}]/`).hostname.slice(1, -1); } catch { throw invalid('IP 段格式无效，例如 10.0.0.0/8。'); }
  if (prefix < 16 || prefix > 128) throw invalid('IPv6 段的前缀需在 /16 到 /128 之间。');
  const words = ipv6Words(host);
  const cleared = words.map((word, index) => {
    const bits = Math.max(0, Math.min(16, prefix - index * 16));
    return bits === 16 ? word : bits === 0 ? 0 : word & (0xffff << (16 - bits)) & 0xffff;
  });
  if (cleared.every(word => word === 0) || cleared.slice(0, 5).every(word => word === 0) && (cleared[5] === 0xffff || cleared[5] === 0))
    throw invalid('不能把本机地址设为直连。');
  return `${new URL(`http://[${cleared.map(word => word.toString(16)).join(':')}]/`).hostname.slice(1, -1)}/${prefix}`;
}

/** Returns the canonical spelling, or throws for anything that is not one
 * exact domain, IP address or CIDR range. */
export function normalizeTerminalDirectHost(input) {
  if (typeof input !== 'string') throw invalid('直连规则无效。');
  const raw = input.trim();
  if (/^[\da-f:.[\]]+\/\d+$/i.test(raw)) return normalizeRange(raw);
  if (!raw || raw.length > 253 || /[\s\x00-\x1f\x7f/\\@?#%*,;]/.test(raw)) throw invalid('请填写完整域名、IP 或 IP 段，不含协议、端口、路径或通配符。');
  const bare = unbracketed(raw);
  if (bare.includes(':')) {
    let host;
    try { host = new URL(`http://[${bare}]/`).hostname.slice(1, -1); } catch { throw invalid('请填写完整域名、IP 或 IP 段，不含协议、端口、路径或通配符。'); }
    if (host === '::' || host === '::1' || /^::ffff:(?:7f|0:)/.test(host) || host.startsWith('::ffff:127.')) throw invalid('不能把本机地址设为直连。');
    return host;
  }
  const v4 = ipv4(bare);
  if (v4) {
    if (v4[0] === 127 || v4[0] === 0 || v4.every(part => part === 255)) throw invalid('不能把本机地址设为直连。');
    return v4.join('.');
  }
  if (/^\d+(?:\.\d+)*$/.test(bare)) throw invalid('IP 地址无效。');
  let host;
  try { host = new URL(`http://${bare}/`).hostname.toLowerCase(); } catch { throw invalid('域名无效。'); }
  host = host.replace(/\.$/, '');
  const labels = host.split('.');
  if (labels.length < 2 || host.length > 253 || !/^[a-z\d.-]+$/.test(host)
    || labels.some(label => !label || label.length > 63 || label.startsWith('-') || label.endsWith('-')))
    throw invalid('请填写完整域名，例如 api.example.com。');
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')) throw invalid('不能把本机或局域网名称设为直连。');
  return host;
}

/** Canonical, de-duplicated list in the given order. */
export function normalizeTerminalDirectHosts(input) {
  if (!Array.isArray(input)) throw invalid('直连规则列表无效。');
  if (input.length > MAX_TERMINAL_DIRECT_HOSTS) throw invalid('最多可设置 64 条直连规则。', 'TERMINAL_DIRECT_HOST_LIMIT');
  const hosts = [];
  for (const value of input) {
    const host = normalizeTerminalDirectHost(value);
    if (!hosts.includes(host)) hosts.push(host);
  }
  return hosts;
}

function directEndpointKey(value) {
  if (typeof value !== 'string') return null;
  const bare = unbracketed(value.trim());
  const v4 = ipv4(bare);
  if (v4) return `ipv4:${v4.join('.')}`;
  if (bare.includes(':')) {
    try {
      const host = new URL(`http://[${bare}]/`).hostname.slice(1, -1);
      const words = ipv6Words(host);
      if (words.length !== 8 || words.some(word => !Number.isInteger(word) || word < 0 || word > 0xffff)) return null;
      if (words.slice(0, 5).every(word => word === 0) && words[5] === 0xffff)
        return `ipv4:${[words[6] >> 8, words[6] & 255, words[7] >> 8, words[7] & 255].join('.')}`;
      return `ipv6:${words.map(word => word.toString(16)).join(':')}`;
    } catch { return null; }
  }
  const host = bare.replace(/\.$/, '').toLowerCase();
  return host && !/[\s\x00-\x1f\x7f/\\@?#%,;]/.test(host) ? `name:${host}` : null;
}

function numericRangeMatches(rule, key) {
  const slash = rule.lastIndexOf('/');
  if (slash <= 0) return false;
  const address = rule.slice(0, slash), prefix = Number(rule.slice(slash + 1));
  if (!Number.isInteger(prefix)) return false;
  const v4 = ipv4(address);
  if (v4) {
    if (!key.startsWith('ipv4:') || prefix < 0 || prefix > 32) return false;
    const value = v4.reduce((total, part) => total * 256 + part, 0);
    const size = 2 ** (32 - prefix);
    const target = key.slice(5).split('.').reduce((total, part) => total * 256 + Number(part), 0);
    return Number.isInteger(target) && Math.floor(value / size) === Math.floor(target / size);
  }
  if (!key.startsWith('ipv6:') || prefix < 0 || prefix > 128) return false;
  try {
    const words = ipv6Words(new URL(`http://[${address}]/`).hostname.slice(1, -1));
    const targetWords = key.slice(5).split(':').map(word => Number.parseInt(word, 16));
    if (words.length !== 8 || targetWords.length !== 8) return false;
    const value = words.reduce((total, word) => total * 65536n + BigInt(word), 0n);
    const target = targetWords.reduce((total, word) => total * 65536n + BigInt(word), 0n);
    const shift = BigInt(128 - prefix);
    return value >> shift === target >> shift;
  } catch { return false; }
}

/** Main-process SSH route matching. Domain rules are exact; CIDR rules match
 * only numeric destinations. Nothing here performs a DNS lookup. */
export function matchesTerminalDirectHost(host, hosts) {
  const key = directEndpointKey(host);
  if (!key || !Array.isArray(hosts)) return false;
  return hosts.some(rule => {
    if (typeof rule !== 'string' || !rule) return false;
    return rule.includes('/') ? numericRangeMatches(rule, key) : directEndpointKey(rule) === key;
  });
}
