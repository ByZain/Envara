import { mkdir, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import https from 'node:https';
import net from 'node:net';
import path from 'node:path';

export const CHINA_DIRECT_RULES_SCHEMA = 'envara.china-direct-rules';
export const CHINA_DIRECT_RULES_VERSION = 1;
const DAY_MS = 24 * 60 * 60 * 1000;
const CHECK_INTERVAL_MS = 6 * 60 * 60 * 1000;
const FETCH_TIMEOUT_MS = 25000;

export const CHINA_IPV4_SOURCES = Object.freeze([
  { name: 'jsDelivr · 17mon/china_ip_list', url: 'https://cdn.jsdelivr.net/gh/17mon/china_ip_list@master/china_ip_list.txt' },
  { name: 'GitHub · 17mon/china_ip_list', url: 'https://raw.githubusercontent.com/17mon/china_ip_list/master/china_ip_list.txt' },
  { name: 'jsDelivr · misakaio/chnroutes2', url: 'https://cdn.jsdelivr.net/gh/misakaio/chnroutes2@master/chnroutes.txt' },
  { name: 'GitHub · misakaio/chnroutes2', url: 'https://raw.githubusercontent.com/misakaio/chnroutes2/master/chnroutes.txt' },
]);

export const CHINA_DOMAIN_SOURCES = Object.freeze([
  { name: 'jsDelivr · dnsmasq-china-list', url: 'https://cdn.jsdelivr.net/gh/felixonmars/dnsmasq-china-list@master/accelerated-domains.china.conf' },
  { name: 'GitHub · dnsmasq-china-list', url: 'https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/accelerated-domains.china.conf' },
]);

export const DEFAULT_CHINA_DOMAINS = Object.freeze([
  'cn', 'qq.com', 'weixin.qq.com', 'wechat.com', 'tenpay.com', 'gtimg.cn', 'qpic.cn',
  'taobao.com', 'tmall.com', 'alibaba.com', 'alicdn.com', 'alipay.com', 'aliyun.com', 'aliyuncs.com', 'amap.com',
  'jd.com', '360buyimg.com', 'baidu.com', 'bdstatic.com', 'bcebos.com',
  'bilibili.com', 'hdslb.com', 'zhihu.com', 'zhimg.com', '163.com', '126.com', '126.net',
  'sina.com.cn', 'weibo.com', 'douyin.com', 'toutiao.com', 'bytedance.com', 'byteimg.com', 'feishu.cn',
  'dingtalk.com', 'xiaomi.com', 'mi.com', 'miui.com', 'huawei.com', 'huaweicloud.com',
  'deepseek.com', 'moonshot.cn', 'doubao.com', 'volces.com', 'baichuan-ai.com', 'bigmodel.cn',
  'npmmirror.com', 'goproxy.cn', 'gitee.com', 'csdn.net', 'juejin.cn', 'oschina.net',
  'meituan.com', 'dianping.com', 'pinduoduo.com', 'ctrip.com', '12306.cn', 'kuaishou.com', 'xiaohongshu.com',
]);

export function ipv4ToUint32(ip) {
  if (typeof ip !== 'string' || net.isIP(ip) !== 4) return null;
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    value = ((value << 8) | n) >>> 0;
  }
  return value;
}

export function parseIPv4CidrRange(cidr) {
  if (typeof cidr !== 'string') return null;
  const trimmed = cidr.trim();
  const slash = trimmed.indexOf('/');
  if (slash <= 0) return null;
  const base = ipv4ToUint32(trimmed.slice(0, slash));
  const prefix = Number(trimmed.slice(slash + 1));
  if (base === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return null;
  const mask = prefix === 0 ? 0 : ((0xffffffff << (32 - prefix)) >>> 0);
  const start = (base & mask) >>> 0;
  const end = (start | (~mask >>> 0)) >>> 0;
  return [start, end];
}

export function parseChinaIPv4Text(text) {
  if (typeof text !== 'string') return [];
  const seen = new Set();
  const out = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith(';')) continue;
    const token = line.split(/\s+/)[0];
    if (!parseIPv4CidrRange(token)) continue;
    if (seen.has(token)) continue;
    seen.add(token);
    out.push(token);
  }
  return out;
}

export function parseChinaDomainsText(text) {
  if (typeof text !== 'string') return [];
  const seen = new Set();
  const out = [];
  for (const rawLine of text.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    let domain = '';
    // dnsmasq format: server=/example.cn/114.114.114.114
    const match = /^server=\/([^/\s]+)\//i.exec(line);
    if (match) domain = match[1];
    else if (!line.includes(' ') && line.includes('.')) domain = line;
    domain = domain.trim().replace(/^\.+|\.+$/g, '').toLowerCase();
    if (!domain || domain.length > 253 || !/^[a-z0-9._-]+$/.test(domain)) continue;
    if (seen.has(domain)) continue;
    seen.add(domain);
    out.push(domain);
  }
  if (!seen.has('cn')) out.push('cn');
  return out;
}

export function compileIPv4Ranges(cidrs) {
  const ranges = [];
  for (const cidr of cidrs) {
    const parsed = parseIPv4CidrRange(cidr);
    if (parsed) ranges.push(parsed);
  }
  ranges.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const merged = [];
  for (const [start, end] of ranges) {
    if (!merged.length || start > merged[merged.length - 1][1] + 1) {
      merged.push([start, end]);
    } else if (end > merged[merged.length - 1][1]) {
      merged[merged.length - 1][1] = end;
    }
  }
  return merged;
}

export function matchIPv4Ranges(ip, mergedRanges) {
  if (!mergedRanges?.length) return false;
  const value = ipv4ToUint32(ip);
  if (value === null) return false;
  let lo = 0, hi = mergedRanges.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const [start, end] = mergedRanges[mid];
    if (value < start) hi = mid - 1;
    else if (value > end) lo = mid + 1;
    else return true;
  }
  return false;
}

export function findMatchedDomainSuffix(host, domainSet) {
  if (!domainSet?.size || typeof host !== 'string') return null;
  let current = host.trim().toLowerCase().replace(/^\.+|\.+$/g, '');
  if (!current || net.isIP(current)) return null;
  while (current) {
    if (domainSet.has(current)) return current;
    const dot = current.indexOf('.');
    if (dot === -1) break;
    current = current.slice(dot + 1);
  }
  return null;
}

export function matchDomainSuffix(host, domainSet) {
  return findMatchedDomainSuffix(host, domainSet) !== null;
}

function directHttpsJson(url, timeoutMs = 4500) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const done = (err, val) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) reject(err);
      else resolve(val);
    };
    const req = https.request(url, {
      method: 'GET',
      agent: false,
      headers: {
        'User-Agent': 'Envara/1.3 (Direct Egress Check)',
        Accept: 'application/json',
      },
    }, res => {
      if (res.statusCode < 200 || res.statusCode >= 300) {
        res.resume();
        return done(new Error(`HTTP ${res.statusCode}`));
      }
      const chunks = [];
      let bytes = 0;
      res.on('data', chunk => {
        bytes += chunk.length;
        if (bytes > 65536) {
          res.destroy();
          done(new Error('Response too large'));
          return;
        }
        chunks.push(chunk);
      });
      res.on('error', err => done(err));
      res.on('end', () => {
        try { done(null, JSON.parse(Buffer.concat(chunks).toString('utf8'))); }
        catch (err) { done(err); }
      });
    });
    const timer = setTimeout(() => { req.destroy(); done(new Error('Timeout')); }, timeoutMs);
    req.on('error', err => done(err));
    req.end();
  });
}

let cachedDirectEgress = null;
let cachedDirectEgressAt = 0;
const DIRECT_EGRESS_CACHE_MS = 60 * 1000;

/** Probe the host's TRUE direct public egress IP bypassing any HTTP_PROXY or
 * system proxy environment variables (agent: false raw HTTPS). */
export async function probeDirectEgressIp({ force = false, timeoutMs = 4500 } = {}) {
  if (!force && cachedDirectEgress && Date.now() - cachedDirectEgressAt < DIRECT_EGRESS_CACHE_MS) {
    return { ...cachedDirectEgress, cached: true };
  }
  const providers = [
    {
      name: 'ipip.net',
      url: 'https://myip.ipip.net/json',
      parse: data => {
        const ip = data?.data?.ip;
        if (typeof ip !== 'string' || !net.isIP(ip)) return null;
        const loc = Array.isArray(data?.data?.location) ? data.data.location.filter(Boolean) : [];
        return {
          ip,
          country: loc[0] || '',
          region: loc[1] || '',
          city: loc[2] || '',
          isp: loc[4] || loc[3] || '',
        };
      },
    },
    {
      name: 'ip.sb',
      url: 'https://api.ip.sb/geoip',
      parse: data => {
        const ip = data?.ip;
        if (typeof ip !== 'string' || !net.isIP(ip)) return null;
        return {
          ip,
          country: data?.country || '',
          region: data?.region || '',
          city: data?.city || '',
          isp: data?.isp || data?.organization || '',
        };
      },
    },
    {
      name: 'ipwho.is',
      url: 'https://ipwho.is/',
      parse: data => {
        const ip = data?.ip;
        if (data?.success === false || typeof ip !== 'string' || !net.isIP(ip)) return null;
        return {
          ip,
          country: data?.country || '',
          region: data?.region || '',
          city: data?.city || '',
          isp: data?.connection?.isp || '',
        };
      },
    },
  ];
  for (const provider of providers) {
    try {
      const json = await directHttpsJson(provider.url, timeoutMs);
      const parsed = provider.parse(json);
      if (parsed) {
        const result = { ...parsed, source: provider.name, measuredAt: new Date().toISOString() };
        cachedDirectEgress = result;
        cachedDirectEgressAt = Date.now();
        return { ...result, cached: false };
      }
    } catch { /* try next provider */ }
  }
  return null;
}

async function fetchFirstSource(sources, fetchImpl, minCount, parser) {
  let lastError = '无法获取远程规则列表';
  for (const source of sources) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
    try {
      const response = await fetchImpl(source.url, {
        signal: controller.signal,
        headers: { 'User-Agent': 'Envara/1.3 (China Direct Rules Updater)' },
      });
      if (!response?.ok) {
        lastError = `${source.name}: HTTP ${response?.status ?? 'error'}`;
        continue;
      }
      const text = await response.text();
      const parsed = parser(text);
      if (parsed.length < minCount) {
        lastError = `${source.name}: 规则条目不足 (${parsed.length})`;
        continue;
      }
      return { items: parsed, source: source.name };
    } catch (error) {
      lastError = `${source.name}: ${error?.message || '网络请求失败'}`;
    } finally {
      clearTimeout(timer);
    }
  }
  throw new Error(lastError);
}

export class ChinaDirectRulesManager {
  constructor({
    dataDir,
    fetch: fetchImpl = globalThis.fetch,
    onChange = () => {},
    ipv4Sources = CHINA_IPV4_SOURCES,
    domainSources = CHINA_DOMAIN_SOURCES,
    minIpv4Count = 500,
    minDomainCount = 500,
  } = {}) {
    if (typeof dataDir !== 'string' || !path.isAbsolute(dataDir)) {
      throw new Error('ChinaDirectRulesManager requires an absolute dataDir');
    }
    this.dataDir = path.resolve(dataDir);
    this.filePath = path.join(this.dataDir, 'china-direct-rules.json');
    this.fetchImpl = fetchImpl;
    this.onChange = onChange;
    this.ipv4Sources = ipv4Sources;
    this.domainSources = domainSources;
    this.minIpv4Count = minIpv4Count;
    this.minDomainCount = minDomainCount;

    this.enabled = true;
    this.attachedAppStrictProxy = false;
    this.autoUpdateDaily = true;
    this.lastUpdatedAt = null;
    this.lastError = null;
    this.sources = { ipv4: '内置基线', domains: '内置基线' };
    this.ipv4Cidrs = [];
    this.domains = [...DEFAULT_CHINA_DOMAINS];
    this.mergedRanges = [];
    this.domainSet = new Set(this.domains);

    this.updating = false;
    this.refreshPromise = null;
    this.interval = null;
    this.closed = false;
    this.ready = this.load();
  }

  recompile() {
    this.mergedRanges = compileIPv4Ranges(this.ipv4Cidrs);
    this.domainSet = new Set(this.domains);
  }

  async load() {
    try {
      const raw = await readFile(this.filePath, 'utf8');
      const doc = JSON.parse(raw);
      if (doc?.schema === CHINA_DIRECT_RULES_SCHEMA) {
        if (typeof doc.enabled === 'boolean') this.enabled = doc.enabled;
        if (typeof doc.attachedAppStrictProxy === 'boolean') this.attachedAppStrictProxy = doc.attachedAppStrictProxy;
        if (typeof doc.autoUpdateDaily === 'boolean') this.autoUpdateDaily = doc.autoUpdateDaily;
        if (typeof doc.lastUpdatedAt === 'string') this.lastUpdatedAt = doc.lastUpdatedAt;
        if (typeof doc.lastError === 'string' || doc.lastError === null) this.lastError = doc.lastError;
        if (doc.sources && typeof doc.sources === 'object') {
          this.sources = {
            ipv4: typeof doc.sources.ipv4 === 'string' ? doc.sources.ipv4 : this.sources.ipv4,
            domains: typeof doc.sources.domains === 'string' ? doc.sources.domains : this.sources.domains,
          };
        }
        if (Array.isArray(doc.ipv4Cidrs)) this.ipv4Cidrs = doc.ipv4Cidrs.filter(item => typeof item === 'string');
        if (Array.isArray(doc.domains) && doc.domains.length > 0) this.domains = doc.domains.filter(item => typeof item === 'string');
      }
    } catch (error) {
      if (error?.code !== 'ENOENT') {
        this.lastError = '本地规则文件读取失败，已回退到内置基线。';
      }
    }
    this.recompile();
    // Ensure the JSON file exists on disk so native Go TUN routers can read it immediately.
    await this.save().catch(() => {});
  }

  async save() {
    await mkdir(this.dataDir, { recursive: true });
    const payload = JSON.stringify({
      schema: CHINA_DIRECT_RULES_SCHEMA,
      version: CHINA_DIRECT_RULES_VERSION,
      enabled: this.enabled,
      attachedAppStrictProxy: this.attachedAppStrictProxy,
      autoUpdateDaily: this.autoUpdateDaily,
      lastUpdatedAt: this.lastUpdatedAt,
      lastError: this.lastError,
      sources: this.sources,
      ipv4Cidrs: this.ipv4Cidrs,
      domains: this.domains,
    });
    const tmp = `${this.filePath}.${randomUUID()}.tmp`;
    try {
      await writeFile(tmp, payload, 'utf8');
      await rename(tmp, this.filePath);
    } finally {
      await rm(tmp, { force: true }).catch(() => {});
    }
  }

  snapshot() {
    return {
      enabled: this.enabled,
      attachedAppStrictProxy: this.attachedAppStrictProxy,
      autoUpdateDaily: this.autoUpdateDaily,
      updating: this.updating,
      lastUpdatedAt: this.lastUpdatedAt,
      lastError: this.lastError,
      ipv4Count: this.ipv4Cidrs.length,
      domainCount: this.domains.length,
      sources: { ...this.sources },
      filePath: this.filePath,
    };
  }

  matchesHost(host) {
    return this.explainMatch(host).matched;
  }

  explainMatch(host) {
    if (!this.enabled || typeof host !== 'string' || !host) return { matched: false };
    const cleaned = host.trim().toLowerCase().replace(/^\[|\]$/g, '');
    const matchIp = ip => matchIPv4Ranges(ip, this.mergedRanges)
      ? { matched: true, kind: 'ipv4-cidr', rule: '中国大陆 IPv4 网段库' }
      : { matched: false };
    const matchDom = dom => {
      const suffix = findMatchedDomainSuffix(dom, this.domainSet);
      return suffix ? { matched: true, kind: 'domain-suffix', rule: suffix } : { matched: false };
    };
    if (cleaned.startsWith('ipv4:')) return matchIp(cleaned.slice(5));
    if (cleaned.startsWith('ipv6:')) return { matched: false };
    if (cleaned.startsWith('ip:')) {
      const bare = cleaned.slice(3);
      return net.isIP(bare) === 4 ? matchIp(bare) : { matched: false };
    }
    if (cleaned.startsWith('host:')) return matchDom(cleaned.slice(5));
    if (cleaned.startsWith('name:')) return matchDom(cleaned.slice(5));
    if (net.isIP(cleaned) === 4) return matchIp(cleaned);
    if (net.isIP(cleaned) === 6) return { matched: false };
    return matchDom(cleaned);
  }

  routerConfig(customHosts = []) {
    return {
      chinaEnabled: this.enabled === true,
      chinaRulesPath: this.filePath,
      customHosts: Array.isArray(customHosts) ? customHosts : [],
      attachedAppStrictProxy: this.attachedAppStrictProxy === true,
    };
  }

  async setEnabled(flag) {
    return this.setOptions({ enabled: flag });
  }

  async setAttachedAppStrictProxy(flag) {
    return this.setOptions({ attachedAppStrictProxy: flag });
  }

  async setSettings({ enabled, attachedAppStrictProxy, autoUpdateDaily } = {}) {
    return this.setOptions({ enabled, attachedAppStrictProxy, autoUpdateDaily });
  }

  async setOptions({ enabled, attachedAppStrictProxy, autoUpdateDaily } = {}) {
    await this.ready;
    if (typeof enabled === 'boolean') this.enabled = enabled;
    if (typeof attachedAppStrictProxy === 'boolean') this.attachedAppStrictProxy = attachedAppStrictProxy;
    if (typeof autoUpdateDaily === 'boolean') this.autoUpdateDaily = autoUpdateDaily;
    await this.save();
    this.notify();
    return this.snapshot();
  }

  isStale() {
    if (!this.lastUpdatedAt || this.ipv4Cidrs.length < this.minIpv4Count) return true;
    const ts = Date.parse(this.lastUpdatedAt);
    return !Number.isFinite(ts) || Date.now() - ts >= DAY_MS;
  }

  async refresh({ force = false } = {}) {
    await this.ready;
    if (this.closed) return this.snapshot();
    if (!force && !this.isStale()) return this.snapshot();
    if (this.refreshPromise) return this.refreshPromise;

    this.updating = true;
    this.lastError = null;
    this.notify();
    this.refreshPromise = (async () => {
      try {
        const [ipv4Res, domainRes] = await Promise.all([
          fetchFirstSource(this.ipv4Sources, this.fetchImpl, this.minIpv4Count, parseChinaIPv4Text),
          fetchFirstSource(this.domainSources, this.fetchImpl, this.minDomainCount, parseChinaDomainsText),
        ]);
        this.ipv4Cidrs = ipv4Res.items;
        this.domains = domainRes.items;
        this.sources = { ipv4: ipv4Res.source, domains: domainRes.source };
        this.lastUpdatedAt = new Date().toISOString();
        this.lastError = null;
        this.recompile();
        await this.save();
      } catch (error) {
        this.lastError = error?.message || '中国大陆 IP/域名库更新失败，请检查网络连接。';
        await this.save().catch(() => {});
      } finally {
        this.updating = false;
        this.refreshPromise = null;
        this.notify();
      }
      return this.snapshot();
    })();
    return this.refreshPromise;
  }

  startDailyUpdater() {
    if (this.closed) return;
    void this.ready.then(() => {
      if (!this.closed && this.autoUpdateDaily && this.isStale()) {
        void this.refresh({ force: false }).catch(() => {});
      }
    });
    if (!this.interval) {
      this.interval = setInterval(() => {
        if (!this.closed && this.autoUpdateDaily && this.isStale()) {
          void this.refresh({ force: false }).catch(() => {});
        }
      }, CHECK_INTERVAL_MS);
      this.interval.unref?.();
    }
  }

  notify() {
    try { Promise.resolve(this.onChange(this.snapshot())).catch(() => {}); } catch {}
  }

  close() {
    this.closed = true;
    if (this.interval) {
      clearInterval(this.interval);
      this.interval = null;
    }
  }
}
