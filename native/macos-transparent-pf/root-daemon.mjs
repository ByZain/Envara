// Root daemon for Envara transparent macOS PF + utun + dedicated-GID routing.
// Spawned via EnvaraTransparentPF --authorize (Security.framework), communicates
// over JSON-lines on stdin/stdout, and cleans up all owned anchors/utuns/processes
// on stop or pipe EOF without modifying unrelated host PF rules or routes.
import { execFile as execFileCb, spawn as spawnChild } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { pathToFileURL } from 'node:url';

export const TRANSPARENT_PF_ANCHOR_PARENT = 'io.envara.app';
export const TRANSPARENT_PF_ANCHOR_GLOB = 'io.envara.app/*';
const PFCTL = '/sbin/pfctl';
const MIN_GID = 7100;
const MAX_GID = 7999;

function runFile(file, args, { input = null, timeout = 10000 } = {}) {
  return new Promise(resolve => {
    const child = execFileCb(file, args, {
      timeout,
      maxBuffer: 2 * 1024 * 1024,
      env: { PATH: '/usr/sbin:/sbin:/usr/bin:/bin', LC_ALL: 'C' },
      encoding: 'utf8',
    }, (error, stdout, stderr) => {
      resolve({
        ok: !error,
        code: typeof error?.code === 'number' ? error.code : error ? 1 : 0,
        stdout: String(stdout ?? ''),
        stderr: String(stderr ?? ''),
      });
    });
    if (input != null) {
      child.stdin?.on('error', () => {});
      child.stdin?.end(input);
    }
  });
}

export function parsePFSkippedInterfaces(interfacesText) {
  const skipped = [];
  const seen = new Set();
  for (const raw of String(interfacesText ?? '').split('\n')) {
    const line = raw.trim();
    if (!line) continue;
    const isSkip = line.endsWith(' (skip)');
    const name = isSkip ? line.slice(0, -' (skip)'.length).trim() : line;
    if (!/^[A-Za-z][A-Za-z0-9_.:-]{0,31}$/.test(name)) continue;
    if (seen.has(name)) continue;
    seen.add(name);
    if (isSkip) skipped.push(name);
  }
  return skipped;
}

export function mergeRootPFRuleset({ filterText, natText, interfacesText, anchorGlob = TRANSPARENT_PF_ANCHOR_GLOB }) {
  const skipped = parsePFSkippedInterfaces(interfacesText);
  const blockedSkip = skipped.find(name => /^(?:all|ALL|en|utun)$/.test(name));
  if (blockedSkip) {
    return { ok: false, error: `PF_INTERFACE_SKIPPED:${blockedSkip}`, changed: false, ruleset: null };
  }

  const filterRaw = String(filterText ?? '').split('\n').map(l => l.trim()).filter(Boolean);
  const anchorLine = `anchor "${anchorGlob}"`;
  const alreadyHasAnchor = filterRaw.some(line =>
    line === anchorLine || line === `${anchorLine} all` || line.startsWith(`${anchorLine} `));
  if (alreadyHasAnchor) {
    return { ok: true, changed: false, ruleset: null };
  }

  const scrubLines = [];
  const dummynetLines = [];
  const filterLines = [];
  for (const line of filterRaw) {
    if (/^scrub(?:-anchor)?\b/.test(line)) scrubLines.push(line);
    else if (/^dummynet-anchor\b/.test(line)) dummynetLines.push(line);
    else filterLines.push(line);
  }

  const natLines = String(natText ?? '').split('\n').map(l => l.trim()).filter(Boolean);
  // Deduplicate group skips vs specific interfaces only keeping valid interface names.
  const skipLines = skipped.map(name => `set skip on ${name}`);

  const merged = [
    ...skipLines,
    ...scrubLines,
    ...natLines,
    ...dummynetLines,
    anchorLine,
    ...filterLines,
    '',
  ].join('\n');

  return { ok: true, changed: true, ruleset: merged };
}

export function buildRunAnchorRules({ gid, utun, ipv4, denyOnly = false }) {
  if (!Number.isInteger(gid) || gid < MIN_GID || gid > MAX_GID) {
    throw new Error('INVALID_GID');
  }
  if (denyOnly) {
    return [
      `block return out quick inet6 proto { tcp udp } group ${gid}`,
      `block return out quick proto { tcp udp } group ${gid}`,
      '',
    ].join('\n');
  }
  if (!/^utun\d{1,5}$/.test(utun) || !/^198\.(?:18|19)\.\d{1,3}\.\d{1,3}$/.test(ipv4)) {
    throw new Error('INVALID_TUNNEL');
  }
  return [
    `block return out quick inet6 proto { tcp udp } group ${gid}`,
    `pass out quick on ${utun} inet proto tcp from any to any group ${gid} flags any no state`,
    `pass out quick on ${utun} inet proto udp from any to any group ${gid} no state`,
    `pass out quick on ! lo0 route-to (${utun} ${ipv4}) inet proto tcp from any to any group ${gid} flags any no state`,
    `pass out quick on ! lo0 route-to (${utun} ${ipv4}) inet proto udp from any to any group ${gid} no state`,
    `pass in quick on ${utun} inet proto tcp from any to any flags any no state`,
    `pass in quick on ${utun} inet proto udp from any to any flags any no state`,
    `block return out quick proto { tcp udp } group ${gid}`,
    '',
  ].join('\n');
}

export function buildMihomoTunConfig({ utun, ipv4, route }) {
  return {
    port: 0,
    'socks-port': 0,
    'mixed-port': 0,
    'redir-port': 0,
    'tproxy-port': 0,
    'allow-lan': false,
    'bind-address': '127.0.0.1',
    'external-controller': '',
    'external-controller-tls': '',
    'external-controller-unix': '',
    'external-controller-pipe': '',
    'external-ui': '',
    'external-ui-url': '',
    mode: 'rule',
    'log-level': 'silent',
    ipv6: false,
    'find-process-mode': 'off',
    'geo-auto-update': false,
    'geodata-mode': false,
    'geox-url': { 'geo-ip': '', mmdb: '', asn: '', geosite: '' },
    sniffer: {
      enable: true,
      'force-dns-mapping': true,
      'parse-pure-ip': true,
      'override-destination': true,
      sniff: {
        TLS: { ports: [443, 8443] },
        HTTP: { ports: [80, 8080, 8880] },
      },
    },
    ntp: { enable: false, 'write-to-system': false },
    profile: { 'store-selected': false, 'store-fake-ip': false },
    dns: {
      enable: false,
      listen: '',
      ipv6: false,
      'use-hosts': false,
      'use-system-hosts': false,
      'enhanced-mode': 'redir-host',
      'default-nameserver': ['https://1.1.1.1/dns-query'],
      nameserver: [],
      fallback: [],
      'fake-ip-range': `${ipv4}/30`,
    },
    tun: {
      enable: true,
      device: utun,
      'file-descriptor': 3,
      stack: 'gvisor',
      mtu: 9000,
      'auto-route': false,
      'auto-redirect': false,
      'auto-detect-interface': false,
      'strict-route': false,
      'disable-icmp-forwarding': true,
      'dns-hijack': [],
      'inet6-address': [],
    },
    proxies: [{
      name: 'ENVARA_MANAGED_ROUTE',
      type: 'socks5',
      server: route.host,
      port: route.port,
      username: route.username,
      password: route.password,
      udp: false,
    }],
    'proxy-groups': [],
    'proxy-providers': {},
    'rule-providers': {},
    listeners: [],
    tunnels: [],
    rules: ['NETWORK,UDP,REJECT', 'MATCH,ENVARA_MANAGED_ROUTE'],
  };
}

export function parsePFEnableToken(text) {
  const match = /Token\s*:\s*([0-9]+)/i.exec(String(text ?? ''));
  return match ? match[1] : null;
}

class TransparentPFRootDaemon {
  constructor(helperBinary) {
    this.helperBinary = helperBinary;
    this.runs = new Map();
    this.usedGids = new Set();
    this.usedIps = new Set();
    this.pfToken = null;
    this.shuttingDown = false;
  }

  emit(obj) {
    try { process.stdout.write(`${JSON.stringify(obj)}\n`); } catch {}
  }

  async killGid(gid, signal) {
    const res = await runFile(this.helperBinary, ['--kill-gid', String(gid), String(signal)]);
    if (!res.ok) return -1;
    try {
      const parsed = JSON.parse(res.stdout.trim());
      return Number.isInteger(parsed?.count) ? parsed.count : -1;
    } catch { return -1; }
  }

  async allocateGid() {
    const used = new Set(this.usedGids);
    const dscl = await runFile('/usr/bin/dscl', ['.', '-list', '/Groups', 'PrimaryGroupID']);
    if (dscl.ok) {
      for (const line of dscl.stdout.split('\n')) {
        const m = /\s(\d+)\s*$/.exec(line);
        if (m) used.add(Number(m[1]));
      }
    }
    for (let gid = MIN_GID; gid <= MAX_GID; gid++) {
      if (used.has(gid)) continue;
      const alive = await this.killGid(gid, '0');
      if (alive === 0) {
        this.usedGids.add(gid);
        return gid;
      }
    }
    throw new Error('NO_FREE_GID');
  }

  allocateIpv4() {
    const existing = new Set(this.usedIps);
    for (const list of Object.values(os.networkInterfaces())) {
      for (const item of list ?? []) {
        if (item.family === 'IPv4' && item.address) existing.add(item.address);
      }
    }
    for (let b = 18; b <= 19; b++) {
      for (let c = 1; c <= 254; c++) {
        const ip = `198.${b}.${c}.1`;
        if (!existing.has(ip)) {
          this.usedIps.add(ip);
          return ip;
        }
      }
    }
    throw new Error('NO_FREE_TUN_IP');
  }

  async ensurePFEnabledAndHooked() {
    if (!this.pfToken) {
      const enabled = await runFile(PFCTL, ['-E']);
      const token = parsePFEnableToken(`${enabled.stdout}\n${enabled.stderr}`);
      if (!enabled.ok || !token) {
        throw Object.assign(new Error(`PF_ENABLE_FAILED:${(enabled.stderr || enabled.stdout).trim().slice(0, 160)}`), { code: 'APPLICATION_ROUTING_NOT_READY' });
      }
      this.pfToken = token;
    }

    const [filterRes, natRes, ifRes] = await Promise.all([
      runFile(PFCTL, ['-sr']),
      runFile(PFCTL, ['-sn']),
      runFile(PFCTL, ['-v', '-s', 'Interfaces']),
    ]);
    if (!filterRes.ok || !ifRes.ok) {
      throw Object.assign(new Error('PF_READ_FAILED'), { code: 'APPLICATION_ROUTING_NOT_READY' });
    }
    const merged = mergeRootPFRuleset({
      filterText: filterRes.stdout,
      natText: natRes.ok ? natRes.stdout : '',
      interfacesText: ifRes.stdout,
    });
    if (!merged.ok) {
      throw Object.assign(new Error(merged.error), { code: 'APPLICATION_ROUTING_NOT_READY' });
    }
    if (merged.changed) {
      // Dry-run validate before mutating host PF root ruleset.
      const check = await runFile(PFCTL, ['-n', '-f', '-'], { input: merged.ruleset });
      if (!check.ok) {
        throw Object.assign(new Error(`PF_ROOT_MERGE_INVALID:${check.stderr.trim().slice(0, 160)}`), { code: 'PF_FOREIGN_ROOT_RULESET' });
      }
      const apply = await runFile(PFCTL, ['-f', '-'], { input: merged.ruleset });
      if (!apply.ok) {
        throw Object.assign(new Error(`PF_ROOT_APPLY_FAILED:${apply.stderr.trim().slice(0, 160)}`), { code: 'PF_FOREIGN_ROOT_RULESET' });
      }
    }
  }

  async loadRunAnchor(anchorName, rulesText) {
    const apply = await runFile(PFCTL, ['-a', anchorName, '-f', '-'], { input: rulesText });
    if (!apply.ok) {
      throw Object.assign(new Error(`PF_ANCHOR_LOAD_FAILED:${apply.stderr.trim().slice(0, 160)}`), { code: 'APPLICATION_ROUTING_NOT_READY' });
    }
  }

  async flushRunAnchor(anchorName) {
    await runFile(PFCTL, ['-a', anchorName, '-F', 'all']);
  }

  async startMihomoTun({ mihomoPath, ipv4, route }) {
    const tmpDir = await fs.mkdtemp(path.join('/private/tmp', 'envara-tun-'));
    await fs.chmod(tmpDir, 0o700);
    const configPath = path.join(tmpDir, 'config.json');

    const child = spawnChild(this.helperBinary, [
      '--open-utun', ipv4, '9000',
      '--exec', mihomoPath, '-d', tmpDir, '-f', configPath,
    ], {
      shell: false,
      cwd: '/',
      env: { PATH: '/usr/sbin:/sbin:/usr/bin:/bin', LANG: 'C' },
      stdio: ['pipe', 'pipe', 'ignore'],
    });

    const utun = await new Promise((resolve, reject) => {
      let buf = '';
      const timer = setTimeout(() => {
        try { child.kill('SIGKILL'); } catch {}
        reject(new Error('UTUN_OPEN_TIMEOUT'));
      }, 8000);
      const onData = chunk => {
        buf += chunk.toString('utf8');
        const nl = buf.indexOf('\n');
        if (nl < 0) return;
        clearTimeout(timer);
        child.stdout.off('data', onData);
        try {
          const parsed = JSON.parse(buf.slice(0, nl).trim());
          if (parsed?.ok === true && typeof parsed.utun === 'string' && /^utun\d{1,5}$/.test(parsed.utun)) {
            resolve(parsed.utun);
          } else {
            reject(new Error(`UTUN_OPEN_FAILED:${parsed?.errno ?? 'unknown'}`));
          }
        } catch {
          reject(new Error('UTUN_OPEN_BAD_JSON'));
        }
      };
      child.stdout.on('data', onData);
      child.once('error', err => { clearTimeout(timer); reject(err); });
      child.once('exit', code => { clearTimeout(timer); reject(new Error(`UTUN_EXITED_EARLY:${code}`)); });
    });

    const cfg = buildMihomoTunConfig({ utun, ipv4, route });
    await fs.writeFile(configPath, `${JSON.stringify(cfg)}\n`, { mode: 0o600 });
    child.stdin.write('GO\n');
    child.stdin.end();

    // Give Mihomo a brief moment to attach to fd 3 and confirm it stays alive.
    await new Promise((resolve, reject) => {
      const timer = setTimeout(resolve, 250);
      child.once('exit', code => {
        clearTimeout(timer);
        reject(new Error(`MIHOMO_TUN_EXITED:${code}`));
      });
    });

    return { utun, child, tmpDir };
  }

  async handleStart(req) {
    const { runId, uid, cwd, executable, args = [], env = {}, mihomoPath, route } = req;
    if (!runId || this.runs.has(runId)) throw Object.assign(new Error('INVALID_OR_DUPLICATE_RUN'), { code: 'PF_NOTION_TRIAL_BUSY' });
    if (!Number.isInteger(uid) || uid < 1 || !cwd || !executable || !mihomoPath || !route?.host || !route?.port || !route?.username || !route?.password) {
      throw Object.assign(new Error('INVALID_START_PARAMS'), { code: 'PF_NOTION_TRIAL_REQUEST_INVALID' });
    }

    const gid = await this.allocateGid();
    const ipv4 = this.allocateIpv4();
    const tag = `r${randomBytes(6).toString('hex')}`;
    const anchorName = `${TRANSPARENT_PF_ANCHOR_PARENT}/${tag}`;
    const run = { runId, gid, ipv4, anchorName, utun: null, mihomo: null, tmpDir: null, app: null, stopping: false };
    this.runs.set(runId, run);

    try {
      await this.ensurePFEnabledAndHooked();
      const tun = await this.startMihomoTun({ mihomoPath, ipv4, route });
      run.utun = tun.utun;
      run.mihomo = tun.child;
      run.tmpDir = tun.tmpDir;

      const rulesText = buildRunAnchorRules({ gid, utun: tun.utun, ipv4 });
      await this.loadRunAnchor(anchorName, rulesText);
      const readback = await runFile(PFCTL, ['-a', anchorName, '-sr']);
      if (!readback.ok || !readback.stdout.includes(`route-to (${tun.utun} ${ipv4})`) || !readback.stdout.includes(`group = ${gid}`)) {
        throw Object.assign(new Error('PF_ANCHOR_READBACK_MISMATCH'), { code: 'APPLICATION_ROUTING_NOT_READY' });
      }

      // Fail closed if Mihomo TUN exits unexpectedly while the app runs.
      tun.child.once('exit', () => {
        if (!run.stopping && this.runs.has(runId)) {
          void this.cleanupRun(runId, 'mihomo-exited');
        }
      });

      const appChild = spawnChild(this.helperBinary, [
        '--spawn-gid', String(uid), String(gid), cwd,
        '--', executable, ...args,
      ], {
        shell: false,
        cwd,
        env,
        stdio: 'ignore',
      });
      if (!Number.isInteger(appChild.pid) || appChild.pid < 2) {
        throw Object.assign(new Error('APP_SPAWN_FAILED'), { code: 'APPLICATION_APP_STAGE_UNCONFIRMED' });
      }
      run.app = appChild;
      appChild.once('exit', (exitCode, signal) => {
        if (!run.stopping && this.runs.has(runId)) {
          void this.cleanupRun(runId, 'app-exited', { exitCode, signal });
        }
      });

      return { ok: true, runId, pid: appChild.pid, gid, utun: tun.utun, ipv4, anchor: anchorName };
    } catch (error) {
      await this.cleanupRun(runId, 'start-failed', null, { notify: false });
      throw error;
    }
  }

  async cleanupRun(runId, reason = 'stopped', extra = null, { notify = true } = {}) {
    const run = this.runs.get(runId);
    if (!run) return { ok: true, cleaned: true };
    if (run.stopping) {
      await run.cleanupPromise;
      return { ok: true, cleaned: true };
    }
    run.stopping = true;
    run.cleanupPromise = (async () => {
      let cleaned = true;
      try {
        // 1. Fail-closed deny-only rule while terminating the process family.
        try { await this.loadRunAnchor(run.anchorName, buildRunAnchorRules({ gid: run.gid, denyOnly: true })); } catch {}

        // 2. Stop every process in this dedicated GID (including detached/--pgroup descendants).
        let alive = await this.killGid(run.gid, 'SIGTERM');
        const graceEnd = Date.now() + 3500;
        while (alive > 0 && Date.now() < graceEnd) {
          await new Promise(r => setTimeout(r, 100));
          alive = await this.killGid(run.gid, '0');
        }
        if (alive > 0) {
          await this.killGid(run.gid, 'SIGKILL');
          const killEnd = Date.now() + 2500;
          while (alive > 0 && Date.now() < killEnd) {
            await new Promise(r => setTimeout(r, 100));
            alive = await this.killGid(run.gid, '0');
          }
        }
        if (alive !== 0) cleaned = false;

        // 3. Flush ONLY this run's PF sub-anchor.
        await this.flushRunAnchor(run.anchorName);

        // 4. Stop Mihomo (closes fd 3 -> kernel destroys utunN) and remove temp config dir.
        if (run.mihomo && run.mihomo.exitCode === null && run.mihomo.signalCode === null) {
          try { run.mihomo.kill('SIGKILL'); } catch {}
          await new Promise(resolve => {
            const t = setTimeout(resolve, 1500);
            run.mihomo.once('exit', () => { clearTimeout(t); resolve(); });
          });
        }
        if (run.tmpDir) {
          await fs.rm(run.tmpDir, { recursive: true, force: true }).catch(() => {});
        }
      } finally {
        this.runs.delete(runId);
        this.usedGids.delete(run.gid);
        this.usedIps.delete(run.ipv4);
      }
      if (notify) {
        this.emit({ type: 'run-ended', runId, reason, cleaned, ...(extra ?? {}) });
      }
      return { ok: true, cleaned };
    })();
    return run.cleanupPromise;
  }

  async shutdown() {
    if (this.shuttingDown) return;
    this.shuttingDown = true;
    await Promise.allSettled([...this.runs.keys()].map(id => this.cleanupRun(id, 'shutdown', null, { notify: false })));
    if (this.pfToken) {
      const token = this.pfToken;
      this.pfToken = null;
      await runFile(PFCTL, ['-X', token]);
    }
  }

  async run() {
    this.emit({ type: 'ready', uid: process.getuid?.() ?? -1 });
    const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
    rl.on('line', line => {
      void (async () => {
        let req;
        try { req = JSON.parse(line); } catch { return; }
        const id = req?.id;
        try {
          let result;
          if (req.op === 'ping') result = { ok: true, uid: process.getuid?.() ?? -1 };
          else if (req.op === 'start') result = await this.handleStart(req);
          else if (req.op === 'stop') result = await this.cleanupRun(req.runId, 'stopped', null, { notify: false });
          else if (req.op === 'shutdown') { await this.shutdown(); result = { ok: true }; }
          else throw Object.assign(new Error('UNKNOWN_OP'), { code: 'APPLICATION_ROUTING_PROTOCOL_ERROR' });
          this.emit({ type: 'reply', id, ok: true, result });
          if (req.op === 'shutdown') process.exit(0);
        } catch (error) {
          this.emit({
            type: 'reply',
            id,
            ok: false,
            code: typeof error?.code === 'string' ? error.code : 'APPLICATION_ROUTING_NOT_READY',
            message: String(error?.message ?? 'failed').slice(0, 240),
          });
        }
      })();
    });
    rl.once('close', () => {
      void this.shutdown().finally(() => process.exit(0));
    });
    process.on('SIGTERM', () => { void this.shutdown().finally(() => process.exit(0)); });
    process.on('SIGINT', () => { void this.shutdown().finally(() => process.exit(0)); });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const helperBinary = process.argv[2];
  if (!helperBinary || process.getuid?.() !== 0) process.exit(126);
  const daemon = new TransparentPFRootDaemon(helperBinary);
  void daemon.run();
}
