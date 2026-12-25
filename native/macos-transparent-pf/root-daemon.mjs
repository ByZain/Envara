// Root daemon for Envara zero-PF transparent macOS utun + dedicated-GID routing.
// Spawned via EnvaraTransparentPF --authorize (Security.framework), communicates
// over JSON-lines on stdin/stdout. Manages a shared userspace EnvaraTunRouter
// (sing-tun + gVisor, zero PF rules and zero pfctl calls) and spawns attached
// apps under dedicated GIDs (7100..7999) with zero proxy flags or env vars.
// Stops EnvaraTunRouter as soon as the last attached app exits so host routing
// returns completely to normal.
import { execFile as execFileCb, spawn as spawnChild } from 'node:child_process';
import path from 'node:path';
import readline from 'node:readline';
import { pathToFileURL } from 'node:url';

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

class TunRouterClient {
  constructor({ spawn = spawnChild, onUnexpectedExit = () => {}, onRouteConflict = () => {} } = {}) {
    this.spawn = spawn;
    this.onUnexpectedExit = onUnexpectedExit;
    this.onRouteConflict = onRouteConflict;
    this.child = null;
    this.startPromise = null;
    this.stopping = false;
    this.utun = null;
    this.defaultIf = '';
    this.nextId = 1;
    this.pending = new Map();
  }

  isAlive() {
    return Boolean(this.child && this.child.exitCode === null && this.child.signalCode === null && !this.child.killed);
  }

  async ensureStarted(routerBinary) {
    if (this.startPromise && this.isAlive()) return this.startPromise;
    this.stopping = false;
    this.startPromise = new Promise((resolve, reject) => {
      let settled = false;
      const settle = (err, info) => {
        if (settled) return;
        settled = true;
        clearTimeout(readyTimer);
        if (err) {
          this.startPromise = null;
          reject(err);
        } else {
          resolve(info);
        }
      };

      const child = this.spawn(routerBinary, [], {
        shell: false,
        cwd: '/',
        env: { PATH: '/usr/sbin:/sbin:/usr/bin:/bin', LANG: 'C' },
        stdio: ['pipe', 'pipe', 'ignore'],
      });
      this.child = child;
      child.stdin?.on('error', () => {});

      const readyTimer = setTimeout(() => {
        try { child.kill('SIGKILL'); } catch {}
        settle(Object.assign(new Error('TUN_ROUTER_START_TIMEOUT'), { code: 'APPLICATION_ROUTING_NOT_READY' }));
      }, 10000);

      const rl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });
      rl.on('line', line => {
        let msg;
        try { msg = JSON.parse(line); } catch { return; }
        if (msg.type === 'ready' && typeof msg.utun === 'string' && /^utun\d{1,5}$/.test(msg.utun)) {
          this.utun = msg.utun;
          this.defaultIf = typeof msg.defaultIf === 'string' ? msg.defaultIf : '';
          settle(null, { utun: this.utun, defaultIf: this.defaultIf });
        } else if (msg.type === 'error') {
          settle(Object.assign(new Error(`TUN_ROUTER_ERROR:${msg.code || 'FAILED'}:${msg.message || ''}`), { code: 'APPLICATION_ROUTING_NOT_READY' }));
        } else if (msg.type === 'route-conflict') {
          this.onRouteConflict(msg);
        } else if (msg.type === 'reply' && this.pending.has(msg.id)) {
          const item = this.pending.get(msg.id);
          this.pending.delete(msg.id);
          clearTimeout(item.timer);
          if (msg.ok) item.resolve(msg.result);
          else item.reject(Object.assign(new Error(msg.message || 'TUN_ROUTER_OP_FAILED'), { code: 'APPLICATION_ROUTING_NOT_READY' }));
        }
      });

      const onEnd = () => {
        rl.close();
        const wasStopping = this.stopping;
        if (this.child === child) {
          this.child = null;
          this.startPromise = null;
          this.utun = null;
        }
        settle(Object.assign(new Error('TUN_ROUTER_EXITED_EARLY'), { code: 'APPLICATION_ROUTING_NOT_READY' }));
        for (const [id, item] of this.pending) {
          clearTimeout(item.timer);
          item.reject(Object.assign(new Error('TUN_ROUTER_DISCONNECTED'), { code: 'APPLICATION_ROUTING_NOT_READY' }));
          this.pending.delete(id);
        }
        if (!wasStopping) this.onUnexpectedExit();
      };
      child.once('error', onEnd);
      child.once('close', onEnd);
    });
    return this.startPromise;
  }

  async request(payload, timeoutMs = 10000) {
    if (!this.isAlive() || !this.child?.stdin?.writable) {
      throw Object.assign(new Error('TUN_ROUTER_NOT_RUNNING'), { code: 'APPLICATION_ROUTING_NOT_READY' });
    }
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(Object.assign(new Error('TUN_ROUTER_TIMEOUT'), { code: 'APPLICATION_ROUTING_NOT_READY' }));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      try {
        this.child.stdin.write(`${JSON.stringify({ id, ...payload })}\n`);
      } catch {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(Object.assign(new Error('TUN_ROUTER_WRITE_FAILED'), { code: 'APPLICATION_ROUTING_NOT_READY' }));
      }
    });
  }

  async stop() {
    if (!this.child) return;
    this.stopping = true;
    const child = this.child;
    if (this.isAlive()) {
      try { await this.request({ op: 'shutdown' }, 4000); } catch {}
    }
    if (child.exitCode === null && child.signalCode === null) {
      try { child.stdin?.end(); } catch {}
      await new Promise(resolve => {
        const timer = setTimeout(() => {
          try { child.kill('SIGTERM'); } catch {}
          const killTimer = setTimeout(() => {
            try { child.kill('SIGKILL'); } catch {}
            resolve();
          }, 1500);
          child.once('close', () => { clearTimeout(killTimer); resolve(); });
        }, 1500);
        child.once('close', () => { clearTimeout(timer); resolve(); });
      });
    }
    if (this.child === child) {
      this.child = null;
      this.startPromise = null;
      this.utun = null;
    }
  }
}

export class TransparentTunRootDaemon {
  constructor(helperBinary, { spawn = spawnChild, run = runFile, emit = null, defaultTunRouter = null } = {}) {
    this.helperBinary = helperBinary;
    this.defaultTunRouter = defaultTunRouter ?? path.join(path.dirname(helperBinary), 'EnvaraTunRouter');
    this.spawn = spawn;
    this.runCommand = run;
    this.emitFn = emit;
    this.runs = new Map();
    this.usedGids = new Set();
    this.startingCount = 0;
    this.shuttingDown = false;
    this.directRules = null;
    this.router = new TunRouterClient({
      spawn,
      onUnexpectedExit: () => {
        if (this.shuttingDown) return;
        for (const runId of [...this.runs.keys()]) {
          void this.cleanupRun(runId, 'tun-router-exited');
        }
      },
      onRouteConflict: event => {
        if (this.shuttingDown) return;
        const extra = {
          code: 'APPLICATION_TUN_CONFLICT',
          conflictInterface: typeof event?.interface === 'string' ? event.interface : '',
          conflictDestination: typeof event?.destination === 'string' ? event.destination : '',
        };
        for (const runId of [...this.runs.keys()]) {
          void this.cleanupRun(runId, 'route-conflict', extra);
        }
      },
    });
  }

  emit(obj) {
    if (this.emitFn) {
      this.emitFn(obj);
      return;
    }
    try { process.stdout.write(`${JSON.stringify(obj)}\n`); } catch {}
  }

  async killGid(gid, signal) {
    const res = await this.runCommand(this.helperBinary, ['--kill-gid', String(gid), String(signal)]);
    if (!res.ok) return -1;
    try {
      const parsed = JSON.parse(res.stdout.trim());
      return Number.isInteger(parsed?.count) ? parsed.count : -1;
    } catch { return -1; }
  }

  async allocateGid() {
    const used = new Set(this.usedGids);
    const dscl = await this.runCommand('/usr/bin/dscl', ['.', '-list', '/Groups', 'PrimaryGroupID']);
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

  async handleSetDirectRules(directRules) {
    this.directRules = directRules && typeof directRules === 'object' ? directRules : null;
    if (this.router.isAlive() && this.directRules) {
      await this.router.request({ op: 'set-direct-rules', directRules: this.directRules }, 10000);
    }
    return { ok: true };
  }

  async handleStart(req) {
    const { runId, uid, cwd, executable, args = [], env = {}, route, directRules } = req;
    const tunRouterPath = typeof req.tunRouterPath === 'string' && req.tunRouterPath ? req.tunRouterPath : this.defaultTunRouter;
    if (!runId || this.runs.has(runId)) throw Object.assign(new Error('INVALID_OR_DUPLICATE_RUN'), { code: 'PF_NOTION_TRIAL_BUSY' });
    if (!Number.isInteger(uid) || uid < 1 || !cwd || !executable || !tunRouterPath || !route?.host || !route?.port || !route?.username || !route?.password) {
      throw Object.assign(new Error('INVALID_START_PARAMS'), { code: 'PF_NOTION_TRIAL_REQUEST_INVALID' });
    }
    if (directRules && typeof directRules === 'object') {
      this.directRules = directRules;
    }

    const gid = await this.allocateGid();
    const run = { runId, gid, utun: null, app: null, stopping: false };
    this.runs.set(runId, run);
    this.startingCount++;

    try {
      const info = await this.router.ensureStarted(tunRouterPath);
      run.utun = info.utun;

      if (this.directRules) {
        await this.router.request({ op: 'set-direct-rules', directRules: this.directRules }, 10000);
      }

      await this.router.request({
        op: 'add-gid',
        gid,
        route: {
          host: route.host,
          port: Number(route.port),
          username: route.username,
          password: route.password,
        },
      });

      const appChild = this.spawn(this.helperBinary, [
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

      return { ok: true, runId, pid: appChild.pid, gid, utun: info.utun, defaultIf: info.defaultIf || '' };
    } catch (error) {
      await this.cleanupRun(runId, 'start-failed', null, { notify: false });
      throw error;
    } finally {
      this.startingCount = Math.max(0, this.startingCount - 1);
      if (this.runs.size === 0 && this.startingCount === 0) {
        await this.router.stop();
      }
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
      const routerAlive = this.router.isAlive();
      const immediateKill = !routerAlive || reason === 'tun-router-exited' || reason === 'route-conflict';
      try {
        // 1. Fail-closed: switch this GID to deny-only in the userspace TUN router
        // before sending signals so terminating children cannot leak DIRECT.
        if (routerAlive) {
          await this.router.request({ op: 'block-gid', gid: run.gid }, 3000).catch(() => {});
        }

        // 2. Stop every process in this dedicated GID (including detached descendants).
        // If the TUN router already died, the kernel has removed utun routes, so
        // SIGKILL immediately with zero grace window to prevent direct host leaks.
        let alive;
        if (immediateKill) {
          alive = await this.killGid(run.gid, 'SIGKILL');
          const killEnd = Date.now() + 2500;
          while (alive > 0 && Date.now() < killEnd) {
            await new Promise(r => setTimeout(r, 50));
            alive = await this.killGid(run.gid, '0');
          }
        } else {
          alive = await this.killGid(run.gid, 'SIGTERM');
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
        }
        if (alive !== 0) cleaned = false;

        // 3. Remove GID policy from the userspace TUN router.
        if (this.router.isAlive()) {
          await this.router.request({ op: 'remove-gid', gid: run.gid }, 3000).catch(() => {});
        }
      } finally {
        this.runs.delete(runId);
        this.usedGids.delete(run.gid);
      }

      // 4. Tear down the shared utun immediately once no attached apps remain.
      if (this.runs.size === 0 && this.startingCount === 0) {
        await this.router.stop();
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
    await this.router.stop();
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
          else if (req.op === 'set-direct-rules') result = await this.handleSetDirectRules(req.directRules);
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
  const daemon = new TransparentTunRootDaemon(helperBinary);
  void daemon.run();
}
