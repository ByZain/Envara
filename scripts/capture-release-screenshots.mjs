/** Capture the built React UI using only synthetic data and an isolated Electron instance. */
import fs from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { createHash } from 'node:crypto';

const execute = promisify(execFile);
const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const sampleTime = '2026-12-26T00:00:00.000Z';

const networkUS = {
  ok: true,
  scope: 'egress',
  ip: '203.0.113.10',
  country: 'United States',
  city: 'Los Angeles',
  timezone: 'America/Los_Angeles',
};
const networkJP = {
  ok: true,
  scope: 'egress',
  ip: '198.51.100.24',
  country: 'Japan',
  city: 'Tokyo',
  timezone: 'Asia/Tokyo',
};

export const screenshotSnapshot = {
  profiles: [
    {
      id: 'demo_environment',
      name: 'Claude 工作区 · 美西',
      group: '主力研发',
      notes: '合成展示数据，无实际网络连接。',
      engine: 'cloakbrowser',
      platform: 'win32',
      deviceProfileId: 'provider-default',
      seed: null,
      locale: 'en-US',
      timezone: 'America/Los_Angeles',
      width: null,
      height: null,
      startUrl: '',
      proxyId: 'demo_proxy',
      status: 'running',
      dataBytes: 24 * 1024 * 1024,
      network: networkUS,
      privacy: { mode: 'standard' },
      createdAt: sampleTime,
      updatedAt: sampleTime,
      lastLaunchedAt: sampleTime,
      cpuPercent: 1.2,
      memoryBytes: 186 * 1024 * 1024,
    },
    {
      id: 'demo_tokyo',
      name: '开源项目 · 东京',
      group: '主力研发',
      notes: '合成展示数据，无实际网络连接。',
      engine: 'camoufox',
      platform: 'win32',
      deviceProfileId: 'provider-default',
      seed: null,
      locale: 'ja-JP',
      timezone: 'Asia/Tokyo',
      width: null,
      height: null,
      startUrl: '',
      proxyId: 'demo_proxy_jp',
      status: 'stopped',
      dataBytes: 12 * 1024 * 1024,
      network: networkJP,
      privacy: { mode: 'strict' },
      createdAt: sampleTime,
      updatedAt: sampleTime,
      lastLaunchedAt: null,
      cpuPercent: null,
      memoryBytes: null,
    },
  ],
  proxies: [
    {
      id: 'demo_proxy',
      name: '美西专线 · AnyTLS',
      protocol: 'anytls',
      host: 'us-west.example.invalid',
      port: 443,
      username: '',
      password: '',
      network: networkUS,
      location: {
        confirmed: true,
        mode: 'manual',
        label: 'Irvine, CA, United States（示例坐标）',
        latitude: 33.6846,
        longitude: -117.8265,
        timezone: 'America/Los_Angeles',
      },
    },
    {
      id: 'demo_proxy_jp',
      name: '东京开发 · SOCKS5',
      protocol: 'socks5',
      host: 'jp-tokyo.example.invalid',
      port: 1080,
      username: '',
      password: '',
      network: networkJP,
      location: {
        confirmed: true,
        mode: 'ip',
        label: 'Tokyo, Japan（示例坐标）',
        latitude: 35.6762,
        longitude: 139.6503,
        timezone: 'Asia/Tokyo',
      },
    },
  ],
  groups: [{ name: '主力研发', proxyId: 'demo_proxy' }],
  applications: [
    {
      id: 'demo_app_claude',
      profileId: 'demo_environment',
      name: 'Claude',
      identity: 'com.anthropic.claudefordesktop',
      path: '/workspace/apps/Claude.exe',
      executablePath: '/workspace/apps/Claude.exe',
      args: [],
      status: 'stopped',
      compatibility: {
        supported: true,
        adapter: 'chromium-electron',
        dataScope: 'isolated',
        verification: 'verified',
      },
      notionTrial: {
        applicationId: 'demo_app_claude',
        active: true,
        phase: 'running',
        staged: true,
        resumed: true,
        cleanupComplete: false,
        cleanupUncertain: false,
        cleanupRetryable: false,
        lifecyclePassed: true,
        errorCode: null,
        initialFailure: null,
        cleanupFailure: null,
        events: [
          { sequence: 1, stage: 'verifying' },
          { sequence: 2, stage: 'routing-ready' },
          { sequence: 3, stage: 'running' },
        ],
      },
    },
    {
      id: 'demo_app_vscode',
      profileId: 'demo_tokyo',
      name: 'Visual Studio Code',
      identity: 'com.microsoft.VSCode',
      path: '/workspace/apps/Code.exe',
      executablePath: '/workspace/apps/Code.exe',
      args: [],
      status: 'stopped',
      compatibility: {
        supported: true,
        adapter: 'chromium-electron',
        dataScope: 'isolated',
        verification: 'verified',
      },
      notionTrial: {
        applicationId: 'demo_app_vscode',
        active: false,
        phase: 'idle',
        staged: false,
        resumed: false,
        cleanupComplete: false,
        cleanupUncertain: false,
        cleanupRetryable: false,
        lifecyclePassed: false,
        errorCode: null,
        initialFailure: null,
        cleanupFailure: null,
        events: [],
      },
    },
  ],
  events: [],
  settings: { language: 'zh-CN', appearance: 'dark', closeBrowsersOnExit: true },
  engines: [
    {
      id: 'cloakbrowser',
      displayName: 'CloakBrowser',
      family: 'chromium',
      supported: true,
      installed: true,
      installing: false,
      enabled: true,
      capabilities: { supports_native_proxy: true, supports_seed_fingerprint: true },
    },
    {
      id: 'camoufox',
      displayName: 'Camoufox',
      family: 'firefox',
      supported: true,
      installed: true,
      installing: false,
      enabled: true,
      capabilities: { supports_native_proxy: true, supports_seed_fingerprint: true },
    },
  ],
  applicationRouting: {
    ready: false,
    installed: true,
    authorized: true,
    status: 'ready',
    backend: 'windows-transparent-tun',
    controlledNotionTrialAvailable: true,
    controlledNotionTrialErrorCode: null,
    tunConflict: null,
    message: '透明网络隧道组件已就绪（Wintun 用户态按作业进程组分流，无 WinDivert / 无内核钩子驱动）。',
  },
  system: {
    platform: 'win32',
    appVersion: '1.3.3',
    dataDir: '/workspace/envara-demo',
    proxyCore: { supported: true, version: 'mihomo', protocols: ['anytls', 'socks5', 'http', 'https'] },
    terminal: { supported: true, isolation: 'configuration', networkScope: 'proxy-aware-cli' },
  },
};

export const screenshotTerminals = {
  profiles: [
    {
      profileId: 'demo_environment',
      name: 'Claude 工作区 · 美西',
      cwd: '/workspace/demo',
      browserProfileId: 'demo_environment',
      timezone: 'America/Los_Angeles',
      timezoneSource: 'manual',
      accounts: [{ id: 'default', name: '默认档案', default: true }],
      sessions: [],
    },
    {
      profileId: 'demo_tokyo',
      name: '开源项目 · 东京',
      cwd: '/workspace/tokyo-demo',
      browserProfileId: 'demo_tokyo',
      timezone: 'Asia/Tokyo',
      timezoneSource: 'ip',
      accounts: [{ id: 'default', name: '默认档案', default: true }],
      sessions: [],
    },
  ],
};

export const screenshotDirectHosts = {
  directHosts: ['git.internal.example', '10.20.0.0/16'],
  chinaDirect: {
    enabled: true,
    autoUpdateDaily: true,
    attachedAppStrictProxy: false,
    updating: false,
    lastUpdatedAt: sampleTime,
    lastError: null,
    ipv4Count: 5264,
    domainCount: 68420,
    sources: { ipv4: 'chnroutes2', domains: 'dnsmasq-china-list' },
  },
};

export async function captureReleaseScreenshot({ allPages = false } = {}) {
  await fs.access(path.join(root, 'dist/client/index.html'));
  const temporary = await fs.mkdtemp(path.join(os.tmpdir(), 'envara-release-screenshot-'));
  const targets = allPages
    ? [
        { key: 'workspace', navLabel: null, file: 'docs/media/workspace-zh-CN.png' },
        { key: 'applications', navLabel: '附加软件', file: 'docs/media/attached-apps-zh-CN.png' },
        { key: 'direct-hosts', navLabel: '直连规则', file: 'docs/media/direct-rules-zh-CN.png' },
      ]
    : [{ key: 'workspace', navLabel: null, file: 'docs/media/workspace-zh-CN.png' }];

  try {
    for (const name of ['home', 'tmp', 'user-data', 'session-data', 'logs']) {
      await fs.mkdir(path.join(temporary, name), { mode: 0o700 });
    }
    await fs.writeFile(
      path.join(temporary, 'preload.cjs'),
      `
const { contextBridge } = require('electron');
const snapshot = ${JSON.stringify(screenshotSnapshot)};
const terminals = ${JSON.stringify(screenshotTerminals)};
const directHosts = ${JSON.stringify(screenshotDirectHosts)};
const unused = () => () => {};
contextBridge.exposeInMainWorld('envara', Object.freeze({
  isDesktop: true,
  call: async (method, args = {}) => {
    if (method === 'snapshot') return snapshot;
    if (method === 'terminalSnapshot') return terminals;
    if (method === 'directHostsSnapshot') return directHosts;
    if (method === 'notionTrialSnapshot') {
      const app = snapshot.applications.find(item => item.id === args?.id);
      return { applicationId: args?.id ?? null, notionTrial: app?.notionTrial ?? null };
    }
    if (method === 'testDirectRule') {
      const host = String(args?.target || 'claude.ai').trim();
      const isCn = host.endsWith('.cn') || host.includes('baidu.com');
      return {
        host,
        action: isCn ? 'direct' : 'proxy',
        reason: isCn ? 'china-domain' : 'default-proxy',
        matchedRule: isCn ? 'china-domain-list' : null,
        egress: isCn
          ? { kind: 'direct', ip: null, location: '本机网络出口', measured: false }
          : { kind: 'proxy', ip: '203.0.113.10', location: 'United States · Los Angeles', measured: true },
      };
    }
    if (method === 'listClaudeAccounts') {
      return {
        accounts: [
          { id: 'default', name: '默认档案', default: true, inUse: args?.id === 'demo_environment' },
        ],
      };
    }
    if (method === 'applicationIcon') return { dataUrl: null };
    if (method === 'signInData') return { rows: [] };
    if (method === 'listWorkCombinations') return { combinations: [] };
    if (method === 'listTerminalSsh') return { connections: [] };
    return {};
  },
  subscribe: unused,
  onTerminalEvent: unused,
  onLinkEvent: unused,
  appearance: () => ({ preference: 'dark', effective: 'dark' }),
  onAppearanceChange: unused,
}));
`,
      { mode: 0o600 },
    );
    await fs.writeFile(
      path.join(temporary, 'main.cjs'),
      `
const { app, BrowserWindow, session, nativeTheme } = require('electron');
nativeTheme.themeSource = 'dark';
const fs = require('node:fs');
const path = require('node:path');
const { fileURLToPath } = require('node:url');
app.setName('Envara Screenshot Fixture');
for (const [key, directory] of [['userData', 'user-data'], ['sessionData', 'session-data'], ['logs', 'logs']]) {
  app.setPath(key, path.join(__dirname, directory));
}
app.commandLine.appendSwitch('disable-background-networking');
app.whenReady().then(async () => {
  app.dock?.hide();
  const assets = path.join(process.env.ENVARA_SCREENSHOT_ROOT, 'dist/client');
  session.defaultSession.webRequest.onBeforeRequest((details, callback) => {
    let allowed = details.url.startsWith('data:');
    if (details.url.startsWith('file:')) {
      const relative = path.relative(assets, fileURLToPath(details.url));
      allowed = !relative.startsWith('..') && !path.isAbsolute(relative);
    }
    callback({ cancel: !allowed });
  });
  session.defaultSession.setPermissionRequestHandler((_contents, _permission, callback) => callback(false));
  const win = new BrowserWindow({
    width: 1500,
    height: 940,
    show: false,
    backgroundColor: '#0e1116',
    webPreferences: {
      preload: path.join(__dirname, 'preload.cjs'),
      additionalArguments: ['--envara-appearance=dark', '--envara-theme=dark'],
      contextIsolation: true,
      sandbox: true,
      nodeIntegration: false,
      spellcheck: false,
      backgroundThrottling: false,
    },
  });
  win.webContents.setWindowOpenHandler(() => ({ action: 'deny' }));
  win.webContents.on('will-navigate', event => event.preventDefault());
  try {
    await win.loadFile(path.join(process.env.ENVARA_SCREENSHOT_ROOT, 'dist/client/index.html'));
    const until = Date.now() + 15000;
    let ready = false;
    while (Date.now() < until) {
      ready = await win.webContents.executeJavaScript("Boolean(document.querySelector('.app-shell')) && document.body.innerText.includes('/workspace/demo') && document.body.innerText.includes('203.0.113.10')");
      if (ready) break;
      await new Promise(resolve => setTimeout(resolve, 80));
    }
    if (!ready) throw new Error('Synthetic renderer did not become ready.');
    await new Promise(resolve => setTimeout(resolve, 600));

    const targets = JSON.parse(process.env.ENVARA_SCREENSHOT_TARGETS);
    for (const target of targets) {
      if (target.navLabel) {
        const clicked = await win.webContents.executeJavaScript(\`(() => {
          const btns = [...document.querySelectorAll('nav button, aside button, .nav-item')];
          const btn = btns.find(el => (el.textContent || '').trim().includes(\${JSON.stringify(target.navLabel)}));
          if (!btn) return false;
          btn.click();
          btn.blur();
          if (document.activeElement && document.activeElement.blur) document.activeElement.blur();
          return true;
        })()\`);
        if (!clicked) throw new Error('Nav button not found: ' + target.navLabel);
        await new Promise(resolve => setTimeout(resolve, 500));
      } else {
        await win.webContents.executeJavaScript("if (document.activeElement && document.activeElement.blur) document.activeElement.blur();");
      }
      if (target.key === 'direct-hosts') {
        await win.webContents.executeJavaScript(\`(() => {
          const inputs = [...document.querySelectorAll('input')];
          const testInput = inputs.find(el => (el.placeholder || '').includes('claude.ai'));
          if (testInput) {
            testInput.focus();
            const setter = Object.getOwnPropertyDescriptor(window.HTMLInputElement.prototype, 'value').set;
            setter.call(testInput, 'claude.ai');
            testInput.dispatchEvent(new Event('input', { bubbles: true }));
            testInput.dispatchEvent(new Event('change', { bubbles: true }));
          }
        })()\`);
        await new Promise(resolve => setTimeout(resolve, 250));
        await win.webContents.executeJavaScript(\`(() => {
          const btn = [...document.querySelectorAll('button')].find(el => (el.textContent || '').trim().includes('验证规则'));
          if (btn) { btn.click(); btn.blur(); }
          if (document.activeElement && document.activeElement.blur) document.activeElement.blur();
        })()\`);
        await new Promise(resolve => setTimeout(resolve, 600));
      } else {
        await new Promise(resolve => setTimeout(resolve, 600));
      }
      const clean = await win.webContents.executeJavaScript("!['/Users/', '/private/var/', '/home/', 'C:\\\\\\\\Users\\\\\\\\', '172.27.'].some(prefix => document.body.innerText.includes(prefix))");
      if (!clean) throw new Error('Screenshot contains a host-specific path.');
      const image = await win.webContents.capturePage();
      if (image.isEmpty()) throw new Error('Screenshot is empty.');
      fs.writeFileSync(target.capturePath, image.toPNG(), { mode: 0o600 });
    }
    app.exit(0);
  } catch (err) {
    console.error(err);
    app.exit(1);
  }
});
`,
      { mode: 0o600 },
    );

    const electron = (await import('electron')).default;
    const targetJobs = targets.map(t => ({
      ...t,
      capturePath: path.join(temporary, `${t.key}.png`),
      outputPath: path.join(root, t.file),
    }));
    const env = {
      ...process.env,
      HOME: path.join(temporary, 'home'),
      TMPDIR: path.join(temporary, 'tmp') + path.sep,
      LANG: 'en_US.UTF-8',
      ENVARA_SCREENSHOT_ROOT: root,
      ENVARA_SCREENSHOT_TARGETS: JSON.stringify(targetJobs),
    };
    await execute(electron, [path.join(temporary, 'main.cjs')], { cwd: temporary, env, timeout: 45000, maxBuffer: 512 * 1024 });

    const results = [];
    for (const job of targetJobs) {
      const image = await fs.readFile(job.capturePath);
      await fs.mkdir(path.dirname(job.outputPath), { recursive: true });
      await fs.writeFile(job.outputPath, image);
      results.push({
        file: job.file,
        sha256: createHash('sha256').update(image).digest('hex'),
        synthetic: true,
        realServicesUsed: false,
      });
    }
    return allPages
      ? results
      : {
          ...results[0],
          directory: '/workspace/demo',
          exampleIP: '203.0.113.10',
        };
  } finally {
    await fs.rm(temporary, { recursive: true, force: true });
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const allPages = process.argv.includes('--all');
  captureReleaseScreenshot({ allPages }).then(
    result => console.log(JSON.stringify(result, null, 2)),
    err => {
      console.error('Synthetic screenshot capture failed:', err?.message || err);
      process.exitCode = 1;
    },
  );
}
