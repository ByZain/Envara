import test from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import { mkdir, mkdtemp, rm, readFile, realpath } from 'node:fs/promises';
import {
  ChinaDirectRulesManager,
  compileIPv4Ranges,
  matchDomainSuffix,
  matchIPv4Ranges,
  parseChinaDomainsText,
  parseChinaIPv4Text,
} from '../electron/china-direct-rules.mjs';
import { WindowsTerminalNetworkFence } from '../electron/terminal-network-fence.mjs';
import { requestBrowserBroker } from '../electron/terminal-browser-mcp.mjs';
import { createClaudeNativeDownloader } from '../electron/claude-code-download.mjs';
import { ensureClaudeInstallation, resolveClaudeInstallation } from '../electron/claude-code-installation.mjs';
import { TerminalController } from '../electron/terminal-controller.mjs';
import { cert, downloadFixture } from './claude-download-fixture.mjs';

test('parseChinaIPv4Text and compileIPv4Ranges merge overlapping/adjacent CIDRs and match accurately', () => {
  const text = `
    # comment
    1.0.1.0/24
    1.0.2.0/23
    114.114.114.0/24
    invalid-line
    223.5.5.0/24
  `;
  const cidrs = parseChinaIPv4Text(text);
  assert.deepEqual(cidrs, ['1.0.1.0/24', '1.0.2.0/23', '114.114.114.0/24', '223.5.5.0/24']);
  const merged = compileIPv4Ranges(cidrs);
  // 1.0.1.0/24 + 1.0.2.0/23 are adjacent (1.0.1.0..1.0.3.255) -> merged into one range
  assert.equal(merged.length, 3);
  assert.equal(matchIPv4Ranges('1.0.1.42', merged), true);
  assert.equal(matchIPv4Ranges('1.0.3.255', merged), true);
  assert.equal(matchIPv4Ranges('1.0.4.1', merged), false);
  assert.equal(matchIPv4Ranges('114.114.114.114', merged), true);
  assert.equal(matchIPv4Ranges('1.1.1.1', merged), false);
  assert.equal(matchIPv4Ranges('8.8.8.8', merged), false);
});

test('parseChinaDomainsText parses dnsmasq-china-list and matches domain suffixes', () => {
  const text = `
    # dnsmasq format
    server=/baidu.com/114.114.114.114
    server=/qq.com/114.114.114.114
    server=/tsinghua.edu.cn/114.114.114.114
    alipay.com
  `;
  const domains = parseChinaDomainsText(text);
  const set = new Set(domains);
  assert.equal(matchDomainSuffix('baidu.com', set), true);
  assert.equal(matchDomainSuffix('www.baidu.com', set), true);
  assert.equal(matchDomainSuffix('a.b.qq.com', set), true);
  assert.equal(matchDomainSuffix('foo.cn', set), true);
  assert.equal(matchDomainSuffix('claude.ai', set), false);
  assert.equal(matchDomainSuffix('api.anthropic.com', set), false);
  assert.equal(matchDomainSuffix('notbaidu.com', set), false);
});

test('ChinaDirectRulesManager persists rules, updates from mocked sources, and honors enable toggle', async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'envara-china-rules-'));
  let changeEvents = 0;
  try {
    const fakeFetch = async url => {
      if (url.includes('ip_list')) {
        return {
          ok: true,
          status: 200,
          text: async () => '114.114.114.0/24\n223.5.5.0/24\n119.29.29.0/24\n',
        };
      }
      return {
        ok: true,
        status: 200,
        text: async () => 'server=/qq.com/114.114.114.114\nserver=/taobao.com/114.114.114.114\nserver=/aliyun.com/114.114.114.114\n',
      };
    };

    const manager = new ChinaDirectRulesManager({
      dataDir: dir,
      fetch: fakeFetch,
      minIpv4Count: 2,
      minDomainCount: 2,
      onChange: () => { changeEvents++; },
    });
    await manager.ready;
    assert.equal(manager.enabled, true);
    assert.equal(manager.attachedAppStrictProxy, false);
    assert.equal(manager.snapshot().attachedAppStrictProxy, false);
    assert.deepEqual(manager.routerConfig(['git.internal.example']), {
      chinaEnabled: true,
      chinaRulesPath: manager.filePath,
      customHosts: ['git.internal.example'],
      attachedAppStrictProxy: false,
    });
    assert.equal(manager.matchesHost('www.baidu.com'), true); // from baseline
    assert.equal(manager.matchesHost('api.anthropic.com'), false);

    const updated = await manager.refresh({ force: true });
    assert.equal(updated.ipv4Count, 3);
    assert.equal(updated.domainCount, 4); // 3 + implicit 'cn'
    assert.equal(updated.lastError, null);
    assert.ok(updated.lastUpdatedAt);
    assert.equal(manager.matchesHost('ipv4:114.114.114.114'), true);
    assert.equal(manager.matchesHost('ipv4:1.1.1.1'), false);
    assert.equal(manager.matchesHost('host:sub.taobao.com'), true);
    assert.equal(manager.matchesHost('host:claude.ai'), false);
    assert.ok(changeEvents >= 2);

    // Persisted JSON readable by native Go router
    const disk = JSON.parse(await readFile(manager.filePath, 'utf8'));
    assert.equal(disk.enabled, true);
    assert.equal(disk.attachedAppStrictProxy, false);
    assert.equal(disk.ipv4Cidrs.length, 3);

    // Strict attached-app proxy persists and is exposed to native TUN routers
    const strictUpdated = await manager.setAttachedAppStrictProxy(true);
    assert.equal(strictUpdated.attachedAppStrictProxy, true);
    assert.equal(manager.routerConfig(['10.0.0.0/8']).attachedAppStrictProxy, true);
    const strictDisk = JSON.parse(await readFile(manager.filePath, 'utf8'));
    assert.equal(strictDisk.attachedAppStrictProxy, true);

    // Disabling immediately stops matching
    await manager.setEnabled(false);
    await manager.setOptions({ autoUpdateDaily: false });
    assert.equal(manager.matchesHost('ipv4:114.114.114.114'), false);
    assert.equal(manager.matchesHost('host:sub.taobao.com'), false);

    // Reloading preserves disabled state and downloaded lists
    const reloaded = new ChinaDirectRulesManager({ dataDir: dir, minIpv4Count: 2, minDomainCount: 2 });
    await reloaded.ready;
    assert.equal(reloaded.enabled, false);
    assert.equal(reloaded.autoUpdateDaily, false);
    assert.equal(reloaded.attachedAppStrictProxy, true);
    assert.deepEqual(reloaded.routerConfig([]), {
      chinaEnabled: false,
      chinaRulesPath: reloaded.filePath,
      customHosts: [],
      attachedAppStrictProxy: true,
    });
    assert.equal(reloaded.ipv4Cidrs.length, 3);
    reloaded.close();
    manager.close();
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test('WindowsTerminalNetworkFence wraps win32 shell bound to Envara loopback bridge', async () => {
  const fence = new WindowsTerminalNetworkFence({ platform: 'win32' });
  const wrapped = await fence.wrap(
    {
      executable: 'C:\\Windows\\System32\\cmd.exe',
      args: ['/D', '/Q'],
      environment: {
        HTTP_PROXY: 'http://u:p@127.0.0.1:45678',
        HTTPS_PROXY: 'http://u:p@127.0.0.1:45678',
        NO_PROXY: 'evil.com',
      },
    },
    { routePort: 45678, restrictDeviceIdentifiers: true },
  );
  assert.equal(wrapped.deviceIdentifierRestrictions, true);
  assert.equal(wrapped.environment.NODE_USE_ENV_PROXY, '1');
  assert.equal(wrapped.environment.NO_PROXY, 'localhost,127.0.0.1,::1');
  assert.equal(wrapped.environment.no_proxy, 'localhost,127.0.0.1,::1');

  await assert.rejects(
    () => fence.wrap(
      { executable: 'cmd.exe', args: [], environment: { HTTP_PROXY: 'http://127.0.0.1:17890' } },
      { routePort: 45678, restrictDeviceIdentifiers: true },
    ),
    { code: 'TERMINAL_NETWORK_FENCE_UNAVAILABLE' },
  );
});

test('requestBrowserBroker accepts Windows named pipe paths (rejects unreachable cleanly)', async () => {
  await assert.rejects(
    () => requestBrowserBroker(
      { jsonrpc: '2.0', id: 1, method: 'ping' },
      { socketPath: '\\\\.\\pipe\\envara-browser-nonexistent-test', token: 'a'.repeat(64), timeoutMs: 1000 },
    ),
    /Cannot reach the terminal's Envara browser/,
  );
});

test('Windows Claude Code downloader + installer downloads PE claude.exe and resolves installation', async t => {
  const root = await realpath(await mkdtemp(path.join(os.tmpdir(), 'envara-win-claude-')));
  t.after(() => rm(root, { recursive: true, force: true }));
  const fixture = await downloadFixture(t, {
    mutateManifest: manifest => {
      manifest.platforms['win32-x64'] = {
        binary: 'claude.exe',
        checksum: manifest.platforms['darwin-x64'].checksum,
        size: manifest.platforms['darwin-x64'].size,
      };
    },
    respond: (request, response, { defaults, binary }) => {
      if (request.url === '/releases/2.1.300/win32-x64/claude.exe') {
        response.setHeader('Content-Length', binary.length);
        response.end(binary);
      } else {
        defaults(request, response);
      }
    },
  });
  const downloader = createClaudeNativeDownloader({
    baseURL: fixture.baseURL,
    tlsOptions: { ca: cert },
    deadlineMs: 15000,
  });
  const home = path.join(root, 'home');
  await mkdir(home, { recursive: true });
  const installed = await ensureClaudeInstallation({
    home,
    source: 'download',
    platform: 'win32',
    arch: 'x64',
    downloadContext: { proxyUrl: fixture.proxyUrl },
    downloadNative: downloader,
  });
  assert.equal(installed.entryPath, path.join(home, '.local', 'bin', 'claude.exe'));
  const resolved = await resolveClaudeInstallation({ home, platform: 'win32' });
  assert.equal(resolved, path.join(home, '.local', 'bin', 'claude.exe'));
});

test('TerminalController.testDirectRule evaluates proxy, custom whitelist, China domain, and loopback routes', async t => {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'envara-rule-test-'));
  t.after(() => rm(dir, { recursive: true, force: true }));
  const china = new ChinaDirectRulesManager({ dataDir: dir });
  await china.ready;
  t.after(() => china.close());

  const controller = new TerminalController({
    terminal: { globalDirectHosts: () => ['git.internal.example', '10.20.0.0/16'] },
    chinaDirectRules: china,
    service: {
      snapshot: async () => ({
        profiles: [
          {
            id: 'prof_jp',
            name: '日常',
            proxyId: 'proxy_jp',
            network: { ok: true, ip: '203.0.113.88', country: 'Japan', city: 'Tokyo', timezone: 'Asia/Tokyo' },
          },
        ],
        proxies: [
          {
            id: 'proxy_jp',
            name: 'JP-Node-1',
            lastNetwork: { ok: true, ip: '203.0.113.88', country: 'Japan', city: 'Tokyo' },
          },
        ],
      }),
    },
  });

  // Overseas domain -> proxy with measured proxy egress IP
  const claude = await controller.dispatch('testDirectRule', { target: 'https://claude.ai/login', profileId: 'prof_jp' });
  assert.equal(claude.host, 'claude.ai');
  assert.equal(claude.action, 'proxy');
  assert.equal(claude.reason, 'default-proxy');
  assert.equal(claude.egress.ip, '203.0.113.88');
  assert.equal(claude.egress.proxyName, 'JP-Node-1');

  // Custom private CIDR -> direct LAN
  const lan = await controller.dispatch('testDirectRule', { target: '10.20.30.40', profileId: 'prof_jp' });
  assert.equal(lan.action, 'direct');
  assert.equal(lan.reason, 'custom-whitelist');
  assert.equal(lan.matchedRule, '10.20.0.0/16');
  assert.equal(lan.egress.kind, 'lan');

  // Loopback -> local loopback
  const local = await controller.dispatch('testDirectRule', { target: 'localhost:3000', profileId: 'prof_jp' });
  assert.equal(local.action, 'direct');
  assert.equal(local.reason, 'loopback');
  assert.equal(local.egress.ip, '127.0.0.1');

  // China baseline domain -> direct with matched suffix
  assert.deepEqual(china.explainMatch('www.baidu.com'), { matched: true, kind: 'domain-suffix', rule: 'baidu.com' });
  assert.deepEqual(china.explainMatch('api.anthropic.com'), { matched: false });

  // IPC accepts attachedAppStrictProxy and returns the refreshed snapshot
  const strict = await controller.dispatch('setChinaDirectRules', { attachedAppStrictProxy: true });
  assert.equal(strict.chinaDirect.attachedAppStrictProxy, true);
  assert.equal(china.attachedAppStrictProxy, true);
  assert.deepEqual(strict.directHosts, ['git.internal.example', '10.20.0.0/16']);
  await assert.rejects(
    () => controller.dispatch('setChinaDirectRules', { attachedAppStrictProxy: 'yes' }),
    { code: 'VALIDATION_ERROR' },
  );
});
