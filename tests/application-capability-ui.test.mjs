import { before, test } from 'node:test';
import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';
import { readFile } from 'node:fs/promises';
import { build } from 'esbuild';
import React from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { supportsAttachedApplication, canDeleteApplicationData } from '../src/application-capability.mjs';

let ApplicationsWorkspace, ApplicationDataPanel;
before(async () => {
  // Render the real components with fixture props, without a desktop service,
  // saved user data or a frontend build.
  const result = await build({ entryPoints: [fileURLToPath(new URL('../src/workspace-pages.jsx', import.meta.url))],
    bundle: true, platform: 'node', format: 'cjs', mainFields: ['module', 'main'], external: ['react', 'react-dom'], loader: { '.css': 'empty' }, write: false });
  const module = { exports: {} };
  new Function('require', 'module', 'exports', 'window', result.outputFiles[0].text)(createRequire(import.meta.url), module, module.exports, { envara: {} });
  ({ ApplicationsWorkspace, ApplicationDataPanel } = module.exports);
});
const noop = () => {};
const fixture = (application, extra = {}) => ({
  profiles: [{ id: 'env', name: 'Fixture environment' }], proxies: [], selectedId: 'env', applications: [application],
  routing: { backend: 'pf-utun', ready: false, controlledNotionTrialAvailable: true }, desktop: true, systemPlatform: 'darwin',
  onSelect: noop, onPick: noop, onStart: noop, onStop: noop, onRunNotionTrial: noop, onStopNotionTrial: noop,
  onChooseLinkBrowser: noop, linkCandidates: () => [], onDelete: noop, pending: {}, t: value => value, ...extra,
});
const app = { id: 'app', name: 'Fixture app', identity: 'bundle:fixture.app', path: '/Applications/Fixture.app', profileId: 'env', status: 'stopped' };
const supported = { supported: true, adapter: 'chromium-front', verification: 'pending', dataScope: 'environment' };
const renderApp = (value, extra) => renderToStaticMarkup(React.createElement(ApplicationsWorkspace, fixture(value, extra)));
const action = (html, text) => [...html.matchAll(/<button\b([^>]*)>([\s\S]*?)<\/button>/g)].find(match => match[2].endsWith(text))?.[1];
const readiness = html => /<div class="routing-readiness[^"]*"[^>]*>([\s\S]*?)<\/div>/.exec(html)?.[1];

test('preview routing renders its repeated desktop requirement only once', () => {
  const html = renderApp(app, { desktop: false, routing: { ready: false, message: '本地软件需要桌面应用。' }, t: key => key });
  const notice = readiness(html);
  assert.ok(notice); assert.match(notice, /<strong>/);
  assert.doesNotMatch(notice, /<span>/);
});

test('routing deduplicates only the same notice and retains detailed failures, fallback guidance and installation actions', () => {
  for (const [status, title] of [['prepared', '网络组件已准备'], ['authorization-required', '需要系统授权'], ['unavailable', '网络接管尚未就绪']]) {
    const repeated = readiness(renderApp(app, { routing: { ready: false, status, message: `  ${title}。  ` } }));
    assert.doesNotMatch(repeated, /<span>/);
    const failure = `${title}。权限检查失败：APPLICATION_ROUTING_NOT_READY`;
    assert.ok(readiness(renderApp(app, { routing: { ready: false, status, message: failure } })).includes(failure));
  }
  const html = renderApp(app, { routing: { backend: 'pf-utun', ready: false, installed: false,
    component: { available: true, verified: true } }, onInstall: noop });
  assert.ok(readiness(html).includes('完成系统网络组件安装后，才能启动附加软件。'));
  assert.doesNotMatch(action(html, '安装网络组件'), /disabled/);
});

test('only inspected desktop adapters enable attach on macOS and Windows; other platforms retain their existing routing gate', () => {
  for (const candidate of [app, { ...app, compatibility: { ...supported, supported: false } },
    { ...app, compatibility: { ...supported, adapter: 'unsupported' } }]) {
    for (const platform of ['darwin', 'win32']) assert.equal(supportsAttachedApplication(candidate, platform), false, platform);
  }
  for (const platform of ['darwin', 'win32', 'linux']) assert.equal(supportsAttachedApplication({ ...app, compatibility: supported }, platform), true, platform);
});

test('unsupported Mac rows refuse start while retaining stop for an existing run', () => {
  const blocked = renderApp(app);
  assert.match(action(blocked, '启动'), /disabled/);
  assert.match(blocked, /暂不支持此软件的网络隔离/);
  const allowed = renderApp({ ...app, compatibility: supported });
  assert.doesNotMatch(action(allowed, '启动'), /disabled/);
  assert.doesNotMatch(allowed, /已保护|硬件已隔离|验证通过/);
  const running = renderApp({ ...app, notionTrial: { applicationId: app.id, active: true, phase: 'running', events: [] } });
  assert.doesNotMatch(action(running, '停止'), /disabled/);
  assert.doesNotMatch(running, /暂不支持此软件的网络隔离/);
  const windows = renderApp({ ...app, compatibility: supported }, { systemPlatform: 'win32', routing: { ready: true } });
  assert.doesNotMatch(action(windows, '启动'), /disabled/);
});

test('Windows host network takeover states explain their impact, gate starts and keep stop available', () => {
  const winApp = { ...app, compatibility: supported };
  const offRouting = { ready: true, controlledNotionTrialAvailable: true, hostTakeover: { enabled: false } };
  const off = renderApp(winApp, { systemPlatform: 'win32', routing: offRouting, onSetHostTakeover: noop });
  const offNotice = readiness(off);
  assert.ok(offNotice);
  assert.match(off, /class="routing-readiness" role="status"/);
  assert.match(offNotice, /附加软件会接管本机网络/);
  assert.match(offNotice, /运行期间，境舱外的程序也会经过境舱网卡，可能影响加速器、VPN、ping 和 SSH。停止全部附加软件后恢复。/);
  assert.match(action(off, '允许并开启'), /class="button primary"/);
  assert.match(action(off, '启动'), /disabled/);
  assert.match(action(off, '启动'), /title="请先允许境舱接管本机网络"/);

  const running = renderApp({ ...winApp, notionTrial: { applicationId: app.id, active: true, phase: 'running', events: [] } },
    { systemPlatform: 'win32', routing: offRouting, onSetHostTakeover: noop });
  assert.doesNotMatch(action(running, '停止'), /disabled/);
  assert.doesNotMatch(action(running, '停止'), /请先允许境舱接管本机网络/);

  const onRouting = { ready: true, controlledNotionTrialAvailable: true, hostTakeover: { enabled: true } };
  const on = renderApp(winApp, { systemPlatform: 'win32', routing: onRouting, onSetHostTakeover: noop });
  const onNotice = readiness(on);
  assert.ok(onNotice);
  assert.match(on, /class="routing-readiness is-info"/);
  assert.match(onNotice, /已允许接管本机网络/);
  assert.match(onNotice, /附加软件运行期间会影响境舱外的程序。关闭后从下次启动生效。/);
  assert.ok(action(on, '关闭'));
  assert.doesNotMatch(action(on, '启动'), /disabled/);
  assert.doesNotMatch(action(on, '关闭'), /disabled/);

  const mac = renderApp(winApp, { systemPlatform: 'darwin', routing: { ready: true, controlledNotionTrialAvailable: true } });
  assert.equal(readiness(mac), undefined);
  assert.doesNotMatch(mac, /附加软件会接管本机网络|已允许接管本机网络|允许并开启/);
});

test('application data actions distinguish missing directories, real empty data and running software', () => {
  const base = { id: 'env:app', bytes: 0, application: { name: 'Fixture app' }, environment: { name: 'Fixture environment' }, running: false };
  const renderData = item => renderToStaticMarkup(React.createElement(ApplicationDataPanel, {
    items: [item], totalBytes: 0, pending: {}, onReload: noop, onDelete: noop, formatBytes: value => `${value} B`, t: value => value,
  }));
  for (const missing of [base, { ...base, dataScope: 'unavailable', hasDataDirectory: false }]) {
    assert.equal(canDeleteApplicationData(missing), false);
    const html = renderData(missing);
    assert.match(html, /未生成应用数据/);
    assert.doesNotMatch(html, /aria-label="删除"/);
  }
  const exists = { ...base, dataScope: 'environment', hasDataDirectory: true };
  assert.equal(canDeleteApplicationData(exists), true);
  assert.match(renderData(exists), /没有应用数据/);
  assert.match(renderData(exists), /aria-label="删除"/);
  assert.equal(canDeleteApplicationData({ ...exists, running: true }), false);
  assert.doesNotMatch(renderData({ ...exists, running: true }), /aria-label="删除"/);
});

test('an unconfirmed cleanup keeps its diagnostic and exposes only cleanup retry', () => {
  const trial = { applicationId: app.id, active: false, phase: 'cleanup-required', cleanupUncertain: true,
    cleanupRetryable: true, errorCode: 'APPLICATION_APP_STAGE_TIMEOUT', events: [] };
  const html = renderApp({ ...app, notionTrial: trial });
  assert.doesNotMatch(action(html, '重试清理'), /disabled/);
  assert.equal(action(html, '启动'), undefined);
  assert.match(html, /清理未确认/);
  const pending = renderApp({ ...app, notionTrial: trial }, { pending: { 'stopNotionTrial:app': true } });
  assert.match(action(pending, '重试清理'), /disabled/);
});

test('file picker, next/save and existing app rows all use the same platform-aware capability gate', async () => {
  const [source, attachForm] = await Promise.all([
    readFile(new URL('../src/App.jsx', import.meta.url), 'utf8'),
    readFile(new URL('../src/AttachApplicationForm.jsx', import.meta.url), 'utf8'),
  ]);
  assert.match(attachForm, /!supportsAttachedApplication\(result, systemPlatform\)/);
  assert.match(attachForm, /!supportsAttachedApplication\(picked, systemPlatform\)/);
  assert.match(source, /!supportsAttachedApplication\(application, system\.platform\)/);
  assert.match(attachForm, /disabled=\{attached \|\| !supported\}/);
  assert.match(attachForm, /step !== "application" && error/);
  assert.match(source, /删除「\{value1\}」的应用数据？/);
  assert.match(source, /登录信息、设置与本地内容，无法恢复。软件本身和外部项目文件不受影响。/);
});
