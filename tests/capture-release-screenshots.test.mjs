import test from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { applicationRoutingReady } from '../electron/application-routing.mjs';
import { supportsAttachedApplication } from '../src/application-capability.mjs';
import { attachedApplicationStatus, notionTrialControls } from '../src/notion-trial-state.mjs';
import { pageAvailable } from '../src/workspace-navigation.mjs';
import {
  screenshotAppearance,
  screenshotDirectHosts,
  screenshotSize,
  screenshotSnapshot,
  screenshotTerminals,
} from '../scripts/capture-release-screenshots.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

test('release screenshot fixtures describe the current light macOS workspace', async () => {
  const packageJson = JSON.parse(await readFile(path.join(root, 'package.json'), 'utf8'));
  assert.equal(screenshotAppearance, 'light');
  assert.deepEqual(screenshotSize, { width: 1859, height: 1098 });
  assert.equal(screenshotSnapshot.settings.appearance, 'light');
  assert.equal(screenshotSnapshot.system.platform, 'darwin');
  assert.equal(pageAvailable('ssh', screenshotSnapshot.system.platform), true);
  assert.equal(screenshotSnapshot.system.appVersion, packageJson.version);
  assert.equal(screenshotSnapshot.applicationRouting.backend, 'pf-utun');
  assert.equal(screenshotSnapshot.applicationRouting.ready, true);
  assert.equal(applicationRoutingReady(screenshotSnapshot.applicationRouting), true);
  assert.ok(screenshotSnapshot.profiles.every(profile => profile.platform === 'macos'));
  for (const application of screenshotSnapshot.applications) {
    assert.equal(application.compatibility.adapter, 'chromium-front');
    assert.equal(application.compatibility.dataScope, 'environment');
    assert.equal(supportsAttachedApplication(application, screenshotSnapshot.system.platform), true);
    assert.match(application.path, /^\/workspace\/apps\/.+\.app$/);
  }
  const runningApplication = screenshotSnapshot.applications[0];
  const controls = notionTrialControls(runningApplication, screenshotSnapshot.applicationRouting, true);
  assert.equal(controls.show, true);
  assert.equal(attachedApplicationStatus(controls), 'running');

  const serialized = JSON.stringify({ screenshotSnapshot, screenshotTerminals, screenshotDirectHosts });
  for (const stale of ['windows-transparent-tun', 'Wintun', 'win32', 'Claude.exe', 'Code.exe', 'chromium-electron']) {
    assert.equal(serialized.includes(stale), false, `stale fixture value: ${stale}`);
  }
  for (const prefix of ['/Users/', '/Applications/', '/private/', '/home/', 'C:\\Users\\']) {
    assert.equal(serialized.includes(prefix), false, `host-specific path prefix: ${prefix}`);
  }
  const addresses = [...serialized.matchAll(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g)].map(match => match[0]);
  assert.ok(addresses.length >= 2);
  for (const address of addresses) {
    const [first, second] = address.split('.').map(Number);
    assert.ok(
      first === 192 && second === 0 || first === 198 && second === 51 || first === 203 && second === 0,
      `non-documentation IPv4 address: ${address}`,
    );
  }
  for (const host of screenshotDirectHosts.directHosts) {
    assert.ok(host.endsWith('.example') || host === '192.0.2.0/24');
  }
});

test('README screenshots keep the release capture dimensions', async () => {
  for (const name of ['workspace', 'attached-apps', 'direct-rules']) {
    const image = await readFile(path.join(root, `docs/media/${name}-zh-CN.png`));
    assert.equal(image.subarray(0, 8).toString('hex'), '89504e470d0a1a0a');
    assert.deepEqual({ width: image.readUInt32BE(16), height: image.readUInt32BE(20) }, screenshotSize);
  }
});
