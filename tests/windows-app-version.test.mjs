import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  compareDottedVersions,
  parseWindowsVersionedExecutable,
  stableWindowsApplicationIdentity,
  matchesWindowsApplicationIdentity,
  resolveWindowsVersionedExecutable,
} from '../electron/windows-app-version.mjs';

const MSIX_ROOT = 'C:\\Program Files\\WindowsApps';
const PACKAGE_NAME = 'Contoso.Browser';
const PUBLISHER = 'abcdef1234567';
const OTHER_PUBLISHER = 'zyxwvu7654321';
const RELATIVE_PATH = 'App\\Browser.exe';

function sha256(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}

function entry(name, directory = true) {
  return { name, isDirectory: () => directory };
}

function msixDirectory(version, options = {}) {
  const {
    packageName = PACKAGE_NAME,
    arch = 'x64',
    resourceId = '',
    publisherId = PUBLISHER,
  } = options;
  return `${packageName}_${version}_${arch}_${resourceId}_${publisherId}`;
}

function msixPath(version, options = {}) {
  return `${MSIX_ROOT}\\${msixDirectory(version, options)}\\${RELATIVE_PATH}`;
}

function fakeFs({ dirs = {}, files = [] } = {}) {
  const fileSet = new Set(files);
  const calls = { readdir: [], access: [] };
  return {
    calls,
    async access(target) {
      calls.access.push(target);
      if (!fileSet.has(target)) {
        throw Object.assign(new Error(`ENOENT: ${target}`), { code: 'ENOENT' });
      }
    },
    async readdir(root, options) {
      calls.readdir.push({ root, options });
      if (Object.prototype.hasOwnProperty.call(dirs, root)) {
        const result = dirs[root];
        if (result instanceof Error) throw result;
        return result;
      }
      throw Object.assign(new Error(`ENOENT: ${root}`), { code: 'ENOENT' });
    },
  };
}

test('compareDottedVersions compares numeric dotted versions', () => {
  assert.equal(compareDottedVersions('20.3155.2.0', '20.3155.1.0'), 1);
  assert.equal(compareDottedVersions('1.10.0', '1.9.0'), 1);
  assert.equal(compareDottedVersions('1.2.3', '1.2.3.0'), 0);
  assert.equal(compareDottedVersions('1.2.2.9', '1.2.3'), -1);
});

test('parseWindowsVersionedExecutable parses MSIX and Squirrel paths', () => {
  const msix = parseWindowsVersionedExecutable(
    'C:/Program Files/WindowsApps/Contoso.Browser_20.3155.1.0_x64__abcdef1234567/App/Browser.exe',
  );
  assert.deepEqual(msix, {
    kind: 'msix',
    root: MSIX_ROOT,
    packageName: PACKAGE_NAME,
    version: '20.3155.1.0',
    arch: 'x64',
    resourceId: '',
    publisherId: PUBLISHER,
    packageFamily: `${PACKAGE_NAME}_${PUBLISHER}`,
    relativePath: RELATIVE_PATH,
    stableKey: 'msix:contoso.browser|abcdef1234567|x64|app\\browser.exe',
  });

  const squirrel = parseWindowsVersionedExecutable(
    'C:\\Users\\Test\\AppData\\Local\\Programs\\Contoso\\app-2.3.4\\resources\\app.exe',
  );
  assert.deepEqual(squirrel, {
    kind: 'squirrel',
    appRoot: 'C:\\Users\\Test\\AppData\\Local\\Programs\\Contoso',
    version: '2.3.4',
    relativePath: 'resources\\app.exe',
    stableKey: 'squirrel:c:\\users\\test\\appdata\\local\\programs\\contoso|resources\\app.exe',
  });

  assert.equal(parseWindowsVersionedExecutable('C:\\Program Files\\Contoso\\browser.exe'), null);
  assert.equal(parseWindowsVersionedExecutable(''), null);
  assert.equal(parseWindowsVersionedExecutable(null), null);
});

test('stableWindowsApplicationIdentity hashes version-independent stable keys', () => {
  const oldPath = msixPath('20.3155.1.0');
  const newPath = msixPath('20.3155.2.0');
  const oldIdentity = stableWindowsApplicationIdentity(oldPath);
  const newIdentity = stableWindowsApplicationIdentity(newPath);

  assert.equal(oldIdentity, newIdentity);
  assert.equal(oldIdentity, `msix:${sha256('msix:contoso.browser|abcdef1234567|x64|app\\browser.exe')}`);
  assert.equal(stableWindowsApplicationIdentity('C:\\Program Files\\Contoso\\browser.exe'), null);

  const squirrelIdentity = stableWindowsApplicationIdentity(
    'C:\\Users\\Test\\AppData\\Local\\Programs\\Contoso\\app-1.2.3\\Contoso.exe',
  );
  assert.match(squirrelIdentity, /^squirrel:[0-9a-f]{64}$/);
});

test('matchesWindowsApplicationIdentity supports stable identities and legacy path migration', () => {
  const oldPath = msixPath('20.3155.1.0');
  const newPath = msixPath('20.3155.2.0');
  const stored = {
    identity: `path:${sha256(oldPath)}`,
    executablePath: oldPath,
  };
  const local = {
    identity: stableWindowsApplicationIdentity(newPath),
    executablePath: newPath,
  };

  assert.notEqual(stored.identity, local.identity);
  assert.equal(matchesWindowsApplicationIdentity(stored, local), true);
  assert.equal(matchesWindowsApplicationIdentity({ path: oldPath }, { executablePath: newPath }), true);
  assert.equal(matchesWindowsApplicationIdentity({ identity: 'stable:one' }, { identity: 'stable:one' }), true);
  assert.equal(matchesWindowsApplicationIdentity({ identity: 'stable:one' }, { identity: 'stable:two' }), false);
  assert.equal(
    matchesWindowsApplicationIdentity(
      { path: 'C:\\Program Files\\Contoso\\browser.exe' },
      { path: 'C:\\Program Files\\Contoso\\browser.exe' },
    ),
    false,
  );

  const squirrelPath = 'C:\\Users\\Test\\AppData\\Local\\Programs\\Contoso\\app-1.0.0\\Contoso.exe';
  assert.equal(matchesWindowsApplicationIdentity({ path: oldPath }, { path: squirrelPath }), false);
});

test('resolveWindowsVersionedExecutable upgrades MSIX from the newest matching WindowsApps directory', async () => {
  const target = msixPath('20.3155.1.0');
  const expected = msixPath('20.3155.10.0');
  const entries = [
    entry(msixDirectory('20.3155.9.0')),
    entry(msixDirectory('20.3155.10.0')),
    entry(msixDirectory('99.0.0.0', { publisherId: OTHER_PUBLISHER })),
    entry(msixDirectory('98.0.0.0', { arch: 'arm64' })),
    entry(msixDirectory('97.0.0.0', { resourceId: 'Neutral' })),
    entry(msixDirectory('96.0.0.0', { packageName: 'Other.Browser' })),
    entry(msixDirectory('20.3155.20.0')),
    entry('notes.txt', false),
  ];
  const files = [
    expected,
    msixPath('20.3155.9.0'),
    msixPath('99.0.0.0', { publisherId: OTHER_PUBLISHER }),
    msixPath('98.0.0.0', { arch: 'arm64' }),
    msixPath('97.0.0.0', { resourceId: 'Neutral' }),
    msixPath('96.0.0.0', { packageName: 'Other.Browser' }),
  ];
  const fs = fakeFs({ dirs: { [MSIX_ROOT]: entries }, files });
  let queryCalls = 0;

  const result = await resolveWindowsVersionedExecutable(target, {
    fs,
    queryAppxInstallLocation: async () => {
      queryCalls += 1;
      return '';
    },
  });

  assert.equal(result, expected);
  assert.equal(queryCalls, 0);
  assert.deepEqual(fs.calls.readdir[0], {
    root: MSIX_ROOT,
    options: { withFileTypes: true },
  });
});

test('resolveWindowsVersionedExecutable falls back to Appx lookup when WindowsApps is inaccessible', async () => {
  const target = msixPath('20.3155.1.0');
  const installLocation = `${MSIX_ROOT}\\${msixDirectory('20.3155.5.0')}`;
  const expected = `${installLocation}\\${RELATIVE_PATH}`;
  const fs = fakeFs({
    dirs: {
      [MSIX_ROOT]: Object.assign(new Error('Access denied'), { code: 'EACCES' }),
    },
    files: [expected],
  });
  let queried = null;

  const result = await resolveWindowsVersionedExecutable(target, {
    fs,
    queryAppxInstallLocation: async (parsed) => {
      queried = parsed;
      return installLocation;
    },
  });

  assert.equal(result, expected);
  assert.equal(queried.packageName, PACKAGE_NAME);
  assert.equal(queried.packageFamily, `${PACKAGE_NAME}_${PUBLISHER}`);
});

test('resolveWindowsVersionedExecutable rejects Appx results with mismatched publisher or architecture', async () => {
  const target = msixPath('20.3155.1.0');
  const cases = [
    { label: 'publisher', options: { publisherId: OTHER_PUBLISHER } },
    { label: 'architecture', options: { arch: 'arm64' } },
  ];

  for (const testCase of cases) {
    const installLocation = `${MSIX_ROOT}\\${msixDirectory('20.3155.5.0', testCase.options)}`;
    const mismatchedFile = `${installLocation}\\${RELATIVE_PATH}`;
    const fs = fakeFs({
      dirs: {
        [MSIX_ROOT]: Object.assign(new Error('Access denied'), { code: 'EACCES' }),
      },
      files: [mismatchedFile],
    });
    let queryCalls = 0;

    const result = await resolveWindowsVersionedExecutable(target, {
      fs,
      queryAppxInstallLocation: async () => {
        queryCalls += 1;
        return installLocation;
      },
    });

    assert.equal(result, target, testCase.label);
    assert.equal(queryCalls, 1, testCase.label);
  }
});

test('resolveWindowsVersionedExecutable upgrades Squirrel installations', async () => {
  const appRoot = 'C:\\Users\\Test\\AppData\\Local\\Programs\\Contoso';
  const target = `${appRoot}\\app-1.2.3\\Contoso.exe`;
  const expected = `${appRoot}\\app-1.10.0\\Contoso.exe`;
  const entries = [
    entry('app-1.9.0'),
    entry('app-1.10.0'),
    entry('app-2.0.0'),
    entry('app-latest'),
    entry('app-3.0.0', false),
  ];
  const fs = fakeFs({
    dirs: { [appRoot]: entries },
    files: [
      `${appRoot}\\app-1.9.0\\Contoso.exe`,
      expected,
    ],
  });

  const result = await resolveWindowsVersionedExecutable(target, { fs });

  assert.equal(result, expected);
  assert.equal(fs.calls.access.includes(target), true);
  assert.deepEqual(fs.calls.readdir[0], {
    root: appRoot,
    options: { withFileTypes: true },
  });
});