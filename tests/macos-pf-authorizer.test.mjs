import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, mkdir, realpath, writeFile, readFile, chmod, rm, symlink, link, stat, lstat, readdir, copyFile } from 'node:fs/promises';
import { tmpdir, userInfo } from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { execFile, spawn } from 'node:child_process';
import { PF_MANIFEST_FILES } from '../native/macos-pf-routing/controller.mjs';

const exec = promisify(execFile);
const source = fileURLToPath(new URL('../native/macos-pf-routing/authorize-install.c', import.meta.url));
const onlyMac = { skip: process.platform !== 'darwin' };
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const helperBytes = '#!/bin/sh\n# Inert owned test data; never executed.\nexit 91\n';
const manifestBytes = '{"component":"owned-authorizer-test","ready":false}\n';
const priorFixtureHelper = '# owned prior snapshot, never executed\n';
const priorFixtureManifest = '{"fixturePrior":true}\n';

async function fixture(callback, { entries, count, manifestHash, harness } = {}) {
  const directory = await realpath(await mkdtemp(path.join(tmpdir(), 'envara-authorizer-test-')));
  try {
    await writeFile(path.join(directory, 'EnvaraPFHelper'), helperBytes, { mode: 0o755 });
    await writeFile(path.join(directory, 'manifest.json'), manifestBytes, { mode: 0o644 });
    const files = entries ?? [
      { name: 'EnvaraPFHelper', hash: digest(helperBytes), mode: '0755' },
      { name: 'manifest.json', hash: digest(manifestBytes), mode: '0644' },
    ];
    await writeFile(path.join(directory, 'installer-manifest.h'),
      `#define ENVARA_PF_INSTALL_MANIFEST_SHA256 ${JSON.stringify(manifestHash ?? digest(manifestBytes))}\n` +
      'typedef struct {const char *name;const char *sha256;unsigned int mode;} EnvaraPFInstallFile;\n' +
      `static const EnvaraPFInstallFile ENVARA_PF_INSTALL_FILES[]={${files.map(file => `{${JSON.stringify(file.name)},${JSON.stringify(file.hash)},${file.mode}}`).join(',')}};\n` +
      `#define ENVARA_PF_INSTALL_FILE_COUNT ${count ?? '(sizeof(ENVARA_PF_INSTALL_FILES)/sizeof(ENVARA_PF_INSTALL_FILES[0]))'}\n`);
    const input = harness ? path.join(directory, 'relay-fixture.c') : source;
    if (harness) await writeFile(input, harness.replace('AUTHORIZE_SOURCE', JSON.stringify(source)));
    const binary = path.join(directory, 'EnvaraPFInstall');
    const compiled = await exec('/usr/bin/clang', ['-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-I', directory,
      input, '-framework', 'Security', '-o', binary], { timeout: 30000, maxBuffer: 1024 * 1024 });
    assert.equal(compiled.stderr, '', 'strict compilation must have no warnings');
    await rm(path.join(directory, 'installer-manifest.h'));
    return await callback({ directory, binary });
  } finally { await rm(directory, { recursive: true, force: true }); }
}

async function plan(binary, args = ['--plan'], testCase = 'read-only-plan') {
  try {
    const result = await exec(binary, args, { timeout: 15000, maxBuffer: 1024 * 1024 });
    return { code: 0, signal: null, value: JSON.parse(result.stdout), stderr: result.stderr };
  } catch (error) {
    const diagnostic = JSON.stringify({ case: testCase, code: error.code ?? null, signal: error.signal ?? null,
      killed: error.killed === true, stdoutBytes: Buffer.byteLength(error.stdout ?? '') });
    assert.equal(typeof error.code, 'number', `fixture must exit normally: ${diagnostic}`);
    assert.equal(error.signal ?? null, null, `fixture must not be terminated by a signal: ${diagnostic}`);
    return { code: error.code, signal: null, value: JSON.parse(error.stdout), stderr: error.stderr };
  }
}

async function inventory(directory) {
  return Promise.all((await readdir(directory)).sort().map(async name => {
    const file = path.join(directory, name), info = await stat(file);
    return { name, sha256: digest(await readFile(file)), mode: info.mode & 0o7777, mtime: info.mtimeMs };
  }));
}

test('native default and explicit plans inspect real held file FDs without mutation or activation', onlyMac, async () => {
  await fixture(async ({ directory, binary }) => {
    const before = await inventory(directory);
    for (const args of [[], ['--plan']]) {
      const { code, value, stderr } = await plan(binary, args);
      assert.equal(code, 0); assert.equal(stderr, '');
      assert.equal(value.schema, 'envara.macos-pf-install/v1');
      assert.equal(value.action, 'installedResourcesOnly');
      assert.equal(value.readOnly, true); assert.equal(value.sourceVerified, true);
      assert.equal(value.ready, false); assert.equal(value.productionReady, false);
      assert.equal(value.systemInstallation, false); assert.equal(value.activation, false);
      assert.equal(value.requiresAppleDeveloperIdentity, false);
      assert.equal(value.bootstrapIdentityBound, false);
      assert.equal(value.manifestSHA256, digest(manifestBytes));
      assert.equal(value.source, directory);
      assert.equal(Object.hasOwn(value, 'compiledSource'), false);
      assert.deepEqual(value.operations, { copyFixedResources: true, changePF: false, createGroups: false,
        createTunnel: false, startDaemon: false, launchApplication: false });
      assert.equal(value.controlledExperiment.separateApprovalRequired, true);
      assert.equal(value.controlledExperiment.boundedSeconds, 180);
      if (value.existingInstallation === 'absent') assert.equal(value.canRequestInstall, true,
        'ordinary absent-ACL root directories must not be mistaken for unsafe ACLs');
      if (value.existingInstallation === 'known-prior') {
        assert.match(value.priorManifestSHA256 ?? '', /^[0-9a-f]{64}$/);
        assert.notEqual(value.priorManifestSHA256, value.manifestSHA256);
        assert.equal(value.requiresUpgradeApproval, true);
        assert.equal(value.canRequestInstall, (value.controlledRuntimeAbsent || value.privateRuntimeInspectionRequired) && !value.needsManualReview,
          'a verified prior may request an administrator precheck but cannot assume private runtime contents are empty');
        if (value.privateRuntimeInspectionRequired) {
          assert.equal(value.controlledRuntimeAbsent, false); assert.equal(value.canRequestAuthorizationForInspection, true);
          assert.equal(value.reason, 'privileged-runtime-inspection-required');
        }
      }
    }
    assert.deepEqual(await inventory(directory), before);
  });
});

test('a relocated installer resolves only its adjacent pinned resources without a compiled build path', onlyMac, async () => {
  await fixture(async ({ directory, binary }) => {
    assert.equal((await readFile(binary)).includes(Buffer.from(directory)), false, 'the compiled installer must not contain its build directory');
    const relocated = path.join(directory, 'relocated-payload');
    await mkdir(relocated);
    for (const name of ['EnvaraPFInstall', 'EnvaraPFHelper', 'manifest.json'])
      await copyFile(path.join(directory, name), path.join(relocated, name));
    await writeFile(path.join(directory, 'EnvaraPFHelper'), 'changed original fixture');
    const original = await plan(binary);
    assert.equal(original.value.sourceVerified, false);
    const moved = await plan(path.join(relocated, 'EnvaraPFInstall'));
    assert.equal(moved.code, 0); assert.equal(moved.value.sourceVerified, true);
    assert.equal(moved.value.source, relocated);
    assert.equal(moved.value.manifestSHA256, digest(manifestBytes));
    assert.equal(moved.value.readOnly, true); assert.equal(moved.value.ready, false);
    assert.equal(moved.value.systemInstallation, false); assert.equal(moved.value.activation, false);
    assert.equal(Object.hasOwn(moved.value, 'compiledSource'), false);
    await writeFile(path.join(relocated, 'EnvaraPFHelper'), 'changed relocated fixture');
    assert.equal((await plan(path.join(relocated, 'EnvaraPFInstall'))).value.sourceVerified, false);
  });
});

test('production installer source generation contains no compile-time resource directory', async () => {
  const [builder, authorizer] = await Promise.all([
    readFile(new URL('../scripts/build-macos-pf-routing.mjs', import.meta.url), 'utf8'), readFile(source, 'utf8'),
  ]);
  assert.doesNotMatch(builder, /ENVARA_PF_INSTALL_SOURCE|compiledSource/);
  assert.doesNotMatch(authorizer, /ENVARA_PF_INSTALL_SOURCE|compiledSource/);
  assert.match(authorizer, /_NSGetExecutablePath\(raw, &count\)/);
  assert.match(authorizer, /if \(!self_source\(executable, source_path\)\)/);
});

test('native plan refuses mutated resource bytes even when source path is unchanged', onlyMac, async () => {
  await fixture(async ({ directory, binary }) => {
    await writeFile(path.join(directory, 'EnvaraPFHelper'), helperBytes + 'changed\n');
    const result = await plan(binary);
    assert.equal(result.code, 1); assert.equal(result.value.sourceVerified, false);
    assert.equal(result.value.reason, 'resource-hash-mismatch');
    assert.equal(result.value.canRequestInstall, false);
  });
});

test('native plan refuses symlink and hardlink resources instead of trusting matching bytes', onlyMac, async () => {
  await fixture(async ({ directory, binary }) => {
    const helper = path.join(directory, 'EnvaraPFHelper'), other = path.join(directory, 'other');
    await writeFile(other, helperBytes); await rm(helper); await symlink(other, helper);
    let result = await plan(binary);
    assert.equal(result.code, 1); assert.equal(result.value.reason, 'resource-path-unsafe');
    await rm(helper); await link(other, helper);
    result = await plan(binary);
    assert.equal(result.code, 1); assert.equal(result.value.reason, 'resource-file-unsafe');
  });
});

test('native plan refuses missing resource files', onlyMac, async () => {
  await fixture(async ({ directory, binary }) => {
    await rm(path.join(directory, 'manifest.json'));
    const result = await plan(binary);
    assert.equal(result.code, 1); assert.equal(result.value.reason, 'resource-path-unsafe');
    assert.equal(result.value.sourceVerified, false);
  });
});

test('fixed operation parser rejects caller commands and extra authorization arguments before requesting rights', onlyMac, async () => {
  await fixture(async ({ binary }) => {
    for (const args of [['--exec'], ['--request-install', '/untrusted'], ['--request-controlled-experiment', '--caller-uid'], ['--plan', '/untrusted']]) {
      const result = await plan(binary, args);
      assert.equal(result.code, 1); assert.equal(result.value.reason, 'invalid-fixed-operation');
      assert.equal(result.value.ready, false);
    }
  });
});

test('invalid compiled paths, modes and count fail safely in real native plan', onlyMac, async () => {
  const base = [{ name: 'EnvaraPFHelper', hash: digest(helperBytes), mode: '0755' },
    { name: 'manifest.json', hash: digest(manifestBytes), mode: '0644' }];
  for (const options of [
    { entries: [{ ...base[0], name: '../outside' }, base[1]] },
    { entries: [{ ...base[0], mode: '04755' }, base[1]] },
    { entries: [base[0], base[0], base[1]] },
    { entries: base, count: '999' },
    { entries: base, count: '0' },
    { entries: base, manifestHash: 'invalid"digest' },
  ]) await fixture(async ({ binary }) => {
    const result = await plan(binary, ['--plan'], options.count ? 'declared-count-mismatch' :
      options.manifestHash ? 'manifest-digest-invalid' : 'compiled-entry-invalid');
    assert.equal(result.code, 1); assert.equal(result.value.sourceVerified, false);
    assert.equal(result.value.reason, 'fixed-manifest-invalid');
    assert.equal(result.value.canRequestInstall, false);
    assert.equal(result.value.files.length, options.entries.length);
  }, options);
});

// Calls the actual production relay through a compile-time fixture main. The
// peer is an unprivileged fork with an anonymous AF_UNIX socket pair: there is
// no Security request, installed helper, networking, root entry or system edit.
const relayHarness = `
#define main envara_installer_entry
#include AUTHORIZE_SOURCE
#undef main
#include <sys/wait.h>
#include <sys/resource.h>
int main(int argc, char **argv) {
    if (argc != 2) return 90;
    if (!strcmp(argv[1], "idle-unbounded")) {
        /* The production session relay has no deadline. While its peer is idle
         * it must wait in poll rather than spin. The relay's own CPU time over
         * one idle second is reported for the test to bound. */
        int idle[2]; if (socketpair(AF_UNIX, SOCK_STREAM, 0, idle)) return 110;
        pid_t peer = fork(); if (peer < 0) return 111;
        if (!peer) { close(idle[0]); usleep(1000000); close(idle[1]); _exit(0); }
        close(idle[1]);
        struct rusage before, after; if (getrusage(RUSAGE_SELF, &before)) return 112;
        bool okay = relay_helper(idle[0], RELAY_SECONDS);
        if (getrusage(RUSAGE_SELF, &after)) return 113;
        close(idle[0]); int status = 0;
        if (waitpid(peer, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status)) return 114;
        long used = (long)(after.ru_utime.tv_sec - before.ru_utime.tv_sec) * 1000000L + (long)(after.ru_utime.tv_usec - before.ru_utime.tv_usec) +
            (long)(after.ru_stime.tv_sec - before.ru_stime.tv_sec) * 1000000L + (long)(after.ru_stime.tv_usec - before.ru_stime.tv_usec);
        printf("%ld\\n", used); fflush(stdout);
        return okay ? 0 : 115;
    }
    if (!strcmp(argv[1], "not-bidirectional")) {
        int descriptors[2]; if (pipe(descriptors)) return 91;
        bool okay = relay_helper(descriptors[0], 1.0);
        close(descriptors[0]); close(descriptors[1]);
        return !okay && !strcmp(failure, "private-bidirectional-communication-required") ? 0 : 92;
    }
    int pair[2]; if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return 93;
    pid_t child = fork(); if (child < 0) return 94;
    if (!child) {
        close(pair[0]);
        if (!strcmp(argv[1], "deadline")) { usleep(200000); close(pair[1]); _exit(0); }
        unsigned char bytes[4096]; size_t received = 0;
        for (;;) {
            ssize_t size = read(pair[1], bytes, sizeof(bytes));
            if (size < 0 && errno == EINTR) continue;
            if (size < 0) _exit(95); if (!size) break;
            for (ssize_t i = 0; i < size; i++) if (bytes[i] != (unsigned char)((received + (size_t)i) % 251)) _exit(96);
            received += (size_t)size;
        }
        if (received != 262144) _exit(97);
        for (size_t offset = 0; offset < 524288; offset += sizeof(bytes)) {
            for (size_t i = 0; i < sizeof(bytes); i++) bytes[i] = (unsigned char)((offset + i) % 239);
            if (!write_all(pair[1], bytes, sizeof(bytes))) _exit(98);
        }
        close(pair[1]); _exit(0);
    }
    close(pair[1]);
    bool timeout_case = !strcmp(argv[1], "deadline");
    bool okay = relay_helper(pair[0], timeout_case ? 0.025 : 5.0);
    close(pair[0]); int status = 0;
    if (waitpid(child, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status)) return 99;
    if (timeout_case) return !okay && !strcmp(failure, "controlled-session-deadline") ? 0 : 100;
    return okay ? 0 : 101;
}
`;

async function runRelay(binary, argument, input = Buffer.alloc(0)) {
  return new Promise((resolve, reject) => {
    const child = spawn(binary, [argument], { stdio: ['pipe', 'pipe', 'pipe'] });
    const output = [], errors = [];
    const timeout = setTimeout(() => { child.kill(); reject(new Error('owned relay fixture timed out')); }, 10000);
    child.on('error', reject);
    child.stdout.on('data', bytes => output.push(bytes));
    child.stderr.on('data', bytes => errors.push(bytes));
    child.stdin.on('error', error => { if (error.code !== 'EPIPE') reject(error); });
    child.on('close', (code, signal) => { clearTimeout(timeout); resolve({ code, signal,
      output: Buffer.concat(output), errors: Buffer.concat(errors).toString() }); });
    child.stdin.end(input);
  });
}

test('real production relay drains 512KiB final response after 256KiB input write-half close', onlyMac, async () => {
  await fixture(async ({ binary }) => {
    const input = Buffer.alloc(262144), expected = Buffer.alloc(524288);
    for (let i = 0; i < input.length; i++) input[i] = i % 251;
    for (let i = 0; i < expected.length; i++) expected[i] = i % 239;
    const result = await runRelay(binary, 'tail', input);
    assert.equal(result.code, 0); assert.equal(result.signal, null); assert.equal(result.errors, '');
    assert.deepEqual(result.output, expected, 'private final response must not be truncated at stdin EOF');
  }, { harness: relayHarness });
});

test('production relay refuses a unidirectional pipe rather than pretending JSONL is bidirectional', onlyMac, async () => {
  await fixture(async ({ binary }) => {
    const result = await runRelay(binary, 'not-bidirectional');
    assert.equal(result.code, 0); assert.equal(result.output.length, 0); assert.equal(result.errors, '');
  }, { harness: relayHarness });
});

test('the unbounded session relay waits while its peer is idle instead of spinning', onlyMac, async () => {
  /* A real attach session held its carrier at about 20% of a core for hours:
   * the zero deadline that means "unbounded" produced a zero poll timeout.
   * Measured: about 190 ms of CPU per idle second spinning, under 0.05 ms
   * waiting, so the bound sits far from both. */
  await fixture(async ({ binary }) => {
    const result = await runRelay(binary, 'idle-unbounded');
    assert.equal(result.code, 0, result.errors); assert.equal(result.errors, '');
    const used = Number(result.output.toString().trim());
    assert.ok(Number.isSafeInteger(used) && used >= 0 && used < 20000, `one idle second cost ${used} microseconds of CPU`);
  }, { harness: relayHarness });
});
test('production relay bounds a silent owned socket peer and preserves timeout reason', onlyMac, async () => {
  await fixture(async ({ binary }) => {
    const result = await runRelay(binary, 'deadline');
    assert.equal(result.code, 0); assert.equal(result.output.length, 0); assert.equal(result.errors, '');
  }, { harness: relayHarness });
});

const upgradeHarness = `
#define main envara_installer_entry
#include AUTHORIZE_SOURCE
#undef main
static const EnvaraPFInstallFile fixture_prior_files[]={
 {"EnvaraPFHelper","${digest(priorFixtureHelper)}",0755},
 {"manifest.json","${digest(priorFixtureManifest)}",0644}
};
static const InstallSnapshot fixture_prior={"${digest(priorFixtureManifest)}",fixture_prior_files,2};
typedef struct { const InstallSnapshot *snapshot; const char *mode; bool old; int calls,parent; } FixtureContext;
static bool fixture_validator(int fd,void *value){
 FixtureContext *context=value;context->calls++;
 bool tamper=(context->old&&!strcmp(context->mode,"tamper-backup")&&context->calls==2)||
  (!context->old&&!strcmp(context->mode,"rollback")&&context->calls==2);
 if(tamper){int file=openat(fd,"EnvaraPFHelper",O_WRONLY|O_TRUNC|O_NOFOLLOW);if(file<0)return false;
  bool wrote=write_all(file,(const unsigned char *)"corrupted owned test data\\n",26);close(file);if(!wrote)return false;}
 if(context->old&&((!strcmp(context->mode,"replace-before")&&context->calls==1)||
  (!strcmp(context->mode,"replace-after")&&context->calls==2))){
  const char *evidence=context->calls==1?"held-old":"held-new";
  if(renameat(context->parent,INSTALL_NAME,context->parent,evidence)||renameat(context->parent,"replacement",context->parent,INSTALL_NAME))return false;
 }
 return snapshot_matches(fd,context->snapshot,false);
}
int main(int argc,char **argv){
 if(argc!=3)return 91;
 int parent=absolute_directory(argv[2],false);if(parent<0)return 92;
 if(!strcmp(argv[1],"lock-contention")){
  int contender=absolute_directory(argv[2],false);if(contender<0)return 95;
  if(flock(parent,LOCK_SH|LOCK_NB))return 96;
  bool blockedWriter=flock(contender,LOCK_EX|LOCK_NB)<0&&(errno==EWOULDBLOCK||errno==EAGAIN);
  close(parent);
  bool releasedWriter=flock(contender,LOCK_EX|LOCK_NB)==0;
  int reader=absolute_directory(argv[2],false);if(reader<0)return 97;
  bool blockedReader=flock(reader,LOCK_SH|LOCK_NB)<0&&(errno==EWOULDBLOCK||errno==EAGAIN);
  close(contender);
  bool releasedReader=flock(reader,LOCK_SH|LOCK_NB)==0;
  printf("{\\"blockedWriter\\":%s,\\"releasedWriter\\":%s,\\"blockedReader\\":%s,\\"releasedReader\\":%s}\\n",
   blockedWriter?"true":"false",releasedWriter?"true":"false",blockedReader?"true":"false",releasedReader?"true":"false");
  close(reader);return 0;
 }
 if(flock(parent,LOCK_EX|LOCK_NB)){close(parent);return 93;}
 const char *stage_name=STAGE_PREFIX "owned-test";
 int old=directory_at(parent,INSTALL_NAME,false,false),fresh=directory_at(parent,stage_name,false,false);
 if(old<0||fresh<0)return 94;
 if(!strcmp(argv[1],"inspect")||!strcmp(argv[1],"inspect-cleanup")){
  bool matches=snapshot_matches(fresh,&current_snapshot,false);
  bool cleanup=!strcmp(argv[1],"inspect-cleanup")&&cleanup_exact_snapshot(parent,stage_name,fresh,&current_snapshot,false);
  printf("{\\"matches\\":%s,\\"rootMetadataAccepted\\":%s,\\"cleanup\\":%s,\\"pendingStage\\":%s}\\n",
   matches?"true":"false",snapshot_matches(fresh,&current_snapshot,true)?"true":"false",cleanup?"true":"false",pending_stage(parent)?"true":"false");
  close(old);close(fresh);close(parent);return 0;
 }
 FixtureContext before={&fixture_prior,argv[1],true,0,parent},after={&current_snapshot,argv[1],false,0,parent};
 ExchangeResult result=exchange_known_snapshot(parent,stage_name,INSTALL_NAME,old,fresh,fixture_validator,&before,fixture_validator,&after);
 bool cleanup=false;
 if(!strcmp(argv[1],"commit-cleanup")&&result==EXCHANGE_COMMITTED)cleanup=cleanup_exact_snapshot(parent,stage_name,old,&fixture_prior,false);
 printf("{\\"result\\":%d,\\"cleanup\\":%s,\\"pendingStage\\":%s}\\n",(int)result,cleanup?"true":"false",pending_stage(parent)?"true":"false");
 close(old);close(fresh);close(parent);return 0;
}
`;

async function ownedUpgradeLayout(directory) {
  const parent = await mkdtemp(path.join(directory, 'owned-upgrade-'));
  const old = path.join(parent, 'io.envara.pf-routing'), stage = path.join(parent, '.io.envara.pf-routing-stage-owned-test');
  await mkdir(old); await mkdir(stage);
  await writeFile(path.join(old, 'EnvaraPFHelper'), priorFixtureHelper, { mode: 0o755 });
  await writeFile(path.join(old, 'manifest.json'), priorFixtureManifest, { mode: 0o644 });
  await writeFile(path.join(stage, 'EnvaraPFHelper'), helperBytes, { mode: 0o755 });
  await writeFile(path.join(stage, 'manifest.json'), manifestBytes, { mode: 0o644 });
  await mkdir(path.join(parent, 'replacement'));
  await writeFile(path.join(parent, 'replacement/unknown-marker'), 'preserve unknown installation');
  return { parent, old, stage };
}
async function runUpgradeFixture(binary, mode, parent) {
  const result = await exec(binary, [mode, parent], { timeout: 10000, maxBuffer: 65536 });
  assert.equal(result.stderr, ''); return JSON.parse(result.stdout);
}

test('source trust tables validate self-consistent priors against the fixed allowed PF inventory', async () => {
  const contents = await readFile(source, 'utf8');
  const table = contents.match(/PRIOR_ALLOWED_FILES\[\]\s*=\s*\{([\s\S]*?)\n\};/)?.[1];
  assert.ok(table, 'authorize-install.c must define PRIOR_ALLOWED_FILES');
  const entries = [...table.matchAll(/\{"([^"\n]+)",\s*(0[0-7]{3}),\s*(true|false)\}/g)];
  assert.deepEqual(entries.map(([, name]) => name).sort(), Object.keys(PF_MANIFEST_FILES).sort());
  for (const [, name, mode] of entries) {
    assert.equal(mode, PF_MANIFEST_FILES[name] === true ? '0755' : '0644');
  }
  const snapshotMatcher = contents.match(/static bool snapshot_matches\([^)]*\)\s*\{([\s\S]*?)\n\}/)?.[1];
  assert.ok(snapshotMatcher.includes('snapshot->count'));
  assert.ok(snapshotMatcher.includes('&snapshot->files[i]'));
  assert.ok(snapshotMatcher.includes('exact_snapshot_tree(fd, "", 0, snapshot, root_owned)'));
  assert.doesNotMatch(snapshotMatcher, /ACTUAL_FILE_COUNT|ENVARA_PF_INSTALL_FILE_COUNT|ENVARA_PF_INSTALL_FILES/);
  const classifier = contents.match(/static int existing_installation\([^)]*\)\s*\{([\s\S]*?)\n\}/)?.[1];
  assert.ok(classifier.includes('load_self_consistent_prior(fd, true, target)'));
});

test('production upgrade exchange commits and preserves crash backup until exact owned cleanup', onlyMac, async () => {
  await fixture(async ({ directory, binary }) => {
    for (const mode of ['commit', 'commit-cleanup']) {
      const layout = await ownedUpgradeLayout(directory);
      const result = await runUpgradeFixture(binary, mode, layout.parent);
      assert.equal(result.result, 1); assert.equal(await readFile(path.join(layout.old, 'EnvaraPFHelper'), 'utf8'), helperBytes);
      if (mode === 'commit') {
        assert.equal(result.pendingStage, true, 'crash-left prior evidence must block idempotent completion');
        assert.equal(await readFile(path.join(layout.stage, 'EnvaraPFHelper'), 'utf8'), priorFixtureHelper);
      } else {
        assert.equal(result.cleanup, true); assert.equal(result.pendingStage, false);
        await assert.rejects(stat(layout.stage), { code: 'ENOENT' });
      }
    }
  }, { harness: upgradeHarness });
});

test('production upgrade rolls back corrupt new bytes and preserves unknown replacements or corrupt prior evidence', onlyMac, async () => {
  await fixture(async ({ directory, binary }) => {
    for (const [mode, resultCode] of [['rollback', 2], ['replace-before', 0], ['replace-after', 3], ['tamper-backup', 3]]) {
      const layout = await ownedUpgradeLayout(directory);
      const result = await runUpgradeFixture(binary, mode, layout.parent);
      assert.equal(result.result, resultCode, mode); assert.equal(result.pendingStage, true, mode);
      if (mode === 'rollback') {
        assert.equal(await readFile(path.join(layout.old, 'EnvaraPFHelper'), 'utf8'), priorFixtureHelper);
        assert.equal(await readFile(path.join(layout.stage, 'EnvaraPFHelper'), 'utf8'), 'corrupted owned test data\n');
      } else if (mode.startsWith('replace-')) {
        assert.equal(await readFile(path.join(layout.old, 'unknown-marker'), 'utf8'), 'preserve unknown installation');
        const evidence = path.join(layout.parent, mode === 'replace-before' ? 'held-old' : 'held-new', 'EnvaraPFHelper');
        assert.equal(await readFile(evidence, 'utf8'), mode === 'replace-before' ? priorFixtureHelper : helperBytes);
      } else {
        assert.equal(await readFile(path.join(layout.old, 'EnvaraPFHelper'), 'utf8'), helperBytes);
        assert.equal(await readFile(path.join(layout.stage, 'EnvaraPFHelper'), 'utf8'), 'corrupted owned test data\n');
      }
    }
  }, { harness: upgradeHarness });
});

test('shared production snapshot validation refuses unknown, mode, link, symlink and ownership substitutions in owned temp', onlyMac, async () => {
  await fixture(async ({ directory, binary }) => {
    for (const variant of ['exact', 'unknown', 'mode', 'symlink', 'hardlink', 'corrupt']) {
      const layout = await ownedUpgradeLayout(directory), file = path.join(layout.stage, 'EnvaraPFHelper');
      if (variant === 'unknown') await writeFile(path.join(layout.stage, 'unknown'), 'unknown');
      if (variant === 'mode') await chmod(file, 0o666);
      if (variant === 'symlink' || variant === 'hardlink') {
        const alternate = path.join(layout.parent, 'linked'); await writeFile(alternate, helperBytes, { mode: 0o755 });
        await rm(file); if (variant === 'symlink') await symlink(alternate, file); else await link(alternate, file);
      }
      if (variant === 'corrupt') await writeFile(file, helperBytes + 'changed');
      const result = await runUpgradeFixture(binary, variant === 'exact' ? 'inspect' : 'inspect-cleanup', layout.parent);
      assert.equal(result.matches, variant === 'exact', variant);
      assert.equal(result.rootMetadataAccepted, false, 'owned user fixtures cannot become privileged installed snapshots');
      assert.equal(result.pendingStage, true);
      assert.equal(result.cleanup, false, 'unknown or malformed staging must remain available for manual review');
      assert.equal((await stat(layout.stage)).isDirectory(), true);
      assert.equal(await readFile(path.join(layout.old, 'EnvaraPFHelper'), 'utf8'), priorFixtureHelper);
    }
  }, { harness: upgradeHarness });
});

test('native installation directory leases exclude writers during controlled sessions and readers during maintenance', onlyMac, async () => {
  await fixture(async ({ directory, binary }) => {
    const layout = await ownedUpgradeLayout(directory);
    assert.deepEqual(await runUpgradeFixture(binary, 'lock-contention', layout.parent), {
      blockedWriter: true, releasedWriter: true, blockedReader: true, releasedReader: true,
    });
    assert.equal(await readFile(path.join(layout.old, 'EnvaraPFHelper'), 'utf8'), priorFixtureHelper);
    assert.equal(await readFile(path.join(layout.stage, 'EnvaraPFHelper'), 'utf8'), helperBytes);
  }, { harness: upgradeHarness });
});

const nestedSyncHarness = `
#define main envara_installer_entry
#include AUTHORIZE_SOURCE
#undef main
typedef struct { const char *fail_at; unsigned int calls; } SyncContext;
static bool record_sync(int fd,const char *relative,void *value){
 SyncContext *context=value;if(context->calls++)printf(",");json_string(relative);
 return strcmp(relative,context->fail_at)&&fsync(fd)==0;
}
int main(int argc,char **argv){
 if(argc!=3)return 90;
 int stage=absolute_directory(argv[2],false);if(stage<0)return 91;
 SyncContext context={!strcmp(argv[1],"fail")?"fixtures/deep":"not-a-fixed-path",0};
 printf("{\\"directories\\":[");
 bool okay=sync_snapshot_directories(stage,"",0,&current_snapshot,false,record_sync,&context);
 printf("],\\"synced\\":%s}\\n",okay?"true":"false");close(stage);return 0;
}
`;

test('production staging sync flushes nested fixed directories bottom-up and refuses incomplete sync or unsafe paths', onlyMac, async () => {
  const nestedBytes = 'inert nested fixture data\n';
  await fixture(async ({ directory, binary }) => {
    for (const variant of ['exact', 'fail', 'symlink', 'unknown']) {
      const stage = await mkdtemp(path.join(directory, 'owned-sync-'));
      await mkdir(path.join(stage, 'fixtures/deep'), { recursive: true });
      await writeFile(path.join(stage, 'EnvaraPFHelper'), helperBytes, { mode: 0o755 });
      await writeFile(path.join(stage, 'manifest.json'), manifestBytes, { mode: 0o644 });
      await writeFile(path.join(stage, 'fixtures/deep/value'), nestedBytes, { mode: 0o644 });
      if (variant === 'symlink') {
        const outside = path.join(directory, 'outside-' + variant); await mkdir(outside);
        await writeFile(path.join(outside, 'marker'), 'untouched');
        await rm(path.join(stage, 'fixtures/deep'), { recursive: true }); await symlink(outside, path.join(stage, 'fixtures/deep'));
      }
      if (variant === 'unknown') await writeFile(path.join(stage, 'fixtures/unknown'), 'retain unknown data');
      const result = await runUpgradeFixture(binary, variant === 'fail' ? 'fail' : 'sync', stage);
      assert.equal(result.synced, variant === 'exact', variant);
      if (variant === 'exact') assert.deepEqual(result.directories, ['fixtures/deep', 'fixtures', '']);
      if (variant === 'fail') assert.deepEqual(result.directories, ['fixtures/deep'], 'a failed child flush must stop the parent commit path');
      if (variant === 'symlink') assert.equal(await readFile(path.join(directory, 'outside-symlink/marker'), 'utf8'), 'untouched');
      if (variant === 'unknown') assert.equal(await readFile(path.join(stage, 'fixtures/unknown'), 'utf8'), 'retain unknown data');
    }
  }, { harness: nestedSyncHarness, entries: [
    { name: 'EnvaraPFHelper', hash: digest(helperBytes), mode: '0755' },
    { name: 'manifest.json', hash: digest(manifestBytes), mode: '0644' },
    { name: 'fixtures/deep/value', hash: digest(nestedBytes), mode: '0644' },
  ] });
});

const guardianHarness = `
#define main envara_installer_entry
#include AUTHORIZE_SOURCE
#undef main
typedef struct { int ready,finish; } ChildFixture;
static void fixture_helper(void *value){
 ChildFixture *context=value;char byte='h';
 if(write(context->ready,&byte,1)!=1)_exit(91);
 close(context->ready);
 while(read(context->finish,&byte,1)>0){}
 close(context->finish);
 struct timespec cleanup={0,100000000};nanosleep(&cleanup,NULL);_exit(0);
}
static bool ready_byte(int fd,char expected){
 struct pollfd item={fd,POLLIN,0};char actual=0;
 return poll(&item,1,4000)>0&&read(fd,&actual,1)==1&&actual==expected;
}
int main(int argc,char **argv){
 if(argc!=3)return 90;
 int ready[2],finish[2];if(pipe(ready)||pipe(finish))return 92;
 pid_t relay=fork();if(relay<0)return 93;
 if(!relay){
  close(ready[0]);close(finish[0]);close(finish[1]);
  int lease=absolute_directory(argv[2],false);if(lease<0||flock(lease,LOCK_SH|LOCK_NB))_exit(94);
  char byte='r';if(write(ready[1],&byte,1)!=1)_exit(95);close(ready[1]);for(;;)pause();
 }
 pid_t guardian=-1;int contender=-1,result=96,status=0;
 bool relayDeathBlocked=false,guardianTermBlocked=false,cleanupBlocked=false,releasedAfterExit=false;
 if(!ready_byte(ready[0],'r'))goto done;
 guardian=fork();if(guardian<0)goto done;
 if(!guardian){
  close(ready[0]);close(finish[1]);
  int lease=absolute_directory(argv[2],false);if(lease<0||flock(lease,LOCK_SH|LOCK_NB))_exit(97);
  ChildFixture context={ready[1],finish[0]};_exit(guard_owned_helper(lease,fixture_helper,&context));
 }
 close(ready[1]);ready[1]=-1;close(finish[0]);finish[0]=-1;
 if(!ready_byte(ready[0],'h'))goto done;
 if(kill(relay,SIGKILL)||waitpid(relay,&status,0)!=relay||!WIFSIGNALED(status))goto done;relay=-1;
 contender=absolute_directory(argv[2],false);if(contender<0)goto done;
 relayDeathBlocked=flock(contender,LOCK_EX|LOCK_NB)<0&&(errno==EWOULDBLOCK||errno==EAGAIN);
 if(kill(guardian,SIGTERM))goto done;
 struct timespec pause_time={0,20000000};nanosleep(&pause_time,NULL);
 guardianTermBlocked=waitpid(guardian,&status,WNOHANG)==0&&flock(contender,LOCK_EX|LOCK_NB)<0&&(errno==EWOULDBLOCK||errno==EAGAIN);
 close(finish[1]);finish[1]=-1;
 cleanupBlocked=flock(contender,LOCK_EX|LOCK_NB)<0&&(errno==EWOULDBLOCK||errno==EAGAIN);
 if(waitpid(guardian,&status,0)!=guardian||!WIFEXITED(status)||WEXITSTATUS(status))goto done;guardian=-1;
 releasedAfterExit=flock(contender,LOCK_EX|LOCK_NB)==0;result=0;
done:
 if(finish[1]>=0)close(finish[1]);if(finish[0]>=0)close(finish[0]);
 if(relay>0){kill(relay,SIGKILL);waitpid(relay,&status,0);}
 if(guardian>0){kill(guardian,SIGKILL);waitpid(guardian,&status,0);}
 close(ready[0]);if(ready[1]>=0)close(ready[1]);if(contender>=0)close(contender);
 printf("{\\"relayDeathBlocked\\":%s,\\"guardianTermBlocked\\":%s,\\"cleanupBlocked\\":%s,\\"releasedAfterExit\\":%s}\\n",
  relayDeathBlocked?"true":"false",guardianTermBlocked?"true":"false",cleanupBlocked?"true":"false",releasedAfterExit?"true":"false");
 return result;
}
`;

test('production guardian retains its independent lease after relay death and throughout helper EOF cleanup', onlyMac, async () => {
  await fixture(async ({ directory, binary }) => {
    const owned = await mkdtemp(path.join(directory, 'owned-guardian-'));
    assert.deepEqual(await runUpgradeFixture(binary, 'guardian', owned), {
      relayDeathBlocked: true, guardianTermBlocked: true, cleanupBlocked: true, releasedAfterExit: true,
    });
    assert.deepEqual(await readdir(owned), [], 'the ordinary permission fixture must not install or create runtime resources');
  }, { harness: guardianHarness });
});

const runtimePresenceHarness = `
#define main envara_installer_entry
#include AUTHORIZE_SOURCE
#undef main
int main(int argc,char **argv){
 if(argc==2&&!strcmp(argv[1],"native-ro")){
  int run=absolute_directory("/private/var/run",false);
  bool genericSafe=run>=0&&secure_root_object(run,true);if(run>=0)close(run);
  RuntimeInspection state=runtime_inspection();
  printf("{\\"legacyAbsent\\":%s,\\"currentRuntimeAbsent\\":%s,\\"privateInspectionRequired\\":%s,\\"genericRunSafe\\":%s}\\n",
   legacy_runtime_absent()?"true":"false",state==RUNTIME_VERIFIED_ABSENT?"true":"false",state==RUNTIME_PRIVATE_INSPECTION?"true":"false",genericSafe?"true":"false");
  return 0;
 }
 if(argc!=2)return 90;
 int parent=absolute_directory(argv[1],false);if(parent<0)return 91;
 printf("{\\"entryAbsent\\":%s,\\"empty\\":%s}\\n",fixed_entry_absent(parent,"envara-pf-routing")?"true":"false",directory_contents_empty(parent)?"true":"false");
 close(parent);return 0;
}
`;

test('production legacy presence probe refuses every existing entry and empty-runtime scan retains unknown evidence', onlyMac, async () => {
  await fixture(async ({ directory, binary }) => {
    for (const variant of ['absent', 'file', 'directory', 'dangling-symlink', 'unknown']) {
      const owned = await mkdtemp(path.join(directory, 'owned-runtime-presence-'));
      const entry = path.join(owned, 'envara-pf-routing');
      if (variant === 'file') await writeFile(entry, 'retain');
      if (variant === 'directory') await mkdir(entry);
      if (variant === 'dangling-symlink') await symlink('missing', entry);
      if (variant === 'unknown') await writeFile(path.join(owned, 'unknown-state'), 'retain');
      const result = JSON.parse((await exec(binary, [owned], { timeout: 10000 })).stdout);
      assert.equal(result.entryAbsent, ['absent', 'unknown'].includes(variant));
      assert.equal(result.empty, variant === 'absent');
      assert.equal((await readdir(owned)).length, variant === 'absent' ? 0 : 1, 'read-only probe must preserve all evidence');
    }
  }, { harness: runtimePresenceHarness });
});

const privateRuntimeHarness = `
#define main envara_installer_entry
#include AUTHORIZE_SOURCE
#undef main
int main(int argc,char **argv){
 if(argc!=2)return 90;
 int parent=absolute_directory(argv[1],false);if(parent<0)return 91;
 RuntimeInspection state=runtime_directory_inspection(parent,"current",false);
 printf("{\\"state\\":%d,\\"strictMutationAllowed\\":%s,\\"rootMetadataAccepted\\":%s}\\n",(int)state,
  state==RUNTIME_VERIFIED_ABSENT?"true":"false",runtime_directory_inspection(parent,"current",true)!=RUNTIME_REFUSED?"true":"false");
 close(parent);return 0;
}
`;

test('real unprivileged ACL-denied private runtime requires administrator inspection without claiming empty or permitting writes',
  { skip: process.platform !== 'darwin' || process.getuid?.() === 0 }, async () => {
  await fixture(async ({ directory, binary }) => {
    const parent = await mkdtemp(path.join(directory, 'private-runtime-')), runtime = path.join(parent, 'current');
    await mkdir(runtime, { mode: 0o700 });
    const inspect = async () => JSON.parse((await exec(binary, [parent], { timeout: 10000 })).stdout);
    assert.deepEqual(await inspect(), { state: 1, strictMutationAllowed: true, rootMetadataAccepted: false });
    await writeFile(path.join(runtime, 'unknown-evidence'), 'preserve unknown evidence');
    assert.deepEqual(await inspect(), { state: 0, strictMutationAllowed: false, rootMetadataAccepted: false });
    try {
      await exec('/bin/chmod', ['+a', `user:${userInfo().username} deny list`, runtime], { timeout: 10000 });
      await assert.rejects(readdir(runtime), { code: 'EACCES' }, 'the ordinary user must actually be unable to inspect this fixture');
      assert.deepEqual(await inspect(), { state: 2, strictMutationAllowed: false, rootMetadataAccepted: false });
    } finally { await exec('/bin/chmod', ['-N', runtime], { timeout: 10000 }); }
    assert.equal(await readFile(path.join(runtime, 'unknown-evidence'), 'utf8'), 'preserve unknown evidence');
    await chmod(runtime, 0o755);
    assert.deepEqual(await inspect(), { state: 0, strictMutationAllowed: false, rootMetadataAccepted: false });
    await rm(runtime, { recursive: true }); await symlink('missing', runtime);
    assert.deepEqual(await inspect(), { state: 0, strictMutationAllowed: false, rootMetadataAccepted: false });
  }, { harness: privateRuntimeHarness });
});

const receiptHarness = `
#define main envara_installer_entry
#include AUTHORIZE_SOURCE
#undef main
int main(int argc,char **argv){
 if(argc!=2)return 90;
 const char *sha=known_prior_receipt(argv[1]);json_string(sha);puts("");return 0;
}
`;
test('compiled prior receipt metadata accepts one valid distinct SHA-256 and refuses malformed, matching-target, or conflicting claims', onlyMac, async () => {
  await fixture(async ({ binary }) => {
    const validA = '934e406f390a7f9220069dfe9f77289eb226842fe67cc1ad34d21c5d8ea42c05';
    const validB = '1c7f4b8a11cd437a194038e413fab45c8dfc9e7872f044f74b1e815d1105571a';
    const current = digest(manifestBytes);
    const inspect = async input => JSON.parse((await exec(binary, [input], { timeout: 10000 })).stdout);
    assert.equal(await inspect(JSON.stringify({ priorManifestSHA256: validA })), validA);
    assert.equal(await inspect(JSON.stringify({ priorManifestSHA256: validB })), validB);
    assert.equal(await inspect(JSON.stringify({ priorManifestSHA256: current })), null, 'must refuse claiming current target as prior');
    assert.equal(await inspect(JSON.stringify({ priorManifestSHA256: 'NOT-HEX'.padEnd(64, '0') })), null);
    assert.equal(await inspect(JSON.stringify({ priorManifestSHA256: validA.slice(0, 63) })), null);
    assert.equal(await inspect([validA, validB].map(sha => JSON.stringify({ priorManifestSHA256: sha })).join('\n')), null,
      'a second priorManifestSHA256 field must be rejected as conflicting');
    assert.equal(await inspect([validA, validA].map(sha => JSON.stringify({ priorManifestSHA256: sha })).join('\n')), null,
      'duplicate priorManifestSHA256 fields must be rejected');
  }, { harness: receiptHarness });
});

test('actual stock macOS legacy parent is compatible only with the narrow read-only absence probe', onlyMac, async () => {
  await fixture(async ({ binary }) => {
    const exists = await lstat('/var/run/envara-pf-routing').then(() => true, error => {
      if (error.code === 'ENOENT') return false; throw error;
    });
    const result = JSON.parse((await exec(binary, ['native-ro'], { timeout: 15000 })).stdout);
    assert.equal(result.legacyAbsent, !exists, 'actual legacy entry absence is detected without opening or changing it');
    const parent = await lstat('/private/var/run');
    if ((parent.mode & 0o7777) === 0o775) assert.equal(result.genericRunSafe, false,
      'compatibility must not weaken generic privileged-directory checks');
    if (!exists) {
      const current = await lstat('/Library/PrivilegedHelperTools/io.envara.pf-runtime').catch(error => {
        if (error.code === 'ENOENT') return null; throw error;
      });
      if (current === null) assert.equal(result.currentRuntimeAbsent, true, 'current verified idle host has no runtime evidence');
    }
  }, { harness: runtimePresenceHarness });
});
const selfConsistentPriorHarness = `
#define main authorize_install_production_main
#include AUTHORIZE_SOURCE
#undef main
int main(int argc, char **argv) {
  if (argc != 2) return 90;
  int fd = open(argv[1], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
  if (fd < 0) return 91;
  OwnedPriorSnapshot prior;
  bool ok = load_self_consistent_prior(fd, false, &prior);
  close(fd);
  printf("{\\"ok\\":%s,\\"manifestSHA256\\":", ok ? "true" : "false");
  json_string(ok ? prior.manifest_sha256 : NULL);
  printf(",\\"count\\":%zu}\\n", ok ? prior.count : (size_t)0);
  return 0;
}
`;

test('self-consistent prior validator accepts valid Envara PF layouts and refuses tampering, unknown files, wrong modes, and symlinks', onlyMac, async () => {
  await fixture(async ({ directory, binary }) => {
    const check = async dir => JSON.parse((await exec(binary, [dir], { timeout: 10000 })).stdout);
    const buildPrior = async (root, names) => {
      await mkdir(root, { recursive: true, mode: 0o755 });
      const files = {};
      for (const name of names) {
        const full = path.join(root, name);
        await mkdir(path.dirname(full), { recursive: true, mode: 0o755 });
        const content = Buffer.from(`prior-fixture-${name}\n`);
        await writeFile(full, content, { mode: PF_MANIFEST_FILES[name] === true ? 0o755 : 0o644 });
        await chmod(full, PF_MANIFEST_FILES[name] === true ? 0o755 : 0o644);
        files[name] = digest(content);
      }
      const manifest = `${JSON.stringify({
        schema: 'envara.macos-pf-installation/v1',
        component: 'envara-pf-routing',
        backend: 'pf-utun',
        version: '1',
        platform: 'darwin',
        arch: 'arm64',
        files,
      }, null, 2)}\n`;
      const manifestPath = path.join(root, 'manifest.json');
      await writeFile(manifestPath, manifest, { mode: 0o644 });
      await chmod(manifestPath, 0o644);
      return digest(Buffer.from(manifest));
    };

    // 1. Full 18-file + manifest.json (19 total) self-consistent prior succeeds.
    const fullDir = path.join(directory, 'prior-full');
    const fullHash = await buildPrior(fullDir, Object.keys(PF_MANIFEST_FILES));
    assert.deepEqual(await check(fullDir), { ok: true, manifestSHA256: fullHash, count: 19 });

    // 2. Minimal 12-file legacy subset + manifest.json (13 total) succeeds.
    const requiredOnly = ['EnvaraPFHelper', 'LICENSE', 'controller.mjs', 'envara-pf-native', 'helper.mjs',
      'mihomo', 'mihomo-LICENSE', 'mihomo-SOURCE.md', 'mihomo-corresponding-source.tar.gz', 'node', 'node-LICENSE', 'policy.mjs'];
    const legacyDir = path.join(directory, 'prior-legacy');
    const legacyHash = await buildPrior(legacyDir, requiredOnly);
    assert.deepEqual(await check(legacyDir), { ok: true, manifestSHA256: legacyHash, count: 13 });

    // 3. Tampered file bytes (hash mismatch with manifest.json) is refused.
    const tamperedDir = path.join(directory, 'prior-tampered');
    await buildPrior(tamperedDir, Object.keys(PF_MANIFEST_FILES));
    await writeFile(path.join(tamperedDir, 'policy.mjs'), 'tampered\n', { mode: 0o644 });
    assert.equal((await check(tamperedDir)).ok, false);

    // 4. Extra unknown third-party file in directory is refused.
    const extraDir = path.join(directory, 'prior-extra');
    await buildPrior(extraDir, Object.keys(PF_MANIFEST_FILES));
    await writeFile(path.join(extraDir, 'third-party.bin'), 'keep-me\n', { mode: 0o644 });
    assert.equal((await check(extraDir)).ok, false);

    // 5. Wrong file mode (executable missing +x) is refused.
    const modeDir = path.join(directory, 'prior-mode');
    await buildPrior(modeDir, Object.keys(PF_MANIFEST_FILES));
    await chmod(path.join(modeDir, 'EnvaraPFHelper'), 0o644);
    assert.equal((await check(modeDir)).ok, false);

    // 6. Symlink inside directory is refused.
    const linkDir = path.join(directory, 'prior-symlink');
    await buildPrior(linkDir, Object.keys(PF_MANIFEST_FILES));
    await rm(path.join(linkDir, 'LICENSE'));
    await symlink(path.join(linkDir, 'policy.mjs'), path.join(linkDir, 'LICENSE'));
    assert.equal((await check(linkDir)).ok, false);

    // 7. Unknown filename listed in manifest.json is refused.
    const badNameDir = path.join(directory, 'prior-bad-name');
    await buildPrior(badNameDir, Object.keys(PF_MANIFEST_FILES));
    await writeFile(path.join(badNameDir, 'unknown.txt'), 'nope\n', { mode: 0o644 });
    const badManifest = JSON.parse(await readFile(path.join(badNameDir, 'manifest.json'), 'utf8'));
    badManifest.files['unknown.txt'] = digest(Buffer.from('nope\n'));
    await writeFile(path.join(badNameDir, 'manifest.json'), JSON.stringify(badManifest), { mode: 0o644 });
    assert.equal((await check(badNameDir)).ok, false);

    // 8. Wrong component/schema in manifest.json is refused.
    const badSchemaDir = path.join(directory, 'prior-bad-schema');
    await buildPrior(badSchemaDir, Object.keys(PF_MANIFEST_FILES));
    const wrongComp = JSON.parse(await readFile(path.join(badSchemaDir, 'manifest.json'), 'utf8'));
    wrongComp.component = 'other-vendor-tool';
    await writeFile(path.join(badSchemaDir, 'manifest.json'), JSON.stringify(wrongComp), { mode: 0o644 });
    assert.equal((await check(badSchemaDir)).ok, false);
  }, { harness: selfConsistentPriorHarness });
});
