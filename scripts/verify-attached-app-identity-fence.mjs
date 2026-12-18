/** User-run acceptance for the attached-application Seatbelt identity fence.
 * Run outside any sandbox as the desktop user:
 *   node scripts/verify-attached-app-identity-fence.mjs
 *
 * The script compiles disposable probes in a private temporary directory and
 * applies the native component's emitted profile with /usr/bin/sandbox-exec.
 * It never installs or activates PF, uses sudo, changes host network/DNS/
 * location/TCC state, starts a user application, or prints device identifiers,
 * locations, or raw probe output. Only PASS/FAIL lines and a summary are shown.
 */
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createServer } from 'node:net';
import { chmodSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const native = path.join(root, 'native/macos-pf-routing');
const syntheticSocketRoot = '/Library/PrivilegedHelperTools/io.envara.pf-app-data/'
  + '11111111-1111-4111-8111-111111111111/22222222-2222-4222-8222-222222222222';
const requiredProfileFragments = [
  '(deny iokit-get-properties (iokit-property "IOPlatformSerialNumber" "IOPlatformUUID"))',
  '(deny iokit-get-properties (iokit-property "IOMACAddress"))',
  '(deny syscall-unix (syscall-number SYS_gethostuuid))',
  '(deny sysctl-read (sysctl-name "kern.uuid"))',
  '(global-name "com.apple.CoreLocation.agent")',
  '(global-name "com.apple.locationd.desktop.registration")',
  '(global-name "com.apple.locationd.desktop.synchronous")',
  '(global-name "com.apple.locationd.desktop.agent")',
  '(global-name "com.apple.locationd.desktop.spi")',
  '(global-name "com.apple.locationd.registration")',
  '(global-name "com.apple.locationd.synchronous")',
];
const claudeDesktopBlockedSwitchPrefixes = [
  'remote-debugging-port', 'remote-debugging-pipe', 'ignore-certificate-errors', 'ignore-certificate-errors-spki-list',
  'host-resolver-rules', 'host-rules', 'disable-web-security', 'log-net-log', 'net-log-capture-mode', 'ssl-key-log-file',
  'renderer-cmd-prefix', 'utility-cmd-prefix', 'gpu-launcher', 'zygote-cmd-prefix', 'ppapi-plugin-launcher',
  'nacl-loader-cmd-prefix', 'browser-subprocess-path',
];
const fixedEnglishArgumentPairs = [['-AppleLanguages', '(en-US)'], ['-AppleLocale', 'en_US']];
const webRTCPolicyArgument = '--force-webrtc-ip-handling-policy=disable_non_proxied_udp';
const hostResolverArgument = '--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1';

function assertArgumentOnce(plan, flag, label) {
  assert.equal(plan.arguments.filter(argument => argument === flag).length, 1, `${label}: ${flag}`);
  return plan.arguments.indexOf(flag);
}

const deviceProbeSource = String.raw`
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <errno.h>
#include <gethostuuid.h>
#include <ifaddrs.h>
#include <string.h>
#include <stdio.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static const char *boolean(int value) { return value ? "true" : "false"; }
static int denied_kernel(kern_return_t result) {
    return result == kIOReturnNotPermitted || result == kIOReturnNotPrivileged;
}

int main(void) {
    int platform_entry = 0, serial = 0, uuid = 0, model = 0;
    int batch_present = 0, batch_serial = 0, batch_uuid = 0, batch_model = 0, batch_denied = 0;
    io_registry_entry_t entry = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPlatformExpertDevice"));
    if (entry) {
        platform_entry = 1;
        CFTypeRef serial_value = IORegistryEntryCreateCFProperty(entry, CFSTR("IOPlatformSerialNumber"), kCFAllocatorDefault, 0);
        CFTypeRef uuid_value = IORegistryEntryCreateCFProperty(entry, CFSTR("IOPlatformUUID"), kCFAllocatorDefault, 0);
        CFTypeRef model_value = IORegistryEntryCreateCFProperty(entry, CFSTR("model"), kCFAllocatorDefault, 0);
        serial = serial_value != NULL;
        uuid = uuid_value != NULL;
        model = model_value != NULL;
        if (serial_value) CFRelease(serial_value);
        if (uuid_value) CFRelease(uuid_value);
        if (model_value) CFRelease(model_value);
        CFMutableDictionaryRef properties = NULL;
        kern_return_t result = IORegistryEntryCreateCFProperties(entry, &properties, kCFAllocatorDefault, 0);
        batch_present = result == KERN_SUCCESS && properties != NULL;
        batch_denied = denied_kernel(result);
        if (properties) {
            batch_serial = CFDictionaryContainsKey(properties, CFSTR("IOPlatformSerialNumber"));
            batch_uuid = CFDictionaryContainsKey(properties, CFSTR("IOPlatformUUID"));
            batch_model = CFDictionaryContainsKey(properties, CFSTR("model"));
            CFRelease(properties);
        }
        IOObjectRelease(entry);
    }

    int ethernet_entries = 0, mac_single = 0, mac_batch = 0, mac_denied = 0, mac_batch_denied = 0;
    io_iterator_t iterator = 0;
    if (IOServiceGetMatchingServices(kIOMainPortDefault, IOServiceMatching("IOEthernetController"), &iterator) == KERN_SUCCESS) {
        io_registry_entry_t device;
        while ((device = IOIteratorNext(iterator))) {
            ethernet_entries++;
            CFTypeRef mac = IORegistryEntryCreateCFProperty(device, CFSTR("IOMACAddress"), kCFAllocatorDefault, 0);
            if (mac) {
                mac_single++;
                CFRelease(mac);
            }
            CFMutableDictionaryRef properties = NULL;
            kern_return_t result = IORegistryEntryCreateCFProperties(device, &properties, kCFAllocatorDefault, 0);
            if (denied_kernel(result)) mac_denied++;
            if (result == KERN_SUCCESS && properties && CFDictionaryContainsKey(properties, CFSTR("IOMACAddress"))) mac_batch++;
            if (properties) CFRelease(properties);
            IOObjectRelease(device);
        }
        IOObjectRelease(iterator);
    }

    int interfaces_present = 0;
    struct ifaddrs *addresses = NULL;
    if (getifaddrs(&addresses) == 0) {
        for (struct ifaddrs *item = addresses; item; item = item->ifa_next) interfaces_present = 1;
        freeifaddrs(addresses);
    }
    uuid_t host_uuid = {0};
    struct timespec timeout = { .tv_sec = 1, .tv_nsec = 0 };
    errno = 0;
    int host_uuid_library = gethostuuid(host_uuid, &timeout) == 0;
    memset(host_uuid, 0, sizeof(host_uuid));
    errno = 0;
    int host_uuid_syscall = (int)syscall(SYS_gethostuuid, host_uuid, &timeout) == 0;
    memset(host_uuid, 0, sizeof(host_uuid));
    printf("{\"platformEntry\":%s,\"serial\":%s,\"uuid\":%s,\"model\":%s,"
           "\"batchPresent\":%s,\"batchSerial\":%s,\"batchUuid\":%s,\"batchModel\":%s,\"batchDenied\":%s,"
           "\"ethernetPresent\":%s,\"macSingle\":%s,\"macBatch\":%s,\"macDenied\":%s,\"macBatchDenied\":%s,"
           "\"interfacesPresent\":%s,\"hostUuidLibrary\":%s,\"hostUuidSyscall\":%s}\n",
           boolean(platform_entry), boolean(serial), boolean(uuid), boolean(model),
           boolean(batch_present), boolean(batch_serial), boolean(batch_uuid), boolean(batch_model), boolean(batch_denied),
           boolean(ethernet_entries > 0), boolean(mac_single > 0), boolean(mac_batch > 0), boolean(mac_denied > 0), boolean(mac_batch_denied > 0),
           boolean(interfaces_present), boolean(host_uuid_library), boolean(host_uuid_syscall));
    return 0;
}
`;

const locationProbeSource = String.raw`
#import <CoreLocation/CoreLocation.h>
#import <Foundation/Foundation.h>
#import <mach/mach.h>
#import <servers/bootstrap.h>
#include <stdio.h>

@interface EnvaraLocationProbeDelegate : NSObject <CLLocationManagerDelegate>
@property (nonatomic, assign) BOOL updated;
@property (nonatomic, assign) BOOL failed;
@property (nonatomic, assign) BOOL finished;
@end

@implementation EnvaraLocationProbeDelegate
- (void)locationManager:(CLLocationManager *)manager didUpdateLocations:(NSArray<CLLocation *> *)locations {
    (void)manager;
    self.updated = locations.count > 0;
    self.finished = YES;
}
- (void)locationManager:(CLLocationManager *)manager didFailWithError:(NSError *)error {
    (void)manager;
    (void)error;
    self.failed = YES;
    self.finished = YES;
}
@end

static int lookup(const char *name) {
    mach_port_t service = MACH_PORT_NULL;
    kern_return_t result = bootstrap_look_up(bootstrap_port, name, &service);
    if (service != MACH_PORT_NULL) (void)mach_port_deallocate(mach_task_self(), service);
    return result == KERN_SUCCESS;
}

int main(void) {
    @autoreleasepool {
        int desktop_registration = lookup("com.apple.locationd.desktop.registration");
        int desktop_synchronous = lookup("com.apple.locationd.desktop.synchronous");
        int desktop_agent = lookup("com.apple.locationd.desktop.agent");
        int desktop_spi = lookup("com.apple.locationd.desktop.spi");
        int legacy_registration = lookup("com.apple.locationd.registration");
        int legacy_synchronous = lookup("com.apple.locationd.synchronous");
        int corelocation_agent = lookup("com.apple.CoreLocation.agent");
        BOOL services_enabled = [CLLocationManager locationServicesEnabled];
        EnvaraLocationProbeDelegate *delegate = [[EnvaraLocationProbeDelegate alloc] init];
        CLLocationManager *manager = [[CLLocationManager alloc] init];
        manager.delegate = delegate;
        [manager requestLocation];
        NSDate *deadline = [NSDate dateWithTimeIntervalSinceNow:3.0];
        while (!delegate.finished && [deadline timeIntervalSinceNow] > 0) {
            @autoreleasepool {
                [[NSRunLoop currentRunLoop] runMode:NSDefaultRunLoopMode beforeDate:[NSDate dateWithTimeIntervalSinceNow:0.05]];
            }
        }
        BOOL timed_out = !delegate.finished;
        [manager stopUpdatingLocation];
        manager.delegate = nil;
        printf("{\"lookups\":{\"desktopRegistration\":%s,\"desktopSynchronous\":%s,\"desktopAgent\":%s,"
               "\"desktopSpi\":%s,\"legacyRegistration\":%s,\"legacySynchronous\":%s,\"coreLocationAgent\":%s},"
               "\"locationServicesEnabled\":%s,\"gotLocation\":%s,\"failed\":%s,\"timedOut\":%s}\n",
               desktop_registration ? "true" : "false", desktop_synchronous ? "true" : "false",
               desktop_agent ? "true" : "false", desktop_spi ? "true" : "false",
               legacy_registration ? "true" : "false", legacy_synchronous ? "true" : "false",
               corelocation_agent ? "true" : "false", services_enabled ? "true" : "false",
               delegate.updated ? "true" : "false", delegate.failed ? "true" : "false",
               timed_out ? "true" : "false");
    }
    return 0;
}
`;

const results = [];
const check = (passed, label) => {
  results.push(passed);
  console.log(`${passed ? 'PASS' : 'FAIL'} ${label}`);
};

function run(executable, args, environment, timeout = 20_000) {
  const result = spawnSync(executable, args, {
    encoding: 'utf8', timeout, maxBuffer: 4 * 1024 * 1024, env: environment,
  });
  if (result.error) throw new Error(`${path.basename(executable)} could not start`);
  return result;
}

function compile(executable, args, environment) {
  const result = run('/usr/bin/xcrun', ['clang', ...args, '-o', executable], environment, 60_000);
  if (result.status !== 0) throw new Error(`probe compilation failed: ${path.basename(executable)}`);
  return executable;
}

function parseReport(result, label) {
  if (result.status !== 0) throw new Error(`${label} exited without a report`);
  try { return JSON.parse(result.stdout); } catch { throw new Error(`${label} returned an invalid report`); }
}

function parseBooleanReport(result, label) {
  const report = parseReport(result, label);
  const booleanOnly = value => typeof value === 'boolean'
    || (value && typeof value === 'object' && !Array.isArray(value) && Object.values(value).every(booleanOnly));
  assert.equal(booleanOnly(report), true, `${label} must return booleans only`);
  return report;
}

async function main() {
  if (process.platform !== 'darwin') {
    check(false, 'macOS is required');
    return;
  }
  if (process.getuid() === 0 || process.geteuid() !== process.getuid()) {
    check(false, 'run as the unprivileged desktop user without sudo');
    return;
  }
  let availability = null;
  try {
    availability = run('/usr/bin/sandbox-exec', ['-p', '(version 1)(allow default)', '/usr/bin/true'],
      { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', LANG: 'C', LC_ALL: 'C' }, 5000);
  } catch {
    availability = null;
  }
  if (!availability || availability.status !== 0) {
    check(false, 'sandbox-exec is unavailable; run this script outside the sandbox');
    return;
  }

  let temporary = null, server = null;
  const sockets = new Set();
  try {
    temporary = realpathSync(mkdtempSync('/private/tmp/envara-attached-app-identity-'));
    chmodSync(temporary, 0o700);
    const environment = { PATH: '/usr/bin:/bin:/usr/sbin:/sbin', HOME: temporary, TMPDIR: `${temporary}/`, LANG: 'C', LC_ALL: 'C' };
    const architecture = process.arch === 'arm64' ? 'arm64' : 'x86_64';
    const target = [`-target`, `${architecture}-apple-macos13.0`];

    const fixture = compile(path.join(temporary, 'profile-fixture'), [
      '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror', '-Wno-deprecated-declarations', ...target,
      path.join(native, 'gui-launch.m'), path.join(native, 'launcher.c'), path.join(native, 'notion-launch-fixture.m'),
      '-framework', 'Foundation', '-framework', 'AppKit', '-framework', 'Security', '-lbsm',
    ], environment);
    writeFileSync(path.join(temporary, 'device-probe.c'), deviceProbeSource, { mode: 0o600 });
    writeFileSync(path.join(temporary, 'location-probe.m'), locationProbeSource, { mode: 0o600 });
    const deviceProbe = compile(path.join(temporary, 'device-probe'), [
      '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Wno-deprecated-declarations', ...target,
      path.join(temporary, 'device-probe.c'), '-framework', 'Foundation', '-framework', 'IOKit',
    ], environment);
    const locationProbe = compile(path.join(temporary, 'location-probe'), [
      '-fobjc-arc', '-O2', '-Wall', '-Wextra', '-Wno-deprecated-declarations', ...target,
      path.join(temporary, 'location-probe.m'), '-framework', 'Foundation', '-framework', 'CoreLocation',
    ], environment);

    const baseProfile = run(fixture, ['profile'], environment).stdout.trim();
    check(requiredProfileFragments.every(fragment => baseProfile.includes(fragment)),
      'native base profile contains device-identity and locationd exclusions');

    server = createServer(socket => { sockets.add(socket); socket.on('close', () => sockets.delete(socket)); socket.on('error', () => {}); });
    await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
    const frontPort = server.address().port;
    const scopedProfile = run(fixture, ['scoped-profile', String(frontPort), syntheticSocketRoot], environment).stdout.trim();
    check(scopedProfile.startsWith(baseProfile) && requiredProfileFragments.every(fragment => scopedProfile.includes(fragment)),
      'native scoped profile retains the exact base exclusions');
    check(Buffer.byteLength(scopedProfile) < 4096, 'scoped profile fits the native fixed buffer');

    const planEnvironment = '11111111-1111-4111-8111-111111111111';
    const planRegistration = '22222222-2222-4222-8222-222222222222';
    const planFor = (engine, identifier) => parseReport(run(fixture,
      ['context-plan', planEnvironment, planRegistration, 'zh-CN', String(frontPort), engine, identifier], environment), 'launch plan');
    const assertFixedEnglish = (plan, label) => {
      assert.equal(plan.posixLocale, 'en_US.UTF-8', label);
      assert.ok(plan.arguments.includes('--lang=en-US'), label);
      assert.ok(!plan.arguments.some(argument => argument.startsWith('--lang=') && argument !== '--lang=en-US'), label);
      for (const [flag, value] of fixedEnglishArgumentPairs) {
        const index = plan.arguments.indexOf(flag);
        assert.ok(index >= 0 && plan.arguments[index + 1] === value, label);
      }
      assert.ok(plan.environment.includes('LANG=en_US.UTF-8'), label);
      for (const key of ['LC_CTYPE', 'LC_ALL']) {
        const entries = plan.environment.filter(value => value.startsWith(`${key}=`));
        assert.ok(entries.length <= 1 && entries.every(value => value === `${key}=en_US.UTF-8`), label);
      }
    };
    const ordinaryPlans = [
      planFor('vscode', 'com.microsoft.VSCode'),
      planFor('electron', 'notion.id'),
      planFor('chromium', 'org.envara.fixture.chromium'),
    ];
    for (const plan of ordinaryPlans) {
      assertFixedEnglish(plan, 'ordinary attached-app launch plan');
      const webRTCIndex = assertArgumentOnce(plan, webRTCPolicyArgument, 'ordinary attached-app launch plan');
      const resolverIndex = assertArgumentOnce(plan, hostResolverArgument, 'ordinary attached-app launch plan');
      assert.equal(webRTCIndex, plan.arguments.indexOf('--proxy-bypass-list=<-loopback>') + 1,
        'WebRTC policy follows the proxy bypass list');
      assert.equal(resolverIndex, webRTCIndex + 1, 'host-resolver-rules follows the WebRTC policy');
    }
    const claudePlan = planFor('electron', 'com.anthropic.claudefordesktop');
    assertFixedEnglish(claudePlan, 'Claude Desktop launch plan');
    const claudeWebRTCIndex = assertArgumentOnce(claudePlan, webRTCPolicyArgument, 'Claude Desktop launch plan');
    assert.equal(claudeWebRTCIndex, claudePlan.arguments.indexOf('--proxy-bypass-list=<-loopback>') + 1,
      'Claude Desktop WebRTC policy follows the proxy bypass list');
    assert.equal(claudePlan.arguments.filter(argument => argument.startsWith('--host-resolver-rules')).length, 0);
    for (const argument of claudePlan.arguments) {
      const name = argument.replace(/^-+/, '');
      assert.ok(!claudeDesktopBlockedSwitchPrefixes.some(prefix => name.startsWith(prefix)), 'blocked Claude Desktop switch');
    }
    for (const flag of [`--proxy-server=socks5://127.0.0.1:${frontPort}`, '--proxy-bypass-list=<-loopback>', webRTCPolicyArgument, '--no-sandbox',
      `--user-data-dir=${claudePlan.UserData}`, `--disk-cache-dir=${claudePlan.Cache}`])
      assert.ok(claudePlan.arguments.includes(flag), flag);
    check(true, 'all attached-application launch plans use fixed English arguments, POSIX locale and environment');
    check(true, 'all attached-application engines receive exactly one WebRTC non-proxied-UDP switch; Claude Desktop omits every refused debugging/network-override switch while retaining proxy, data and outer-sandbox arguments; other engines keep host-resolver-rules');

    const sandbox = (executable, args, timeout = 20_000) => {
      const result = run('/usr/bin/sandbox-exec', ['-p', scopedProfile, executable, ...args], environment, timeout);
      if (result.status === 71 || /sandbox_apply: Operation not permitted|sandbox initialization failed/.test(result.stderr)) {
        throw new Error('sandbox-exec is unavailable; run this script outside the sandbox');
      }
      return result;
    };

    const baselinePlatform = run('/usr/sbin/ioreg', ['-rd1', '-c', 'IOPlatformExpertDevice'], environment);
    const restrictedPlatform = sandbox('/usr/sbin/ioreg', ['-rd1', '-c', 'IOPlatformExpertDevice']);
    const baselinePlatformExposed = baselinePlatform.status === 0
      && baselinePlatform.stdout.includes('IOPlatformUUID') && baselinePlatform.stdout.includes('IOPlatformSerialNumber');
    const restrictedPlatformHidden = restrictedPlatform.status === 0 && restrictedPlatform.stdout.trim().length > 0
      && !restrictedPlatform.stdout.includes('IOPlatformUUID') && !restrictedPlatform.stdout.includes('IOPlatformSerialNumber');
    check(baselinePlatformExposed && restrictedPlatformHidden,
      'ioreg sees IOPlatformUUID/IOPlatformSerialNumber outside the fence but not inside it');

    const baselineMac = run('/usr/sbin/ioreg', ['-r', '-c', 'IOEthernetController', '-d1'], environment);
    const restrictedMac = sandbox('/usr/sbin/ioreg', ['-r', '-c', 'IOEthernetController', '-d1']);
    const baselineMacExposed = baselineMac.status === 0 && baselineMac.stdout.includes('IOMACAddress');
    const restrictedMacHidden = restrictedMac.status === 0 && !restrictedMac.stdout.includes('IOMACAddress');
    check(baselineMacExposed && restrictedMacHidden,
      'ioreg sees the IOKit IOMACAddress property outside the fence but not inside it');

    const baselineDevice = parseBooleanReport(run(deviceProbe, [], environment), 'baseline device probe');
    const restrictedDevice = parseBooleanReport(sandbox(deviceProbe, []), 'restricted device probe');
    const baselineHardware = baselineDevice.platformEntry && baselineDevice.serial && baselineDevice.uuid && baselineDevice.model
      && baselineDevice.batchPresent && baselineDevice.batchSerial && baselineDevice.batchUuid && baselineDevice.batchModel
      && baselineDevice.ethernetPresent && baselineDevice.macSingle && baselineDevice.macBatch && baselineDevice.interfacesPresent
      && baselineDevice.hostUuidLibrary && baselineDevice.hostUuidSyscall;
    const restrictedHardware = restrictedDevice.platformEntry && !restrictedDevice.serial && !restrictedDevice.uuid
      && restrictedDevice.model && restrictedDevice.batchPresent && !restrictedDevice.batchSerial && !restrictedDevice.batchUuid
      && restrictedDevice.batchModel && restrictedDevice.ethernetPresent && !restrictedDevice.macSingle && !restrictedDevice.macBatch
      && restrictedDevice.interfacesPresent && !restrictedDevice.hostUuidLibrary && !restrictedDevice.hostUuidSyscall;
    check(baselineHardware && restrictedHardware,
      'IOKit probe refuses serial, platform UUID, IOMACAddress and gethostuuid while model and interface enumeration remain available');

    const baselineUuid = run('/usr/sbin/sysctl', ['-n', 'kern.uuid'], environment);
    const restrictedUuid = sandbox('/usr/sbin/sysctl', ['-n', 'kern.uuid']);
    check(baselineUuid.status === 0 && baselineUuid.stdout.trim().length > 0
      && restrictedUuid.status !== 0 && restrictedUuid.stdout.trim() === '',
    'sysctl kern.uuid is observable outside the fence and denied inside it');

    const baselineModel = run('/usr/sbin/sysctl', ['-n', 'hw.model'], environment);
    const restrictedModel = sandbox('/usr/sbin/sysctl', ['-n', 'hw.model']);
    const restrictedSwVers = sandbox('/usr/bin/sw_vers', []);
    check(baselineModel.status === 0 && baselineModel.stdout.trim().length > 0
      && restrictedModel.status === 0 && restrictedModel.stdout.trim().length > 0
      && restrictedSwVers.status === 0 && restrictedSwVers.stdout.includes('ProductName:') && restrictedSwVers.stdout.includes('ProductVersion:'),
    'ordinary hardware queries (sysctl hw.model and sw_vers) remain available inside the fence');

    const locationReport = parseBooleanReport(sandbox(locationProbe, [], 15_000), 'location probe');
    const lookupsDenied = Object.values(locationReport.lookups).every(value => value === false);
    check(lookupsDenied && locationReport.gotLocation === false && (locationReport.failed || locationReport.timedOut),
      'all locationd Mach lookups are denied and CoreLocation returns no real location');

    const controlNetwork = parseReport(run(fixture, ['inet-probe', '127.0.0.1', String(frontPort), 'tcp', 'direct'], environment), 'network control');
    const restrictedNetwork = parseReport(sandbox(fixture, ['inet-probe', '127.0.0.1', String(frontPort), 'tcp', 'direct']), 'network probe');
    check(controlNetwork.connected === true && restrictedNetwork.connected === true,
      'ordinary TCP to the allowed local front remains usable with IOMACAddress denied');
  } catch (error) {
    check(false, error instanceof Error ? error.message : 'verification failed');
  } finally {
    for (const socket of sockets) socket.destroy();
    if (server) await new Promise(resolve => server.close(() => resolve()));
    if (temporary) rmSync(temporary, { recursive: true, force: true });
  }
}

try {
  await main();
} catch {
  check(false, 'verification aborted before completion');
}
const failed = results.filter(passed => !passed).length;
console.log(`SUMMARY ${failed ? 'FAIL' : 'PASS'} (${results.length - failed}/${results.length} checks)`);
if (failed) process.exitCode = 1;
