import { execFile } from 'node:child_process';

const REGISTRY_OBJECTS = '/Library/PrivilegedHelperTools/io.envara.pf-apps/objects/';
const KEEPER = '/Library/PrivilegedHelperTools/io.envara.pf-routing/envara-pf-native';
const failed = (code, message) => Object.assign(new Error(message), { code });

/** The running managed instance of one registration in a `ps -axo
 * pid=,ppid=,uid=,comm=` listing: the main executable of its sealed copy,
 * started by the root keeper and running as this user. Helpers, other
 * registrations, an unrelated parent or another user never match, and more
 * than one match is no answer. */
export function managedApplicationProcess(listing, { registrationId, uid }) {
  if (typeof listing !== 'string' || !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(registrationId ?? '') || !Number.isSafeInteger(uid)) return null;
  const rows = listing.split('\n').map(line => /^\s*(\d+)\s+(\d+)\s+(\d+)\s+(\/.+?)\s*$/.exec(line)).filter(Boolean)
    .map(([, pid, ppid, owner, command]) => ({ pid: Number(pid), ppid: Number(ppid), uid: Number(owner), command }));
  const keepers = new Set(rows.filter(row => row.uid === 0 && row.command === KEEPER).map(row => row.pid));
  const prefix = `${REGISTRY_OBJECTS}${registrationId}/`;
  const matches = rows.filter(row => row.uid === uid && keepers.has(row.ppid) && row.command.startsWith(prefix) &&
    /\.app\/Contents\/MacOS\/[^/]+$/.test(row.command) && !row.command.slice(prefix.length).includes('/Contents/Frameworks/'));
  return matches.length === 1 ? matches[0].pid : null;
}

/* A reopen Apple Event addressed to one process id is what a Dock click sends.
 * Addressed by pid it can only reach that running instance: if the instance is
 * gone the event fails, and nothing is ever launched outside the environment,
 * unlike opening the bundle or its identifier would. */
const REOPEN = `ObjC.import('AppKit');
function run(argv) {
  const pid = Number(argv[0]);
  const target = $.NSAppleEventDescriptor.descriptorWithProcessIdentifier(pid);
  const event = $.NSAppleEventDescriptor.appleEventWithEventClassEventIDTargetDescriptorReturnIDTransactionID(0x61657674, 0x72617070, target, -1, 0);
  const error = $();
  event.sendEventWithOptionsTimeoutError(0x43, 60, error);
  const code = error.isNil() ? 0 : Number(error.code);
  const running = $.NSRunningApplication.runningApplicationWithProcessIdentifier(pid);
  if (code === 0 && !running.isNil()) running.activateWithOptions(3);
  return String(code);
}`;

/* Windows refuses SetForegroundWindow from a background process while the user
 * works in another window, so the result is read back instead of assumed. When it
 * is refused, the window is raised above the current one without taking keyboard
 * focus. BACKGROUND means neither worked and only the taskbar button flashes. */
export const WIN32_FOCUS = `
param([int]$TargetPid)
Add-Type @"
using System;
using System.Runtime.InteropServices;
public static class EnvaraWinFocus {
  [DllImport("user32.dll")] public static extern bool ShowWindowAsync(IntPtr hWnd, int nCmdShow);
  [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
  [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
  [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint processId);
  [DllImport("user32.dll")] static extern bool SetWindowPos(IntPtr hWnd, IntPtr after, int x, int y, int width, int height, uint flags);
  [DllImport("user32.dll")] static extern IntPtr GetWindow(IntPtr hWnd, uint command);
  [DllImport("user32.dll")] static extern int GetWindowLong(IntPtr hWnd, int index);
  [DllImport("user32.dll")] static extern bool FlashWindowEx(ref FLASHWINFO info);
  [StructLayout(LayoutKind.Sequential)] struct FLASHWINFO { public uint Size; public IntPtr Window; public uint Flags; public uint Count; public uint Timeout; }

  // A dialog of the same application in front counts as success.
  static bool InFront(IntPtr window) {
    IntPtr current = GetForegroundWindow();
    if (current == window) return true;
    if (current == IntPtr.Zero) return false;
    uint owner, target;
    GetWindowThreadProcessId(current, out owner);
    GetWindowThreadProcessId(window, out target);
    return owner == target;
  }
  static bool Above(IntPtr window, IntPtr other) {
    for (int i = 0; i < 10000 && window != IntPtr.Zero; i++) {
      window = GetWindow(window, 2); // next window below
      if (window == other) return true;
    }
    return false;
  }
  public static bool Activate(IntPtr window) {
    ShowWindowAsync(window, IsIconic(window) ? 9 : 5);
    SetForegroundWindow(window);
    // Topmost only for a moment: afterwards it leads the ordinary windows. A
    // window the user pinned on top stays pinned.
    const uint keepPlaceAndFocus = 0x0001 | 0x0002 | 0x0010;
    if ((GetWindowLong(window, -20) & 8) == 0) {
      SetWindowPos(window, new IntPtr(-1), 0, 0, 0, 0, keepPlaceAndFocus);
      SetWindowPos(window, new IntPtr(-2), 0, 0, 0, 0, keepPlaceAndFocus);
    }
    for (int i = 0; i < 10; i++) { if (InFront(window)) return true; System.Threading.Thread.Sleep(30); }
    FLASHWINFO info = new FLASHWINFO();
    info.Size = (uint)Marshal.SizeOf(typeof(FLASHWINFO));
    info.Window = window;
    info.Flags = 2 | 12; // taskbar button, until the window comes to the front
    FlashWindowEx(ref info);
    IntPtr current = GetForegroundWindow();
    return !IsIconic(window) && (current == IntPtr.Zero || InFront(window) || Above(window, current));
  }
}
"@
$proc = Get-Process -Id $TargetPid -ErrorAction SilentlyContinue
if (-not $proc) { Write-Output "MISSING"; exit 1 }
$hwnd = $proc.MainWindowHandle
if ($hwnd -eq [IntPtr]::Zero) {
  $children = Get-CimInstance Win32_Process -Filter "ParentProcessId = $TargetPid" -ErrorAction SilentlyContinue
  foreach ($c in $children) {
    $cp = Get-Process -Id $c.ProcessId -ErrorAction SilentlyContinue
    if ($cp -and $cp.MainWindowHandle -ne [IntPtr]::Zero) { $hwnd = $cp.MainWindowHandle; break }
  }
}
if ($hwnd -eq [IntPtr]::Zero) { Write-Output "NO_WINDOW"; exit 1 }
if ([EnvaraWinFocus]::Activate($hwnd)) { Write-Output "OK" } else { Write-Output "BACKGROUND" }
`;

export async function showManagedApplicationWindow({ registrationId, pid: knownPid = null, uid = process.getuid?.(), run = execFile, platform = process.platform } = {}) {
  if (platform === 'win32') {
    const pid = Number.isInteger(knownPid) && knownPid >= 2 ? knownPid : null;
    if (!pid) throw failed('APPLICATION_WINDOW_UNAVAILABLE', '软件没有在境舱中运行。');
    const out = await new Promise((resolve, reject) =>
      run('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', `& { ${WIN32_FOCUS} }`, String(pid)],
        { timeout: 10000, windowsHide: true },
        (error, stdout) => error && !String(stdout ?? '').includes('OK') ? reject(error) : resolve(String(stdout ?? '').trim()))).catch(() => '');
    if (out.includes('BACKGROUND')) throw failed('APPLICATION_WINDOW_IN_BACKGROUND', '软件正在运行，但 Windows 没有允许它切到前面，请点击任务栏中闪烁的图标。');
    if (!out.includes('OK')) throw failed('APPLICATION_WINDOW_UNAVAILABLE', '未能唤醒软件窗口，请点击任务栏中的对应图标。');
    return { shown: true };
  }
  const command = (file, args) => new Promise((resolve, reject) => run(file, args, { timeout: 65000, env: { PATH: '/usr/bin:/bin' } },
    (error, stdout) => error && !stdout ? reject(error) : resolve(String(stdout ?? '').trim())));
  const pid = Number.isInteger(knownPid) && knownPid >= 2
    ? knownPid
    : managedApplicationProcess(await command('/bin/ps', ['-axo', 'pid=,ppid=,uid=,comm=']).catch(() => ''), { registrationId, uid });
  if (!pid) throw failed('APPLICATION_WINDOW_UNAVAILABLE', '软件没有在境舱中运行。');
  const code = Number(await command('/usr/bin/osascript', ['-l', 'JavaScript', '-e', REOPEN, String(pid)]).catch(() => 'NaN'));
  // errAEEventNotPermitted / errAEEventWouldRequireUserConsent: macOS consent.
  if (code === -1743 || code === -1744) throw failed('APPLICATION_WINDOW_NOT_PERMITTED', 'macOS 未允许境舱控制这个软件。请在“系统设置 › 隐私与安全性 › 自动化”中允许，或点程序坞里的图标。');
  if (code !== 0) throw failed('APPLICATION_WINDOW_UNAVAILABLE', '软件没有在境舱中运行。');
  return { shown: true };
}
