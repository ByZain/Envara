# Windows x64 desktop packaging

Envara 1.3.3 has Windows x64 packaging paths, but neither path has completed native Windows acceptance or establishes a supported Windows release. No VM is required or started by these commands.

## Commands

On a Windows build host, `npm run dist:win` prepares host-native resources, builds the current Wintun router and x64 privacy hook, builds the frontend, and runs `electron-builder --win --x64`. Its resource steps are `native:prepare`, `backend:prepare`, `proxy:prepare`, `routing:build:win:tun`, `routing:build:win:hook`, and `build`. The privacy-hook build requires Visual Studio 2022 MSVC x64 tools; running `dist:win` on macOS does not turn previously prepared Mac resources into Windows resources or satisfy that MSVC requirement.

For a separate cross-host preparation candidate:

```sh
node scripts/prepare-windows-desktop.mjs --build
```

The npm alias is `npm run dist:win:cross`. Omit `--build` to prepare without building a local NSIS candidate. Output is a disposable staged project under the ignored `.cache/windows-desktop/` directory, separate from existing platform resources. The stage's `preparation.json` records exact builder inputs/arguments and disables automatic publication.

Recheck an existing stage without installing it:

```sh
node scripts/prepare-windows-desktop.mjs --verify "$PWD/.cache/windows-desktop/run-..."
```

The verifier accepts only a `run-*` directory directly under `.cache/windows-desktop/`. Preparation downloads pinned build dependencies and compiles helpers; it does not install or activate a driver, system service, certificate or application.

## Current `dist:win` resources

`dist:win` builds the current Windows attached-application routing route on the target host:

- `EnvaraWinTunRouter.exe` from [`scripts/build-windows-tun-router.mjs`](../scripts/build-windows-tun-router.mjs): Go, `sing-tun` with embedded Wintun, gVisor, Job Object ownership, TLS SNI/HTTP Host sniffing and a non-elevated suspended process launcher.
- x64 `EnvaraPrivacyHook.dll` from [`scripts/build-windows-privacy-hook.mjs`](../scripts/build-windows-privacy-hook.mjs), built with Visual Studio 2022 MSVC x64 tools.

[`electron/windows-transparent-tun-routing.mjs`](../electron/windows-transparent-tun-routing.mjs) wires those resources for Windows attached applications. Its status remains `ready: false` and `productionReady: false`, and launch is refused when the privacy hook or authenticated link pipe is missing. This is source and package preparation evidence, not native Windows acceptance.

## Cross-host candidate resources

The [cross-host preparation script](../scripts/prepare-windows-desktop.mjs) selects Windows x64 resources explicitly:

- Go 1.25.0 toolchain check and a `GOOS=windows GOARCH=amd64 CGO_ENABLED=0` BrowseForge build.
- Matching Playwright driver and official Windows Node archive, with integrity checks.
- Official Windows Electron archive selected through `electronDist`, not the host distribution.
- Original npm node-pty Windows N-API prebuilds, ConPTY components and worker layout, excluding host build overrides.
- Unmodified Windows Mihomo plus its license, provenance and corresponding-source bundle.
- Original signed WinDivert x64 dependency, Envara capture DLL and Go helper with their manifests and licenses.

This script currently runs [`scripts/build-windows-app-routing.mjs`](../scripts/build-windows-app-routing.mjs) and stages `native/windows-app-routing`, not `native/windows-tun-router` or `native/windows-privacy-hook`. It therefore prepares the retained WinDivert capture candidate, not the current `dist:win` Wintun/privacy-hook route. Do not treat the two package paths as equivalent.

Versions and digests live in the [driver preparation](../scripts/prepare-playwright-driver.mjs), [sidecar build](../scripts/build-sidecar.mjs), [proxy preparation](../scripts/prepare-proxy-core.mjs), [WinDivert preparation](../scripts/prepare-windivert.mjs), [Wintun router builder](../scripts/build-windows-tun-router.mjs) and [privacy hook builder](../scripts/build-windows-privacy-hook.mjs) sources. An ARM64 helper cross-build is not ARM64 capture support.

The cross-host candidate disables Envara signing and branding-resource editing. Electron branding can remain in embedded executable metadata; the original signed WinDivert driver is never patched or re-signed. This path does not produce a signed Windows release.

## Verification boundary

The cross-host verifier checks staged and packaged inventories/hashes, owned ASAR contents, unpacked PTY resources and PE x64 architecture. Wrong-platform resources are rejected, and Electron is compared against the original executable except for electron-builder's expected ASAR-integrity resource update. It does not run any Windows executable. These are package checks, not proof that Windows loaded a native module, hook or driver, or routed traffic.

Native acceptance remains required for installer/uninstaller behavior, GUI startup, browser launch, PTY input/resize/duplicate/cleanup, authenticated AnyTLS traffic, Wintun driver loading and UAC authorization, the privacy hook and link pipe, DNS attribution, whole-guard failure handling, owned-process cleanup and unrelated applications. The native adapter stays unavailable or fail-closed where those gates are incomplete. Cross-compilation, Wine and VM results cannot replace the missing host acceptance.

See the retained [WinDivert capture candidate](../native/windows-app-routing/README.md), its [installer contract](../native/windows-app-routing/installer/README.md), [source checks](../scripts/test-windows-app-routing.mjs) and [capability matrix](capability-matrix.md). Preserve third-party licenses and corresponding-source obligations when distributing any candidate.
