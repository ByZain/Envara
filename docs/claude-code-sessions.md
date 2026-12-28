# Claude Code sessions

This document describes the Envara 1.3.3 source for macOS arm64. Release-specific checks remain in [release verification](verification.md); earlier measurements retain their version scope, including [1.2.3](verification.md#123-验证范围), [1.2.2](verification.md#122-验证范围), [1.1.2](verification.md#112-发布验证), and [1.0.2](verification.md#102-发布验证). Source review and historical or synthetic measurements do not establish a 1.3.3 package acceptance, real Claude account login, or model-directed tool use. Envara launches the **unchanged official native Claude Code CLI**; it does not bundle a Claude program, convert subscriptions to an API, or infer whether an account is signed in.

## Start and installation

One new-terminal form serves every terminal. Envara derives the session kind from the selected network egress and browser instead of offering a separate Claude session type:

- A proxied egress with one of its environment browsers creates a dedicated Claude session.
- The host network or the system browser creates a plain shell, because a dedicated session never falls back to unrouted traffic or an outside browser.

The form also selects the auto-start option (on by default), initial Claude installation, named login profile and working directory. The session opens at a shell prompt. When auto-start is enabled, Envara types the unchanged `claude` command once at that prompt without adding any arguments; when it is off, the user enters `claude`. Model, resume and permission arguments remain user choices, and Envara never enables permission bypass automatically. Reopening an ended saved Claude entry honors the auto-start preference; duplicating a running Claude session creates an idle shell with the same profile, browser and context and does **not** type `claude`.

Each environment owns its native installation. Reuse a valid existing installation, or choose:

- **Download independent installation:** fetch the official platform build through the selected environment route, verify the release manifest, size and checksum, then install atomically. The downloader supports resume via HTTP Range, retries transient/slow transfers, limits seeds to at most three other environment installations, and cleans up cancellation or failure while preserving account data and existing installation state.
- **Initialize from local Claude:** copy a supported native program into independent environment storage. No host credentials, configuration, history or writable installation is copied or shared.

Download signature verification differs by platform. On macOS the verifier checks the Apple code signature of the native program before installation; on Windows it checks only the two-byte PE `MZ` header, not Authenticode or publisher identity. Size and checksum checks are implemented, but full signature acceptance must not be described as complete.

Background auto-updates remain disabled (`DISABLE_AUTOUPDATER=1`). An explicit `claude update` affects that environment's next invocation; already-running programs keep their current version. Envara does not silently use a host executable or another route.

Implementation: [installer](../electron/claude-code-installation.mjs), [downloader](../electron/claude-code-download.mjs), [session launcher](../electron/claude-code-session.mjs), [terminal service](../electron/terminal-service.mjs).

## Saved terminals and limits

Successfully created ordinary and Claude terminals automatically add an entry under **Saved terminals**, up to 512 entries. Envara permits at most 8 terminal sessions at once across the workspace. Give each entry a recognizable name. Clicking a running entry selects its existing session; if duplicates are running, it selects the latest one. Clicking an ended entry opens an idle shell with the saved context and, for Claude, honors the auto-start preference. Commands and live process state are never replayed.

An entry stores its name, terminal type, selected login profile and browser, working directory and network reference. It does not store credentials or terminal output. Changed network/browser settings, missing login profiles or unavailable directories require a new confirmed selection rather than a silent fallback.

Ending a session retains its entry. Renaming or removing an entry changes only that shortcut, preserving login data, terminal data and any running process. Sessions created before recording was introduced cannot be reconstructed as saved entries; recording starts with the next newly created session. Terminal workspace tools are described in [workspace tools](workspace-tools.md).

## Terminal input

In 1.1.3, each terminal session handles queries from its command-line program even when the panel is hidden or its windows are closed. This fixes missing query responses that could leave a program waiting and consume subsequent keystrokes without displaying them. Multiple views and restored output do not generate duplicate responses; user input still goes only to the active, visible terminal. Closing a view retains the process, while **End session** ends it.

From 1.0.2, **Shift+Enter** sends the same multiline sequence as Option+Enter; plain Enter keeps its normal submit behavior. Confirming an input-method candidate with Enter does not also submit the terminal line. These rules apply to both the workspace panel and independent terminal window.

On macOS, the terminal waits for the input method's confirmed character on the backslash key, so Chinese `、` and English `\` or `|` retain their intended text. Screen-reader support follows the system accessibility state without restarting the session. The refreshed 1.0.2 package also keeps IME preedit after a complete wide character and moves it to the next visible row at a pending line wrap; a bounded preedit popup handles the bottom edge or long text without rewriting terminal output or committed input.

Bounded local diagnostic records contain fixed stage names, durations, byte counts and sequence numbers within that application run. They do not record commands, terminal output, conversations, credentials or private paths. Fast operations do not trigger a disk write on their own; their recent stage records can be saved along with slow operations, failures or session shutdown.

## Login profiles and data

Named profiles use separate Claude configuration directories within one environment. Each environment can store at most 20 profiles; names are limited to 80 characters and deduplicated using NFKC and case-insensitive comparison. The default profile cannot be deleted but can be renamed. Each selected profile pins both `CLAUDE_CONFIG_DIR` and `ANTHROPIC_CONFIG_DIR`, with the latter an owned subdirectory of the former; this also scopes newer Console profile files that `CLAUDE_CONFIG_DIR` alone does not cover. Profiles share that environment's program, network/location context and HOME, while retaining separate configuration/history storage.

The new-session dialog can create a named profile without starting Claude, and **Manage profile** can rename or delete the selected profile. Renaming changes its display name while retaining its directory and data. Deletion requires confirmation for the selected profile and removes only that profile's configuration and history. Other profiles, the environment's Claude installation and shared shell data are retained. If removal is incomplete, the dialog reports pending cleanup and offers retry rather than claiming cleanup finished.

Renaming and deletion are refused while a dedicated terminal using that profile is starting, running or closing. End the relevant terminal session first; closing its view alone retains the session. Duplication preserves the selected profile. Envara displays profile names, not inferred authentication status; the store keeps only names and stable IDs. Official sign-in, token refresh, account policies and remote model availability remain the service's responsibility. Browser website sign-in and CLI sign-in are distinct.

An old environment-wide `HOME/.config/anthropic` directory is preserved without assigning it to a named profile or copying its credentials. If it exists, the session asks the user to sign in again within the selected profile.

Terminal export includes only the chosen Claude profile, including its scoped Anthropic directory, plus shared shell configuration/history (`.envara_history`, `.gitconfig`, `.npmrc`, `.zshenv`, `.zshrc`, `.bashrc`). It excludes other profiles, the old shared Anthropic directory, program files, `tmp`, `home/.cache`, `home/.local/share/claude`, `home/.local/bin/claude`, caches, host credentials, macOS Keychain entries and machine-local selection metadata. Encrypted import creates a new environment and requires explicit proxy mapping; it preserves imported profile IDs/names and does not merge or reset existing profiles. Saved SSH connection records live outside this environment terminal export.

### macOS Keychain compatibility

Ordinary and Claude terminals share the environment HOME. Each explicit terminal start checks that HOME and prepares missing Keychain selection metadata using the host's available, unlocked default Keychain. Reopening an ended saved terminal or duplicating a session checks again and keeps the chosen named profile. The check requires the default and explicit user-domain selections to agree and to appear in their respective search lists. Existing usable selections are retained; an invalid or inconsistent existing selection is not silently replaced.

Before each invocation of `claude` in a dedicated terminal, the launcher asks the main process to repeat this preparation through the authenticated, session-scoped broker. The main process uses the session's bound HOME and verifies its active network/browser binding before allowing the unchanged official CLI to start. A missing selection can therefore be prepared again without restarting the shell. A failed check prevents that invocation; closing a terminal view alone retains its process and does not run the check.

This prepares **selection metadata in the environment HOME**, not a separate Keychain or macOS account. The helper inspects Keychain metadata without reading or migrating credential items, unlocking the host Keychain, or changing the host's default Keychain or search lists. Named configuration directories do not by themselves establish a separate system Keychain boundary.

A dedicated Claude terminal requires successful preparation. An ordinary terminal may continue with a visible warning only when the helper reports a missing or locked Keychain and completes its safety and cleanup checks. Other failures stop startup for both terminal kinds. Error details retain only an allowlisted failure stage and numeric system status; no credential values, private paths or raw helper output are included. Envara never asks for a Keychain or administrator password or resets the Keychain automatically.

Synthetic acceptance uses disposable Keychains and fresh ordinary and dedicated zsh processes; real Claude OAuth sign-in, token refresh and account state after reopening remain unverified. See the [1.2.3 verification scope](verification.md#123-验证范围).

## Browser and network binding

Envara's built-in browser tools pin the selected environment browser. A private session-scoped `envara_browser` MCP broker exposes supported page navigation, inspection, inputs, clicks, screenshots and tab operations. The desktop retains the broad backend token and raw Playwright endpoint. Missing, changed or unverified Envara bindings fail closed, without substituting another browser or the system browser. The session-provided `envara_browser` entry takes precedence over a saved entry with the same name. This binding does not automatically apply to third-party browser MCP servers or plugins.

The launcher pins `--no-chrome`, a managed `--mcp-config`, `--setting-sources user,project,local`, and a managed `--settings` file. Arguments that replace Envara's managed MCP/settings/browser binding (including `--mcp-config`, `--strict-mcp-config`, `--no-strict-mcp-config`, `--settings`, `--setting-sources`, `--chrome`, `--no-chrome`, `--bare`, `--safe-mode`, and `--restricted`) are refused. Custom MCP servers and enabled plugins can still load from this environment's user, local and project configuration. Model, permission and resume arguments remain under user control; Envara never enables permission bypass automatically.

Run `claude mcp add ...` inside the intended environment and selected login profile. The default `local` scope is tied to the current working directory; use `claude mcp add --scope user ...` for a server available across working directories within that profile. Project-scoped MCP entries follow the official CLI's project trust flow; Envara does not approve trust prompts or import all MCP definitions from the host's Claude configuration. After changing MCP servers or plugins, exit Claude and invoke `claude` again; an already-running process is not reconfigured.

On macOS, dedicated sessions require a verified managed loopback route and the Seatbelt network fence. Direct public-network connections, external DNS, detected host proxy ports, unsupported clients and unfenced remote HTTP(S) upstreams are refused. Other loopback development services and local IPC remain reachable; the fence does not control those services' onward connections. Claude's nested sandbox is disabled because it cannot nest inside this fence, while ordinary permission prompts remain under user control. The working directory is still a real user directory, not a filesystem sandbox. Device-identifier restrictions cover the tested interfaces in dedicated macOS process trees; they are not replacement hardware or a virtual Mac.

Windows does not currently provide equivalent protection. `WindowsTerminalNetworkFence` only pins `HTTP_PROXY` to the managed loopback bridge, sets `NODE_USE_ENV_PROXY=1` and loopback `NO_PROXY`, and returns `restrictDeviceIdentifiers` unchanged. It does not install an OS-level network fence or enforce real device-identifier restrictions, even though the terminal service accepts the returned flag. This is an implementation gap, not a verified Windows boundary.

The ordinary link-routing switch does not replace a dedicated Claude session's pinned browser. Its managed links and built-in browser tools keep that binding, including when the ordinary switch is off. When the owned route core exits, matching Claude processes and browser capabilities are revoked; other nodes retain their lifecycle. Ordinary terminals remain but lose duplication authority until a new context is verified. Provider/API errors with the core still alive are reported by the official CLI; Envara does not rotate accounts or nodes.

Implementation: [browser broker](../electron/terminal-browser-broker.mjs), [network fence](../electron/terminal-network-fence.mjs), [terminal lifecycle](../electron/terminal-service.mjs), [Claude launcher](../electron/claude-code-session.mjs).

<a id="ssh-through-the-environment-route"></a>

## SSH routing and authorization

The **SSH connections** page is shown in the sidebar on macOS. A saved connection currently stores one of two routes: `{ kind: 'host' }` for the host network or `{ kind: 'environment', profileId }` for a configured environment. The UI field is **连接线路** and lists **本机网络** plus configured environments that have a proxy. SSH therefore selects an environment and indirectly uses the network egress that environment references; it cannot yet select an independent network-egress resource directly. This is the current implementation boundary relative to the shared-egress model. Older records without a route keep the host network.

Unsaved destinations use the terminal's own environment proxy. A saved connection uses its selected route even when that route belongs to a different environment from the terminal. A host route follows existing host network/VPN/TUN settings and does not change or bypass them. An environment route revalidates the selected route and applies the global custom direct rules and China mainland rules. If the environment is missing, its route changed, the core failed or authentication fails, Envara refuses the request without switching to the host network, the terminal's environment or another saved route. Existing terminals retain their original launcher and authorization; connection changes require a new terminal session.

To add a connection, choose the environment that owns its authorization, enter a name, server, port and user, select the host network or a configured environment route, and choose public-key or password authentication. Fetch the server fingerprint through the selected route, compare it with a trusted source, then confirm before saving. This first-contact probe retrieves a key for review; it does not establish trust, log in or run a remote command. New pins are stored in Envara without writing a host `known_hosts` entry. Saved connections have no fixed count cap, though storage and protocol byte limits still apply. End active sessions before changing a connection; saved changes take effect in a new ordinary or Claude terminal session.

Ordinary terminals and Claude terminals share the same restricted SSH entry point. It supports native OpenSSH options passed through in order, including combined short flags, `-o`, forwarding, jump hosts, identity files and `ssh://[user@]host[:port]` destinations. Options may follow the destination until the first remote command argument; `--` ends options explicitly. Local queries such as `-V`, `-Q` and `-G` also work, and `scp` and `sftp` are available from the session PATH. `-F` is refused because Envara supplies the fixed configuration; use `-o` or the environment's `~/.ssh/config` instead. Saved password connections are stricter and accept only `-p`, `-l`, `-T`, `-t` and `-v`; other options are refused before password-broker use.

For public-key authentication, select a private key with the native file picker. The key must have its matching `.pub` file and permissions exactly `0600`. Confirm its displayed public fingerprint. Starting a terminal revalidates the key and saved host identity before loading an environment-owned OpenSSH agent containing only the selected identities, constrained to the saved server host keys and usernames. Agent forwarding, password fallback for saved public-key connections and host-key auto-acceptance remain disabled. Encrypted keys requiring an interactive passphrase are currently refused.

For password authentication, Envara encrypts the password with Electron's OS-backed `safeStorage` before storing it outside exported environment data. On macOS the encryption key is protected by Keychain. The saved ciphertext is bound to its connection identity, destination, route and trusted host fingerprints. If secure storage is unavailable, saving fails without writing plaintext; if an existing ciphertext cannot be decrypted, the connection and ciphertext are preserved and remain locked. Use **Forget saved password** after ending active sessions to remove it while keeping the connection and host pins. New or duplicated sessions load only currently unlocked, ready grants; a later unlock cannot reactivate a revoked session's grant. The password helper does not support keyboard-interactive authentication or MFA prompts. JavaScript strings can leave immutable copies in memory, so discarding references is not a guarantee of complete memory zeroing.

A host route grants `all-ports-via-proxy`: proxy-aware TCP traffic to that saved host may use the host network on any port, while raw off-loopback tools such as `ping` and `nc` remain blocked by the terminal fence. A saved destination uses a main-process session relay limited to that alias, destination and route; an unsaved destination uses an authenticated CONNECT helper through the terminal's own environment proxy without local destination DNS or direct fallback.

Native SSH uses Envara's fixed `-F` configuration and an allowlisted environment: a fixed `PATH`, an Envara-owned `HOME`, `LANG=C`, `LC_ALL=C`, `TERM=xterm-256color`, and required session transport/authentication capabilities. It does not inherit `USER`, `LOGNAME`, `HOSTNAME`, `PWD`, `TZ` or API credential variables, and does not automatically send the local account name, hostname, working directory or timezone. Agent, X11 and port forwarding are not enabled by Envara. The remote server can still observe the remote username, SSH metadata and actual exit IP; this does not make SSH anonymous.

The stricter SSH protections apply to new macOS fenced process trees and require OpenSSH 8.9 or later. Existing processes cannot receive a new Seatbelt profile. The boundary does not isolate unrelated applications running as the same macOS user, copies of keys at unknown locations, or an agent's destination host key reused on another server. Removing a connection or closing a terminal preserves the original key and account data.

Use `envara-ssh list` (or `envara-ssh list --json`) to discover authorizations and routes loaded into the current session, and `envara-ssh help` for usage. Claude can read the same authorizations through the read-only `envara_ssh_connections` MCP tool. Discovery commands never return passwords, open a connection, confirm a host fingerprint or grant additional access.

Implementation: [SSH manager](../electron/terminal-ssh-manager.mjs), [route records](../electron/terminal-ssh-route.mjs), [SSH command entry](../electron/terminal-ssh-command.mjs), [first-contact host-key probe](../electron/terminal-ssh-host-key-probe.mjs), [password broker](../electron/terminal-ssh-broker.mjs), [saved-destination relay](../electron/terminal-ssh-direct.mjs), [CONNECT helper](../electron/terminal-ssh-proxy.mjs). Existing verification entry points include the [routing verifier](../scripts/verify-terminal-ssh-routing.mjs), [public-key fixture](../scripts/verify-terminal-ssh-fixture.mjs), [password fixture](../scripts/verify-terminal-ssh-password-fixture.mjs) and [opt-in server acceptance](../scripts/verify-terminal-ssh.mjs). Historical results in [1.1.2 verification](verification.md#112-发布验证) do not establish acceptance of the current package, model-directed tool use or general SSH/server compatibility.

## Privacy and verification boundaries

| Mode | Added CLI opt-outs |
| --- | --- |
| Off | None |
| Standard | `DO_NOT_TRACK=1`, `DISABLE_TELEMETRY=1`, `DISABLE_ERROR_REPORTING=1` |
| Strict | Standard plus `CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1` |

These options depend on the CLI respecting them and can affect optional features. They do not remove normal model/account traffic, change training preferences, hide all device signals or guarantee avoidance of account restrictions. On macOS, device-identifier restrictions cover tested interfaces in dedicated process trees, not replacement hardware or a virtual Mac. On Windows, no equivalent OS-level fence or real device-identifier restriction is implemented.

Terminal and CLI processes receive the verified native locale and timezone. The saved geographic coordinates do not replace macOS/Windows location APIs or give a command-line program a virtual street address. WebRTC and browser tracker rules apply to the selected browser's own implementation; the terminal itself has neither a WebRTC engine nor a general tracker-blocking layer.

Before each manual `claude` invocation, Envara checks the selected profile and applicable project/local settings for conflicting authentication/provider or routing inputs. Conflicts are refused without printing their values or rewriting those files. The official CLI still handles project trust and permission prompts. These checks do not enforce every organization policy or later settings reload, and third-party MCP service connectivity requires its own verification.

[Controlled acceptance](../scripts/verify-claude-terminal.mjs) exercises real PTYs, the official program, authenticated local fixture routes, selected-browser tools and cleanup. Such fixtures do not establish real account login, credential refresh, inference or a model deciding to invoke a tool. These account-dependent steps require separate acceptance. Browser fonts, GPU and website language have their own [device boundaries](browser-device-profiles.md).

## Workspace tools

Terminal search, pin ordering, attachments, profile association and work combinations are described in [workspace tools](workspace-tools.md). These operations preserve existing login data; new and duplicated terminals do not replay commands.
