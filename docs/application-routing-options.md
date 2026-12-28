# 附加软件路由

本文描述 Envara 1.3.3 的当前源码实现，发布目标为 Windows x64 与 macOS Apple Silicon（arm64）；发布制品验收范围见[验证说明](verification.md)。历史 0.5.24、0.5.25 和 1.0.0 的实测结果仍归属于各自软件包，不能替代 1.3.3 安装包验收。识别出受支持引擎只说明软件具备适配条件，**不等于任意软件、扩展、登录流程和故障场景均已通过保护验收**。

## 使用与数据

添加时依次选择网络组、本地软件和链接浏览器。同一软件身份绑定一个环境，并由 Envara 管理一个实例。启动前重新校验签名、实际引擎和目标身份；发现原版或其他实例时要求用户先关闭，不接管或终止无关会话。无法识别或不满足条件的软件在激活前拒绝启动，不退回普通冷启动。

软件运行期间使用环境所引用的网络出口。切换网络必须先停止并确认清理；关闭软件窗口不代表进程已结束，可重新打开窗口。软件自然退出结束观察，退出 Envara 会结束其管理的实例；运行中的路由被其他全局 TUN 抢占时会中止软件并进入清理确认。

每个环境/软件分别保存 `UserData`、`Home`、`Cache`、`Temp` 和 `Extensions`。VS Code 另指定共享数据与扩展路径。停止、解绑和退出保留登录资料；删除只通过明确清除数据或删除环境完成。“应用数据”页在软件运行时显示“停止后可删除”，并说明停止或移除软件会保留应用数据。缓存回收只处理命名的可再生缓存，不删除离线文档。

## 准入与普通代理节点

启动前要求已检测出口、可用的认证 SOCKS5 入口、当前应用身份与路径复核，以及完整路由准备、fail-closed 检查和验证结果；核心不可用、身份缺失或出口验证失败时拒绝启动，不自动改为直连。仅设置代理环境变量不满足启动条件。

附加软件的托管路线在 AnyTLS 之外支持普通 HTTP、HTTPS、SOCKS5 上游。主进程通过应用自有 Mihomo 核心提供独立认证的回环入口，并把可核验的路线身份交给原生适配器。HTTPS 可作为环境直接绑定的单节点使用，并保持上游 TLS 证书校验；分组代理仍仅支持 HTTP、SOCKS5 和 AnyTLS。HTTP/HTTPS 上游不提供 UDP 转发；即使 SOCKS5 或 AnyTLS 节点允许 UDP，当前透明路由仍只放行受管应用的 IPv4 TCP，丢弃 UDP/QUIC/WebRTC 和 IPv6。

普通代理复用现有原生准入、进程归属和清理流程，不能据此推断任意附加软件或所有代理服务均已验收。普通远端代理终端的网络围栏边界另见[网络出口](network-context.md)。

历史记录中的 HTTPS 网页访问、6 个终端出口一致、直接连接拒绝、正常停止清理，以及 Code 与终端活跃时退出 Envara 的清理结果，均仅归属于对应修复包，不能替代当前 1.3.3 的实机验收。

## macOS：零 PF 透明 utun 路由

当前桌面默认后端内部名为 `transparent-pf`，但实现已经是**零 PF 规则、零 `pfctl` 调用**：使用用户态 utun、专用 GID（7100–7999）和 `sandbox-exec` 启动受管应用，经应用自有路由器把该 GID 的流量送往认证 SOCKS5 入口。只读状态与计划不创建组、改路由/DNS 或启动目标；安装与激活沿用显式授权流程。

- 受管应用只允许 IPv4 TCP/SOCKS5；UDP（含 QUIC/WebRTC）与 IPv6 被丢弃。受管 GID 活跃且无法从套接字快照识别归属时 fail closed，不按直连放行。
- 应用在 `sandbox-exec` 隐私配置内以 `--no-sandbox` 启动，并带 `--no-proxy-server`、`--force-webrtc-ip-handling-policy=disable_non_proxied_udp`、`--disable-features=AsyncDns`、`--disable-quic` 和 `--deny-permission-prompts`；使用套内 `UserData`/缓存目录并注入所选环境 locale 与时区。隐私配置拒绝序列号、平台 UUID、MAC、位置服务、Wi-Fi、蓝牙、地理围栏和相应系统服务。关闭 Chromium 内层沙箱是外层隔离的代价，不是等价的内部进程隔离。
- 路由器先识别 TLS SNI/HTTP Host，再依据中国大陆规则与自定义规则决定直连；已知域名时不允许仅凭中国 IPv4 网段直接放行。附加软件开启严格代理时优先阻断直连。
- 启动前检查原实例、签名与兼容性、全局 TUN 冲突和数据目录。只有接管广泛公网路由的全局 TUN 被视为冲突；仅接管内网的私有或公司 VPN 可以共存。运行中路由被抢占会中止软件；清理未确认时进入 `cleanup-required`，不显示为已停止。
- 当前 `status()` 仍返回 `ready: false`、`productionReady: false`、`protected: false`，桌面只通过受控试运行入口提供该路线。源码实现不等于已完成的通用生产验收；DNS、子进程、继承描述符、整个守护进程故障及无关应用网络仍需各自验证。

实现依据：[桌面透明路由](../electron/macos-transparent-pf-routing.mjs)、[用户态路由器](../native/macos-transparent-pf/tun-router/router.go)、[GID 分类](../native/macos-transparent-pf/tun-router/gid_darwin.go)、[TUN 冲突检测](../native/macos-transparent-pf/tun-router/conflict_darwin.go)。

## Windows：零 WinDivert 透明 TUN 与隐私 Hook

当前源码默认使用 **Wintun + Job Object + WFP loopback fence + `EnvaraPrivacyHook.dll`**，不依赖 WinDivert capture 或旧的 WFP kernel driver 作为默认路线。旧路线仍在源码与许可记录中保留，不能据此描述当前默认行为。

- 子进程先以普通用户令牌挂起创建；提升权限的守护进程完成 Job Object、WFP loopback fence 和 SOCKS5/Wintun 路由挂载后，才恢复进程。Job Object 以整个进程族存活为准，可覆盖 Squirrel 外层启动器与内层实际进程。
- 隐私 Hook 在启动时固定启用。DLL 注入或加载失败会终止子进程，不恢复为无保护进程。WFP 只阻断受管进程访问宿主 loopback IPv4/IPv6 代理（避免绕过 Wintun），不是流量捕获层。
- 启动参数固定包含 `--no-proxy-server`、`--force-webrtc-ip-handling-policy=disable_non_proxied_udp`、`--no-sandbox`、`--disable-features=AsyncDns` 和 `--lang=en-US`；不继承 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`。子进程环境固定 `LANG=LC_ALL=en_US.UTF-8`，`TZ` 使用所选时区，并注入伪机器 GUID、MAC、计算机名、用户名及 `ENVARA_FAKE_*` 配置；`PATH` 前置退出失败的 `wmic`/`getmac` shim，避免子脚本经由常见命令直接读取这些标识。
- 按当前 Hook 源码，完整模式分别覆盖注册表/机器标识、网卡信息、系统代理、语言、计算机名、用户名、WLAN、时区、GeoID、CreateProcess、DNS API（经自有 broker）、Location COM/WinRT；协议 guard-only 模式只注册链接 Hook。以上是源码覆盖范围，不等于 Windows 真机全部接口已验收。
- 当前 `status()` 同样返回 `ready: false`、`productionReady: false`、`protected: false`，只通过受控流程运行；Windows 原生安装、UAC 授权、整机故障和无关应用边界仍需独立实机验收。

实现依据：[桌面 Wintun 路由](../electron/windows-transparent-tun-routing.mjs)、[Wintun 路由器](../native/windows-tun-router/router_windows.go)、[挂起与恢复](../native/windows-tun-router/spawn_windows.go)、[Job Object](../native/windows-tun-router/jobs_windows.go)、[WFP](../native/windows-tun-router/wfp_windows.go)、[Hook 入口](../native/windows-privacy-hook/dllmain.cpp)、[指纹 Hook](../native/windows-privacy-hook/fingerprint_hooks.cpp)、[语言与身份 Hook](../native/windows-privacy-hook/locale_identity_hooks.cpp)、[Wi-Fi/时区 Hook](../native/windows-privacy-hook/wifi_tz_hooks.cpp)、[DNS Hook](../native/windows-privacy-hook/dns_hooks.cpp)、[定位 Hook](../native/windows-privacy-hook/geo_com_winrt.cpp)。

## 链接、协议回调与出口复核

- 受管网页链接默认交给同一网络出口下的环境浏览器；可选同一网络的其他已保存浏览器，缺少选择时回退环境浏览器。`system` 是明确的环境外选项。打开前复核所选网络、出口、连接配置、实例和 `routeDigest`；存在代理时还会测量浏览器实际出口，要求 `proxied: true`、公网 IP、两位国家/地区码且 revision 未变化，并允许 IP 匹配，或非本机直连且国家一致。结果有 60 秒缓存，失败时链接保持未打开并报告错误，不静默改用环境外浏览器。
- macOS 上附加软件发出的 HTTP(S) 链接默认交给系统默认浏览器，**只有用户显式启用系统链接接管后**才进入环境浏览器。系统接管是可撤销的默认浏览器变更，启用前不会自动申请；无关应用仍使用原默认浏览器，恢复原默认浏览器不会关闭境舱内链接偏好。
- Windows 上附加软件的链接通过认证命名管道交给主进程：4 秒超时、16 KB 请求上限、4096 字符 URL、32 字节令牌，只接受 HTTP(S) 或受支持的协议回调。
- 受支持的回调 scheme 共 6 个：`claude`、`vscode`、`vscode-insiders`、`cursor`、`notion`、`obsidian`。浏览器侧会捕获页面注入、导航与网络事件中的回调，保留 32 条事件、64 条最近去重记录和 2 秒去重窗口；Camoufox 跳过 CDP 页面捕获，Chromium 配置中的协议处理器排除这些 scheme。主进程每 1.2 秒轮询后端回调，并投递给正在运行的对应附加软件或显示窗口，同时提示“已自动将登录回调送回运行中的附加软件”。界面也支持手动粘贴回调链接。
- 协议 guard 不是所有路径都 fail-closed：Windows 浏览器协议 guard 注入失败时，Chromium 启动路径只记录警告并继续启动；guard-only 链接 Hook 对支持的 URI 最终返回 `Handled`，即使本地管道投递失败也不会交回系统默认处理器。上述行为是当前源码边界，需在对外说明中明确。

## 定位、语言与边界

应用复用所选出口的时区、locale 和路由上下文，但实现层次不同：macOS 透明路线把规范化后的 BCP47/POSIX locale 传给应用；Windows 子进程固定使用 `en-US`/`en_US.UTF-8` 基础环境，再由隐私 Hook 按所选上下文处理 locale、时区与标识。软件是否采用这些提示仍取决于其实现。

目录隔离不是另一个 macOS/Windows 用户、Keychain、硬件身份或系统定位服务，也不代表任意加密遥测被过滤。当前透明路线阻断非代理 UDP 并带 `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`，但尚未在目标软件页面中完成 WebRTC 对照验收；除固定开关外，它没有给任意附加软件注入浏览器的 WebRTC 配置、Canvas/字体指纹或 EasyPrivacy 拦截规则，也没有替换系统定位。原生探针验证语言环境或网络拒绝，不等于已在目标软件页面中验证 WebRTC、语言或时区。

不承诺住宅地址、消除全部追踪、通过所有检测器或规避服务端账户限制。当前能力与未测覆盖见[能力矩阵](capability-matrix.md)。
