# Envara 1.3.3 能力矩阵

当前发布目标为 **Windows x64** 与 **macOS Apple Silicon（arm64）**。下表区分源码能力、桌面入口和验收边界，不表示所有 provider、网站或原生软件都已逐项通过。

当前 HEAD 尚未重新完成真机发布验收；下表依据源码与历史验证记录整理，历史版本的实测结果不等同于当前提交的新验收。

本文描述 Envara 1.3.3，涵盖双平台用户态透明路由（Windows Wintun + Job Object + WFP + `EnvaraPrivacyHook.dll`；macOS 零 PF `EnvaraTunRouter` + Seatbelt）、中国大陆智能分流与规则验证、附加软件严格代理模式、原生终端与 Claude Code 工作区、仅 macOS 的独立 SSH 配置页，以及面向 24/7 长期挂机的资源收敛与防泄漏机制。各版本实测范围记录在[验证说明](verification.md)中，下表不替代对应的验收记录。

## 与固定 BrowseForge 基线的关系

Envara 纳入 BrowseForge **v2.1.15 / `fa9e0bb670e749706a9c8f2d4095333347d6c521`**，记录见 [ENVARA_UPSTREAM](../third_party/browseforge/ENVARA_UPSTREAM.md)。纳入目录还包含 Envara 补丁；上游原始基线可按[固定提交](https://github.com/nczz/BrowseForge/tree/fa9e0bb670e749706a9c8f2d4095333347d6c521)复核，不能把桌面补丁反向归为上游原有能力。

| 能力 | BrowseForge 固定基线 | Envara 当前实现与边界 |
| --- | --- | --- |
| 产品入口 | Web Dashboard、CLI、本地/服务器部署 | Electron 本机工作区；三栏布局与可折叠左侧导航，保存收起偏好；先显示窗口再初始化服务。网页预览不提供原生 PTY 或路由 |
| 浏览器内核 | Camoufox/Firefox、CloakBrowser/Chromium、BrowseForge Chromium Alpha | 保留 CloakBrowser、Camoufox、BrowseForge Chromium 三个 provider 的选择、探测和安装；Windows 上 BrowseForge Chromium 因上游运行时缺少启动组件且无法应用环境时区而被暂缓，界面显示「当前平台不可用」，需改用 CloakBrowser 或 Camoufox；不是任意已安装 Chrome/Edge 的管理器。见[平台暂缓规则](../electron/engine-platform-hold.mjs) |
| 环境管理 | 创建、编辑、复制、删除、分组、标签、独立资料目录 | 桌面操作、批量管理、预览、旧配置迁移；克隆不复制原浏览资料 |
| 指纹与地区 | provider 各自的结构化配置、种子、语言/时区映射 | 新环境生成并持久化身份，重开复用、复制生成新身份、导入保留配置；三个 provider 的 Canvas/字体/音频覆盖有差异。自 1.0.0 起提供三内核显式固定模板及 BrowseForge Chromium 完整地区预设目录，见[设备边界](browser-device-profiles.md)与[地区选择](network-context.md) |
| 代理与分组 | 认证代理、环境代理及分组默认/强制策略 | HTTP/HTTPS/SOCKS5 与托管 AnyTLS；分组和 provider 的协议/地域限制仍适用 |
| AnyTLS | 无原始节点与内置核心管理流程 | 独立自有核心、节点身份分路由、认证回环入口；保留 SNI/ALPN/TLS 指纹/UDP，不是通用订阅客户端 |
| 网络位置 | 浏览器 GeoIP 与启动时地区调整 | 测量认证出口后确认位置/时区，消费者共用；经所选已验证路线自动查询 Photon 附近参考位置，也可手动查询地址并选择坐标。附近参考不提高 IP 定位精度，手动位置可覆盖推荐；模拟位置与真实出口分开，公共查询服务不提供可用性保证 |
| 追踪保护 | provider 提供的浏览器机制 | 可审计的第三方 HTTP(S) 规则与标准/严格模式；两种模式保留已列明 HTTPS 支付服务的兼容例外，包括其风控和诊断请求。并支持页面/frame WS/WSS；BrowseForge 使用路由接口、CloakBrowser 使用构造器适配、Camoufox 使用自有临时扩展。规则与 worker 边界按 provider 区分，见[浏览器边界](browser-device-profiles.md)；不代表全部遥测或服务端关联已消失 |
| REST / MCP / Playwright | 浏览器、页面、标签、表单、Cookie、截图等自动化接口 | 保留本机后台接口；专用终端另用会话级 broker，全部工具未宣称逐项验收 |
| YAML 工作流 | CLI/REST/MCP 的工作流执行 | 固定后端保留；没有等价的桌面可视化工作流编辑器 |
| 备份与数据交换 | 配置 ZIP、Cookie 备份与 CLI 文件系统备份 | 增加密码加密的浏览器/终端/单软件导出；导入新环境，不覆盖已有资料，旧整环境文件兼容 |
| 原生终端 | 无应用内 PTY 产品流程 | 目录选择、独立配置/历史、拖高/放大/独立窗、独立进程复制；终端查询由每个会话统一应答，不依赖视图可见性，键盘输入仍只发往当前活动终端。普通与 Claude 终端自动保存具名入口，运行中切回原会话，结束后按原上下文打开空闲 shell，不重放命令；移除入口不结束进程或删除账号资料 |
| SSH 连接 | 无桌面受控密钥授权流程 | 当前仅 macOS 提供；为每条保存连接显式选择本机网络或已配置环境路线；经该路线读取首次主机指纹，用户核对确认后将信任保存在应用内，不写宿主 `known_hosts`。普通终端、Claude 和复制会话沿用保存路线；缺少路线的旧记录继续走本机网络并服从已有 VPN/TUN。所选环境缺失、路线改变、授权不可用或连接失败时拒绝，不切换路线。未保存目标仍走终端所属环境代理，不借用保存连接的密码、agent 或其他环境路线。密码由系统安全存储加密保存在本机，重启后仍可使用；私钥不复制进环境，经独立受限 agent 使用；已保存连接不设定时授权到期，结束会话、线路停止或退出应用会关闭连接。原生 OpenSSH 选项按顺序透传（含 `-o`、跳板、端口转发、`-i` 等），仅拒绝 `-F`；保存密码连接仅放行 `-p`、`-l`、`-T`、`-t`、`-v`；`scp`、`sftp` 通过会话 PATH 提供且禁止覆盖 `-S`。私钥要求 OpenSSH ≥ 8.9、权限 `0600` 的未加密私钥、同目录 `.pub` 公钥及同 UID；修改连接前需结束会话，保存后新建终端生效。详见[使用指南](user-guide.md#ssh-连接)与[命令解析](../electron/terminal-ssh-command.mjs) |
| Claude Code | 通用浏览器 MCP，无专用安装与登录档案流程 | 官方原样 native CLI、环境内安装、命名档案、手动启动/更新及固定浏览器 broker；支持环境内 user/project/local MCP 配置与插件发现，保留官方项目信任流程，冲突的账号或网络覆盖会被拒绝；可独立创建、改名和确认删除所选档案，运行中拒绝改名/删除，默认档案不可单独删除 |
| 附加软件 | 无桌面应用强制路由生命周期 | 身份绑定、引擎识别（含 Windows MSIX / Squirrel）、独立资料、按需 TUN 启停与隐私加固：Windows 采用 `EnvaraWinTunRouter`（内嵌 WHQL 签名 Wintun + `sing-tun` + gVisor）、Job Object 进程归属、WFP 动态回环围栏与 `EnvaraPrivacyHook.dll`（定位/Wi-Fi/时区/语言/标识/真实 IP 分流 DNS；只覆盖已测试接口，已移除 `GetKeyboardLayout` / `GetKeyboardLayoutList` Hook 并跳过 Windows IME/TSF DLL）；macOS 采用零 PF 用户态 `EnvaraTunRouter`（`utun` + 独立 GID 7100–7999）+ 外层 Seatbelt（阻断硬件/Wi-Fi/蓝牙/CoreLocation）。两平台受管隧道只允许 IPv4 TCP 经认证 SOCKS5，阻断 UDP 与 IPv6；支持附加软件严格走环境出口，并在检测到其他全局 TUN VPN 抢占公网路由时按故障闭环中止受管软件。识别引擎或支持代理协议不代表任意应用保护验收 |
| 直连规则 | 无应用级分流规则与验证器 | 全局自定义白名单（精确域名 / IP / CIDR，最多 64 条）+ 每日自动更新的中国大陆 IPv4/域名地址库；SNI 优先防 DNS 污染；中国大陆分流对浏览器、终端（含 Claude Code、SSH）与附加软件生效，自定义白名单对终端（含 Claude Code、SSH）与附加软件生效；支持为附加软件一键开启严格全量代理；内置「分流规则验证」核对本机出口与环境出口。见[直连规则页面](../src/TerminalDirectHosts.jsx)、[浏览器分流桥接](../electron/browseforge-service.mjs)与[终端分流](../electron/terminal-service.mjs) |
| 链接 | 自动化导航接口 | 终端链接经私有认证 IPC 交给所选浏览器，拒绝时不回退到宿主浏览器；走代理出口的受管浏览器打开链接前验证实际出口，失败、直连或地区不符时拒绝。macOS 可选系统链接接管，需用户确认默认浏览器变更；附加软件 HTTP(S) 链接默认交给系统默认浏览器，只有启用系统链接接管后才进入环境浏览器。Windows 附加软件链接/回调经认证命名管道与隐私 Hook 处理，缺少必要组件时拒绝启动软件 |
| 界面语言 | Dashboard 的英语/繁体中文 | 界面统一为简体中文（无语言切换器）；界面语言与浏览器/附加软件的 locale 完全独立 |
| 团队/云同步 | 本地档案/分组与服务令牌；团队用途描述不是账号权限实现 | 当前为本机单用户工作区，没有云同步、成员邀请、RBAC 或多租户授权产品流程 |

对应实现来源：

- Provider 与平台：[registry](../third_party/browseforge/internal/runtime/runtime.go)、[support](../third_party/browseforge/internal/runtime/support.go)、[桌面内核生命周期](../electron/sidecar-manager.mjs)。
- 档案、代理与指纹：[profile store](../third_party/browseforge/internal/profile/store.go)、[groups](../third_party/browseforge/internal/groups/store.go)、[Chromium](../third_party/browseforge/internal/browser/launch_chromium.go)、[Firefox](../third_party/browseforge/internal/browser/launch_firefox.go)、[桌面服务](../electron/browseforge-service.mjs)。
- API 与工作流：[REST 路由](../third_party/browseforge/internal/api/router.go)、[MCP schema](../third_party/browseforge/internal/mcp/tool_schema.go)、[workflow engine](../third_party/browseforge/internal/workflow/engine.go)、[backup](../third_party/browseforge/internal/api/backup.go)。
- Envara 扩展：[代理核心](../electron/proxy-core-manager.mjs)、[终端](../electron/terminal-service.mjs)、[浏览器 broker](../electron/terminal-browser-broker.mjs)、[附加软件](../electron/application-service.mjs)、[加密导出](../electron/environment-export.mjs)、[数据恢复](../electron/environment-transfer.mjs)。
- 隐私与语言：[浏览器规则](../third_party/browseforge/internal/browser/trackerlist.go)、[隐私接入](../third_party/browseforge/internal/browser/privacy.go)、[界面语言目录](../shared/interface-languages.mjs)。
- 直连与透明路由：[中国大陆分流](../electron/china-direct-rules.mjs)、[终端代理桥接](../electron/terminal-proxy-bridge.mjs)、[Windows 透明 TUN 路由](../electron/windows-transparent-tun-routing.mjs)、[macOS 透明 TUN 路由](../electron/macos-transparent-pf-routing.mjs)。
- SSH 与链接：[SSH 命令解析](../electron/terminal-ssh-command.mjs)、[SSH 管理](../electron/terminal-ssh-manager.mjs)、[终端链接通道](../electron/terminal-link-channel.mjs)、[浏览器链接出口校验](../electron/browseforge-service.mjs)。

终端协议状态由[会话协议处理器](../electron/terminal-protocol.mjs)维护，与页面显示和历史画面恢复分开。[本地阶段诊断](../electron/runtime-diagnostics.mjs)采用有界记录，只包含固定阶段、耗时、字节数与本次运行内的序号，不保存命令、终端输出、聊天内容、凭据或私人路径。正常快速操作不单独触发写盘；慢操作、失败或会话结束时会一并保存最近的阶段记录。

## 平台与验收边界

| 范围 | 当前边界 |
| --- | --- |
| Windows x64 桌面、终端与附加软件 | 当前发布目标；采用用户态 Wintun + Job Object + WFP 与 `EnvaraPrivacyHook.dll`（不依赖 WinDivert，无内核钩子驱动）。历史 Windows 验收记录涵盖 NSIS 打包安装、独立目录启动与优雅退出、MSIX/Squirrel 应用发现、10/10 隐私 Hook（含子进程继承与 Real-IP Split-DNS 故障闭环）及 Go 路由单测；当前 HEAD 尚未重新完成 Windows 真机验收。任意第三方应用、全部网站风控及所有反作弊场景不在承诺范围内 |
| macOS arm64 浏览器与数据 | 当前发布目标；受控回环验收覆盖持久 Cookie/HttpOnly、localStorage、IndexedDB、独立导出/恢复及原档案保留。会话 Cookie 不保证恢复，真实 Gmail 登录及跨 Mac 登录未验收；相应版本的实测范围见[验证说明](verification.md) |
| macOS 终端与 Claude | 托管回环路线使用 Seatbelt 围栏；受控夹具验证 PTY、原生语言/时区、浏览器绑定和清理。直接公网与外部 DNS 被拒绝，允许的本地服务及本地 IPC 的后续联网不受此围栏控制。真实认证、token 刷新、模型推理及模型主动调用工具需独立验收 |
| macOS 附加软件 | 默认采用零 PF 用户态 `EnvaraTunRouter`（`utun` + 独立 GID 7100–7999 + Seatbelt），不启用 PF 规则，也不调用 pfctl，避开 XNU `pf_socket_lookup` 路径；历史记录显示已通过交叉编译与 Go 路由单测，当前 HEAD 尚未重新完成实机 macOS 回归验收 |
| macOS Intel、Linux、Windows ARM64 | provider 或 helper 的构建目标不等于 Envara 原生验收；不在当前发布承诺内 |

GPU、字体、硬件身份、所有 UA/Client Hints 表面和完整网站检测不是一个统一的已通过项目。选择坐标不证明住宅地址；隔离配置或网络不保证避免服务端限制。详见[设备边界](browser-device-profiles.md)与[网络环境](network-context.md)；附加软件与 Claude 会话的当前路由边界以本表和对应源码为准。

Chromium 已配置非代理 UDP 限制，但尚无有效 WebRTC 正对照验收；Camoufox 的 WebRTC 防泄漏效力也未验收。旧 BrowseForge Chromium 零种子档案若依赖原 profile ID，导入到新 ID 后不能承诺完整派生身份保持；这与新生成身份、非零旧种子的保留规则不同。

终端和 Claude CLI 本身没有网页 WebRTC 或网页定位接口；这些能力属于实际调用的浏览器。终端的 `TZ`、locale 与工具隐私开关不等于模拟系统位置或全流量追踪过滤。附加软件也不自动获得浏览器指纹、网页坐标或 EasyPrivacy 规则；当前透明 TUN 路线只允许 IPv4 TCP 经认证 SOCKS5，阻断 UDP 与 IPv6，不能把节点支持 UDP 转发当作软件已获同等支持；Chromium 附加软件的 WebRTC 正对照仍未验收。

## 长期运行优化

- **有界的转发流表**：macOS 与 Windows 的 Go TUN 路由器都设置了转发流硬上限 4096、软上限 3072，流条目最长保留 15 秒，每 30 秒清理一次；TCP 空闲超时为 10 分钟，半关闭/排空窗口为 5 秒。
- **空闲时收起虚拟网卡**：Windows 在受管附加软件全部退出后关闭 Wintun 适配器，路由守护进程保留授权通道空闲待命，直到下一次启动、应用退出或父进程断开；macOS 由 `EnvaraTunRouter` 管理 `utun` 和独立 GID，GID 随受管应用结束移除。
- **减少界面刷新与轮询**：主窗口隐藏或最小化时暂停快照广播；`直连规则` 页面只有在地址库更新中才每 5 秒轮询一次，空闲时不轮询。
- **热路径缓存有上限**：`EnvaraPrivacyHook.dll` 使用固定容量的 Hook 表（最多 256 项）、模块位掩码和模块 Hook 缓存，以及定容 DNS 指针表，避免在多进程 Chromium / Electron 中无限增长。

这些是有界设计，不是“永不泄漏”或“无需重启”的保证。仓库的历史验证没有覆盖连续 40 小时挂机或系统休眠唤醒；长时间运行仍应按实际负载观察。

## 复核与许可

公共文档只保留可维护的功能边界；受控脚本和测试给出复核方式，不把历史计数或某台机器的状态当作产品属性。真实浏览器数据验收入口为[受控迁移脚本](../scripts/verify-scoped-browser-transfer.mjs)，Windows 构建与打包准备见[准备脚本](../scripts/prepare-windows-desktop.mjs)与[透明 TUN 路由构建](../scripts/build-windows-tun-router.mjs)。

Envara 与 BrowseForge 保留各自 MIT 声明。Mihomo、WinDivert、运行库及浏览器二进制遵循各自许可；CloakBrowser 包装层许可不替代其浏览器二进制条款。参见[第三方声明](../THIRD_PARTY_NOTICES.md)和[代理核心来源](../third_party/proxy-core/SOURCE.md)。
