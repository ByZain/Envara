<p align="center">
  <img src="build/icon.png" width="88" alt="Envara 境舱" />
</p>
<h1 align="center">Envara · 境舱</h1>
<p align="center"><strong>给每一套工作，一个独立的境舱。</strong><br />One environment. Your browser, terminal, Claude Code and native desktop apps — on Windows &amp; macOS.</p>
<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-4b9cff" alt="原创代码许可证：MIT" /></a>
  <a href="https://github.com/ByZain/Envara/releases"><img src="https://img.shields.io/github/v/release/ByZain/Envara?color=475569" alt="最新版本" /></a>
  <img src="https://img.shields.io/badge/platform-Windows%20x64%20%7C%20macOS%20arm64-2563eb" alt="支持平台：Windows x64 / macOS Apple Silicon" />
  <img src="https://img.shields.io/badge/open%20source-100%25%20free-22c55e" alt="完全开源免费" />
</p>
<p align="center">
  <a href="https://github.com/ByZain/Envara/releases/latest">下载最新版</a> · <a href="docs/user-guide.md">使用指南</a> · <a href="docs/capability-matrix.md">功能与边界</a> · <a href="CONTRIBUTING.md">参与贡献</a>
</p>

**将浏览器、原生终端、Claude Code 与本地桌面软件（含原生 Claude Desktop）放进各自独立的境舱。**

Envara 境舱是一款**完全开源免费、无任何商业化或打赏诉求**的本地桌面工作台。你可以为不同项目、地区或账号保存各自独立的网络出口、定位与时区上下文、浏览资料、终端档案和桌面软件数据；选好环境，即可在熟悉的工具里无缝继续工作，避免不同环境之间的网络路线与本地数据串用。

![Envara 境舱主工作区（合成演示数据）](docs/media/workspace-zh-CN.png)

---

## 核心亮点

### 1. 原生桌面软件无感附加（含 Claude Desktop / VS Code 等）

无需克隆应用包，也无需向软件注入代理环境变量（`HTTP_PROXY` / `--proxy-server`），直接在独立境舱内运行你本机已安装的官方桌面软件：

- **自动发现原生应用**：支持常规桌面安装程序及 **Windows MSIX / Squirrel** 封装应用（可直接检索并附加 Microsoft Store / 官方安装版 **Claude Desktop**、**VS Code**（含分阶段更新目录）、Cursor、Notion 等受支持的 Chromium / Electron 软件）。
- **双平台用户态透明隧道，零内核驱动死机风险**：
  - **Windows x64**：采用自研 `EnvaraWinTunRouter`（用户态 Wintun + `sing-tun` + gVisor）+ **Windows Job Object** 全家桶进程树归属 + **WFP（Windows Filtering Platform）** 动态故障闭环防火墙（阻断非受管回环直连、UDP 与 IPv6 旁路），**不依赖 WinDivert，不安装第三方内核钩子驱动**。
  - **macOS Apple Silicon（arm64）**：采用自研 `EnvaraTunRouter`（用户态 `utun` + `sing-tun` + gVisor + 独立 GID 进程归属），**彻底移除 PF 防火墙规则**，消除 XNU `pf_socket_lookup` 内核锁死机风险。
- **按需建链，空闲自动卸载虚拟网卡**：首个附加软件启动时才拉起用户态 TUN，最后一个附加软件退出后立即销毁虚拟网卡并恢复宿主默认路由；同时保留授权通道，后续再次启动无需重复弹窗授权。
- **应用数据严格分环境隔离**：独立分配 `UserData / Home / Cache / Temp / Extensions` 目录；停止软件、解除绑定或退出境舱均保留登录与离线资料，仅在明确执行清理或删除环境时移除。
- **全局 TUN VPN 冲突熔断（Fail-Closed）**：启动前与运行中实时监测竞争性全局 TUN VPN 抢占公网路由，一旦检测到冲突立即阻断并终止受管进程树，防止静默回退走本机直连。

![Envara 附加软件管理与透明路由状态（合成演示数据）](docs/media/attached-apps-zh-CN.png)

### 2. 智能直连分流、防 DNS 污染与规则验证

- **中国大陆智能分流 + 全局白名单**：内置每日自动更新的中国大陆 IPv4 CIDR 与域名地址库，叠加自定义白名单（精确域名 / IP / CIDR）；命中白名单或大陆地址库的流量直连本机，其余所有公网流量默认强制走所选环境代理，且**失败绝不静默回退直连**。
- **SNI 优先防 DNS 污染**：隧道层先嗅探 TLS SNI / HTTP Host 再做分流判定——即使本机 ISP DNS 将海外域名（如 `claude.ai`）污染解析为国内 IP，也会严格按域名走远端代理出口，不被误判直连。
- **附加软件严格代理模式**：在「直连规则」页可一键开启 **附加软件强制全量代理**，让附加软件的全部公网连接与 DNS 解析 100% 经环境代理出口转发，跳过中国大陆与自定义白名单。
- **内置分流规则验证器**：输入任意域名或 IP，即可即时校验该目标最终命中「本机出口」还是「环境出口」以及对应的命中规则。

![Envara 直连规则、中国大陆智能分流与规则验证（合成演示数据）](docs/media/direct-rules-zh-CN.png)

### 3. 纵深隐私加固（Windows & macOS 同步防护）

针对桌面软件可能读取系统定位、Wi-Fi、时区、本地 DNS 或设备指纹的常见接口，Envara 在受管进程树内提供分平台同步加固：

| 防护维度 | Windows x64（`EnvaraPrivacyHook.dll` + WFP） | macOS arm64（Seatbelt + 透明隧道） |
| --- | --- | --- |
| **定位与 Wi-Fi** | Early-bird `QueueUserAPC` 注入并在子进程链继承：阻断 `wlanapi.dll` Wi-Fi BSSID/SSID 扫描；将 COM `ILocation` 与 WinRT `Geolocator` 坐标、以及 `GetUserGeoID` / `GetGeoInfo*` 统一伪装为境舱出口/模拟坐标 | Seatbelt 策略阻断 `CoreLocation` / `locationd`、`geod` / `routined`、Wi-Fi（`airportd` / `WiFiAgent` / `wifip2pd`）与蓝牙（`bluetoothd`）XPC/Mach 查询 |
| **DNS 防真实 IP 泄漏** | 挂钩 `ws2_32.dll`（`getaddrinfo` / `GetAddrInfoW` / `GetAddrInfoExW`）经认证命名管道接入**真实 IP 分流 DNS**：白名单域名走本地解析，其余全部经环境 SOCKS5 远端 TCP DNS 解析（故障闭环）；同步关闭 Chromium `AsyncDns` | 隧道层 TLS SNI / HTTP Host 嗅探将域名交由远端 SOCKS5 出口解析；同步禁用 Chromium `AsyncDns` 与 QUIC，避免内置异步 UDP/DoH 绕过 |
| **WebRTC / UDP / IPv6** | WFP + TUN 双层阻断受管进程树非代理 UDP 与 IPv6，叠加 `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`、`--disable-quic` 与 `--deny-permission-prompts` | `EnvaraTunRouter` 阻断受管 GID 的 UDP（QUIC/WebRTC）与 IPv6，叠加 `--force-webrtc-ip-handling-policy=disable_non_proxied_udp`、`--disable-quic` 与 `--deny-permission-prompts` |
| **时区、语言与设备标识** | 挂钩 `GetTimeZoneInformation*` / `GetDynamicTimeZoneInformation*` 与注册表时区查询同步出口时区；同步 `locale` / LCID / 键盘布局；在受管进程树内隔离 `MachineGuid`、网卡 MAC、计算机名与用户名读取 | 同步 `TZ`、`LANG` / `LC_*`、`-AppleLanguages` / `-AppleLocale` 与 `--lang`；Seatbelt 阻断 `IOPlatformSerialNumber`、`IOPlatformUUID`、`IOMACAddress`、`local-mac-address`、`SYS_gethostuuid` 与 `kern.uuid` |

### 4. 一张工作台，覆盖完整日常工作流

| 模块 | 核心能力 |
| --- | --- |
| 🗂️ **环境** | 三栏布局与可折叠侧栏；按项目/地区管理环境，支持分组筛选、批量启停、克隆（生成全新独立身份）与深色 / 浅色 / 跟随系统外观 |
| 🌐 **网络出口** | 支持 **HTTP / HTTPS / SOCKS5 / AnyTLS**；实测认证后公网出口 IP、地区与时区；AnyTLS 由内置托管核心驱动，保留 SNI / ALPN / TLS 指纹与 UDP 配置，无需外装 Clash |
| 🔀 **直连规则** | 全局白名单 + 中国大陆地址库自动更新 + 附加软件严格全量代理开关 + 规则与出口验证器 |
| 🧭 **独立浏览器** | 集成 **CloakBrowser**、**Camoufox** 与 **BrowseForge Chromium**；新建环境生成并持久化一致指纹，重开沿用身份，支持标准/严格追踪拦截及本机 REST / MCP / Playwright 接口 |
| ⌨️ **终端 & Claude Code** | 统一新建终端入口：代理线路 + 环境浏览器自动启用官方原样 `claude` CLI（独立安装、多命名登录档案、固定环境浏览器 MCP 桥接、禁用后台静默更新）；本机网络或系统浏览器提供纯净 shell |
| 🔐 **SSH 连接** | 按连接显式绑定本机或指定境舱出口，首次经所选路线核对并保存主机指纹（不污染宿主 `known_hosts`） |
| 🧩 **附加软件** | 一键附加 Claude Desktop / VS Code 等受支持桌面应用；独立数据目录、透明隧道、窗口唤醒与完整运行诊断 |
| 📊 **运行监控与加密迁移** | 汇总全部浏览器、终端与附加软件生命周期；支持按单个浏览器、终端档案或附加软件进行**密码加密导出**，导入时创建新环境且不覆盖已有数据 |

---

## 面向 24/7 长期挂机运行优化

Envara 针对长时间后台常驻运行做了专项稳定性与资源收敛：

- **空闲零多余网卡与零高频轮询**：无附加软件运行时自动销毁用户态 TUN；主界面最小化或隐藏时自动暂停周期性快照广播，直连规则页空闲时零后台 IPC 轮询。
- **有界缓存与防泄漏机制**：Windows/macOS Go TUN 路由器均实施 `flows` 表硬上限与定期清理，并为 TCP 转发配置 10 分钟空闲超时与半关闭回收，杜绝长时间挂机下的 goroutine 与套接字累积。
- **低开销热路径**：`EnvaraPrivacyHook.dll` 内置固定槽 `HMODULE` 位掩码缓存（模块卸载自动失效）与无异常定容 DNS 指针表，避免在多进程 Chromium / Electron 中引入高 CPU 或堆碎片。

---

## 隐私策略与能力边界（请如实理解）

Envara 致力于**诚实、透明地说明已实现的隔离机制与技术边界**，不夸大效果，也不作无法验证的承诺：

1. **实测出口与模拟位置分离**：网络出口检测测量的是经代理认证后的实际公网出口 IP，而非代理服务器入口地址；GeoIP 估算地区或地图参考坐标**不代表**住宅 IP 或真实物理街道地址。
2. **明确的技术边界**：浏览器独立身份、应用独立数据目录、Windows Privacy Hook 与 macOS Seatbelt 均作用于**已测试的应用层与系统接口范围**，**不等同于**虚拟机、独立操作系统用户、系统 Keychain 隔离、原生硬件虚拟化或绝对匿名。
3. **沙箱取舍**：Chromium / Electron 附加软件在 Envara 外层路由与进程边界下以 `--no-sandbox` 启动，关闭了应用内部的 Chromium 渲染器沙箱；外层隔离与内层进程沙箱属于不同维度的防护。
4. **不承诺账号免封**：任何在线服务的风控、封禁与账号状态均由服务提供商在服务端独立判定；Envara 提供的是减少网络串线、DNS/定位泄漏与本地数据混用的工程工具，**不承诺也不保证避免任何服务商的账号限制**。
5. **本地零遥测与密钥保护**：Envara 为纯本地单用户工作台，不内置云同步、账号体系或遥测上报；导出包与诊断日志均自动排除宿主凭据、节点密码、运行时监听令牌与个人敏感路径。

完整能力对照与已验证范围详见[功能与边界](docs/capability-matrix.md)及[验证说明](docs/verification.md)。

---

## 平台支持与快速开始

| 平台 | 支持状态 | 附加软件路由引擎 |
| --- | --- | --- |
| **Windows x64** | 已支持（提供 NSIS 安装包） | `EnvaraWinTunRouter`（用户态 Wintun + Job Object + WFP）+ `EnvaraPrivacyHook.dll` |
| **macOS Apple Silicon（arm64）** | 已支持（提供 DMG / ZIP） | `EnvaraTunRouter`（用户态 `utun` + 独立 GID + Seatbelt，零 PF 规则） |
| macOS Intel / Linux / Windows ARM64 | 暂不在当前发布承诺范围内 | — |

从 [GitHub Releases](https://github.com/ByZain/Envara/releases/latest) 下载对应平台的安装包及 SHA-256 校验文件，详细步骤请参考[使用指南](docs/user-guide.md)：

1. **添加并检测网络出口**：在「网络出口」填入代理节点，执行认证出口检测，确认地区与时区。
2. **按需配置分流策略**：在「直连规则」确认中国大陆地址库状态、添加自定义白名单，或开启附加软件强制全量代理，并用规则验证器核对预期出口。
3. **创建境舱环境**：选择网络出口与浏览器内核，为不同项目或账号建立独立空间。
4. **启动你的工作流**：
   - 在 **附加软件** 绑定本机 **Claude Desktop**、**VS Code** 等桌面软件一键启动；
   - 或直接打开独立 **浏览器**、**原生终端 / Claude Code** 与 **SSH 连接**。

[使用指南](docs/user-guide.md) · [功能与边界](docs/capability-matrix.md) · [版本更新](https://github.com/ByZain/Envara/releases) · [从源码开发与贡献](CONTRIBUTING.md) · [反馈问题](https://github.com/ByZain/Envara/issues)

---

## 完全开源

Envara 是**完全开源免费**的个人与社区项目，没有任何付费墙、商业化计划或打赏入口。如果它帮到了你的日常开发与工作，欢迎点一个 Star、提交 Issue 反馈问题或直接发起 PR 一起完善。

---

原创代码采用 [MIT](LICENSE) 许可证；BrowseForge、Mihomo、`sing-tun`、Wintun 与其他第三方依赖保留各自许可及对应源码义务，详见[第三方声明](THIRD_PARTY_NOTICES.md)。
