<p align="center">
  <img src="build/icon.png" width="88" alt="Envara 境舱" />
</p>
<h1 align="center">Envara · 境舱</h1>
<p align="center"><strong>给每一套工作，一个独立的境舱。</strong><br />One environment. Your browser, terminal and native desktop apps.</p>
<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-4b9cff" alt="原创代码许可证：MIT" /></a>
  <a href="https://github.com/ByZain/Envara/releases"><img src="https://img.shields.io/github/v/release/ByZain/Envara?color=475569" alt="最新版本" /></a>
  <img src="https://img.shields.io/badge/open%20source-100%25%20free-22c55e" alt="完全开源免费" />
</p>
<p align="center">
  <a href="https://github.com/ByZain/Envara/releases/latest">下载最新版</a> · <a href="docs/user-guide.md">使用指南</a> · <a href="docs/capability-matrix.md">功能与边界</a> · <a href="CONTRIBUTING.md">参与贡献</a>
</p>

**浏览器、终端、Claude Code 与原生桌面应用（含 Claude Desktop），放进各自独立的工作环境。**

Envara 境舱是一款**完全开源、无商业回报诉求**的本地桌面工作台。为不同项目、账号或地区保存各自独立的网络出口、浏览资料、终端档案与桌面应用数据；选好环境，即可在熟悉的工具里无缝继续工作。

![Envara 工作区，使用合成示例数据](docs/media/workspace-zh-CN.png)

## 重点特性：附加软件与原生 Claude Desktop

Envara 的核心差异化能力之一，是将你本机已安装的原生桌面软件直接接入独立境舱，**无需克隆应用包，也无需向应用传递代理环境变量或 `--proxy-server` 参数**：

- **直接附加原生 Claude Desktop**：在「附加软件」页面选择本机安装的 **Claude Desktop**（以及其他受支持的 Electron / Chromium 桌面软件，如 VS Code、Cursor、Notion 等），绑定到任意环境即可直接启动原生桌面版 Claude，完整体验官方桌面客户端交互。
- **零 PF 透明路由，杜绝内核死机风险**：macOS 端采用自研用户态 `EnvaraTunRouter`（基于 `sing-tun` + gVisor + 独立 GID 进程归属分流），**完全移除 PF 防火墙规则**，从根源消除 XNU `pf_socket_lookup` 内核锁死机风险；宿主其他进程直连默认物理网卡，受管软件进程树全量走所选环境代理。
- **应用无感知与隐私加固**：通过 TLS SNI / HTTP Host 嗅探将域名交由远端代理出口解析；受管软件以独立 `UserData / Home / Cache / Temp` 目录运行，默认固定英文环境并同步出口时区，禁用非代理 WebRTC UDP，并在 Seatbelt 策略下阻断硬件序列号 / UUID / MAC 地址与系统定位服务。
- **冲突防护与安全兜底（Fail-Closed）**：启动前与运行中实时监测竞争性全局 TUN VPN 路由冲突，一旦发现路由被抢占即刻熔断防止真实出口泄漏；停止、解绑或退出时均保留登录资料，支持多环境、多账号分开维护。

## 一张工作台，覆盖日常流程

| 功能 | 你可以做什么 |
| --- | --- |
| 🧩 附加软件 | 直接附加 **Claude Desktop**、VS Code 等受支持的 Chromium / Electron 原生软件；零 PF 透明路由、独立用户数据目录、一键启停与窗口唤醒 |
| 🌐 网络出口 | 支持 HTTP / HTTPS / SOCKS5 / AnyTLS；检测认证后的实际公网出口与地区/时区，AnyTLS 使用内置托管核心，无需外装 Clash |
| 🧭 独立浏览器 | 内置 CloakBrowser、Camoufox 与 BrowseForge Chromium；新建环境自动生成并持久化一致指纹，重开沿用身份，克隆生成新身份 |
| ⌨️ 原生终端 & Claude Code | 统一新建终端入口：代理路线搭配环境浏览器自动集成官方原样 `claude` CLI（支持独立安装、多命名登录档案与固定浏览器 MCP 桥接）；本机网络或系统浏览器提供纯净 shell |
| 🔀 直连规则 & SSH | 应用级全局直连规则（精确域名 / IP / CIDR，对所有环境终端与 SSH 生效）；独立 SSH 连接管理，按连接选择本机或环境路线，支持原生 OpenSSH 参数及 `scp` / `sftp` |
| 🔗 链接与自动化 | 托管链接默认交给所选环境浏览器，提供本机 REST / MCP / Playwright 浏览器自动化接口 |
| 📦 加密迁移 | 按需导出单个浏览器、所选终端档案或单个附加软件；密码加密，导入新环境且不覆盖已有数据 |
| 🗂️ 工作区管理 | 三栏布局与可折叠侧栏，支持环境分组、搜索、复制、运行状态监控，以及浅色 / 深色 / 跟随系统外观 |

## 在熟悉的工具里继续工作

- **桌面端与命令行各得其所**：想用原生图形界面对话、协作或管理项目时，直接在「附加软件」中启动绑定的 **Claude Desktop**；想在代码目录中深度开发时，在「终端」中打开同一环境下的 **Claude Code** 会话，两者共享同一套确认过的网络上下文与关联浏览器。
- **Claude Code 原样集成**：每个环境维护独立的官方原生 CLI 与命名登录档案（账号资料互不串用），启动进入 shell 后默认可自动输入未改动的 `claude` 命令（用户可自由开关），模型、恢复会话与权限选项完全由你掌控，绝不自动开启跳过权限。
- **明确的安全与能力边界**：环境隔离用于避免网络路线、本地数据与账号配置混用，不承诺服务商账号免封或绝对匿名。支持范围、系统授权与沙箱取舍详见[功能与边界](docs/capability-matrix.md)。

## 开始使用

当前主发布平台为 **macOS Apple Silicon（arm64）**（Windows 原生支持与零驱动死机风险路由方案正在规划与推进中）。

从 [GitHub Releases](https://github.com/ByZain/Envara/releases/latest) 下载对应安装包及 SHA-256 校验文件，安装步骤见[使用指南](docs/user-guide.md)。

1. **配置网络出口**：添加代理节点，执行认证出口检测，确认地区与时区。
2. **创建境舱环境**：选择网络出口与浏览器内核，为不同项目或账号建立独立空间。
3. **打开工作流**：
   - 在 **附加软件** 中绑定本机 **Claude Desktop** 或其他受支持的桌面应用，一键在独立环境中启动；
   - 或直接打开独立 **浏览器**、**原生终端 / Claude Code** 与 **SSH 连接**。

以后回到同一环境，即可延续上次的浏览资料、终端历史、Claude 档案与附加应用登录状态。

[使用指南](docs/user-guide.md) · [功能与边界](docs/capability-matrix.md) · [版本更新](https://github.com/ByZain/Envara/releases) · [从源码开发与贡献](CONTRIBUTING.md) · [反馈问题](https://github.com/ByZain/Envara/issues)

## 完全开源

Envara 是**完全开源免费**的个人与社区项目，目前没有任何付费功能、商业化计划或打赏入口。如果它帮到了你的日常开发与工作，欢迎点一个 Star、提交 Issue 反馈问题或直接发起 PR 一起完善。

---

原创代码采用 [MIT](LICENSE) 许可证；BrowseForge、Mihomo、`sing-tun` 与其他第三方依赖保留各自许可及对应源码义务，见[第三方声明](THIRD_PARTY_NOTICES.md)。
