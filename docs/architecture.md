# Envara 架构

Envara 是本机单用户桌面工作区，组合浏览器环境、共享网络出口、终端和附加软件。本文描述 Envara 1.3.3 的源码架构；当前发布目标为 **Windows x64** 与 **macOS Apple Silicon（arm64）**，其他平台的构建入口不代表已经完成实机验收。源码核对不等同于 1.3.3 安装包的发布验收；功能范围见[能力矩阵](capability-matrix.md)，历史实测见[验证说明](verification.md)。

## 进程与权限

```mermaid
flowchart LR
  UI[React 工作区] --> IPC[限定 Electron IPC]
  IPC --> Main[Electron 主进程]
  Main --> Browser[BrowseForge 桌面服务]
  Main --> Terminal[PTY、代理桥与 Claude 会话]
  Main --> Apps[附加软件生命周期]
  Main --> Egress[独立网络出口资源]
  Main --> Links[链接与协议回调路由]
  Main --> Tools[工作区工具与应用更新]
  Egress --> Core[节点托管代理核心]
  Egress --> Recovery[网络恢复监视器]
  Recovery --> Egress
  Egress --> Browser
  Egress --> Terminal
  Egress --> Apps
  Direct[终端直连规则] --> Terminal
  China[中国大陆分流] --> Browser
  China --> Terminal
  China --> Apps
  Browser --> Backend[本机 Go sidecar]
  Backend --> Driver[配套 Playwright driver]
  Driver --> Engines[受支持浏览器内核]
  Apps --> MacRoute[macOS 透明 utun 路由]
  Apps --> WinRoute[Windows Wintun / WFP / 隐私 Hook]
```

渲染进程不直接访问 Node.js、任意文件路径或后端接口。主进程校验操作、目录选择权限和会话归属；本机 sidecar 使用私有令牌。宽权限后端令牌和原始浏览器 endpoint 不交给终端的会话级 MCP broker。

桌面先创建工作区窗口，再异步初始化服务。启动状态和失败可显示在窗口中，后台初始化不作为首窗出现的前置条件。服务未就绪时，相关操作等待或明确报错；退出会取消初始化并清理已创建的自有资源。

## 模块边界

| 模块 | 职责 |
| --- | --- |
| [主进程](../electron/main.mjs)、[启动](../electron/desktop-startup.mjs)、[IPC](../electron/desktop-ipc.mjs) | 窗口、启动状态、限定调用、文件对话框与服务接线 |
| [浏览器服务](../electron/browseforge-service.mjs)、[sidecar 生命周期](../electron/sidecar-manager.mjs) | 环境、分组、会话、内核安装及退出清理 |
| [网络出口服务](../electron/browseforge-service.mjs)、[恢复监视](../electron/network-recovery.mjs)、[出口检测](../electron/proxy-network.mjs)、[托管核心](../electron/proxy-core-manager.mjs) | 共享出口资源、认证出口检测、节点路由、恢复状态及已确认位置 |
| [直连规则](../shared/terminal-direct-hosts.mjs)、[中国大陆分流](../electron/china-direct-rules.mjs) | 全局精确直连白名单、每日分流规则及原生路由配置 |
| [终端服务](../electron/terminal-service.mjs)、[网络围栏](../electron/terminal-network-fence.mjs)、[浏览器 broker](../electron/terminal-browser-broker.mjs)、[Claude 安装](../electron/claude-code-installation.mjs)、[Claude 档案](../electron/claude-account-store.mjs) | PTY、独立配置、进程清理、限定浏览器能力与 Claude 安装/账号生命周期 |
| [SSH 管理器](../electron/terminal-ssh-manager.mjs)、[SSH 路线](../electron/terminal-ssh-route.mjs)、[SSH 命令入口](../electron/terminal-ssh-command.mjs) | 保存的 SSH 连接、主机钥、代理路线、密码或公钥授权及会话发现 |
| [附加软件服务](../electron/application-service.mjs)、[兼容性识别](../electron/application-compatibility.mjs)、[应用数据](../electron/application-data.mjs) | 软件绑定、身份复核、设置与数据目录、运行和失败状态 |
| [macOS 透明 utun 路由](../electron/macos-transparent-pf-routing.mjs)、[原生路由器](../native/macos-transparent-pf/tun-router/router.go) | 零 PF 的用户态 utun、专用 GID、隐私 Seatbelt 与受控试运行 |
| [Windows 透明 TUN 路由](../electron/windows-transparent-tun-routing.mjs)、[原生路由器](../native/windows-tun-router/router_windows.go)、[隐私 Hook](../native/windows-privacy-hook/dllmain.cpp) | Wintun、Job Object、WFP loopback fence、隐私 Hook 与协议回调 |
| [链接路由](../electron/link-router.mjs)、[Windows 链接管道](../electron/windows-app-link-pipe.mjs) | 同网络浏览器选择、出口复核、系统链接接管与协议回调投递 |
| [导出格式](../electron/environment-export.mjs)、[数据恢复](../electron/environment-transfer.mjs)、[导入生命周期](../electron/environment-import-lifecycle.mjs) | 加密、范围校验、原子提交与可重试恢复 |
| [工作区工具](../electron/desktop-workspace-tools.mjs)、[支持诊断](../electron/support-diagnostics.mjs)、[缓存维护](../electron/cache-maintenance.mjs)、[应用更新](../electron/application-updates.mjs) | 运行核验、诊断导出、缓存租约、更新下载/校验与严格退出恢复 |
| [固定 BrowseForge 源码](../third_party/browseforge/ENVARA_UPSTREAM.md) | Go 浏览器后端与 Envara 接入补丁 |

## 界面与桌面编排

`src/App.jsx` 保留工作区状态、异步操作和页面切换；导航、表单、导入导出对话框与浏览器详情分别由独立组件呈现。`src/TerminalPane.jsx` 保留会话选择和并发状态，xterm 实例、会话选择器与菜单各自有明确的组件边界。界面固定为简体中文，没有语言选择器或首次启动语言步骤；`src/i18n.mjs` 与 `shared/interface-languages.mjs` 接受但忽略旧版本保存的其他语言值。界面语言与浏览器 locale 相互独立。

导航固定按“环境、网络出口、直连规则、浏览器、终端、SSH 连接、附加软件、运行监控”排列，设置位于底部；SSH 连接页只在 macOS 显示。外观支持跟随系统、浅色和深色，`shared/appearance.mjs` 与 `electron/appearance.mjs` 只调整 Envara 自身，不修改宿主外观。

主进程通过 `desktop-workspace-tools.mjs` 调度诊断、档案关联、站点资料、缓存维护和运行核验，通过 `desktop-application-update-controller.mjs` 衔接更新状态、严格退出与启动恢复。统一 IPC 仍负责窗口来源、方法白名单和环境数据锁；控制器不增加渲染进程权限。更新下载、归档检查、原生替换和启动门各自保留验证职责。

终端的启动环境和浏览器的档案构造由纯配置模块生成，服务层继续拥有进程、路由和异步生命周期。REST 与 MCP 共用 `internal/profilepolicy` 的代理地域规则，各自保留请求解析和响应协议。

## 共享配置与路由

网络出口是单独保存和管理的资源，环境、终端和附加软件按需引用，多个环境可以共用同一出口；SSH 连接当前通过本机网络或某个已配置环境间接选用该环境引用的出口。环境本身隔离的是浏览资料、终端档案和软件数据。创建出口时测量认证后的实际出口，再确认位置与时区。测得的出口与用户选择的模拟位置分别保存；细节见[网络出口](network-context.md)。

AnyTLS 原始配置只由桌面管理器保存；独立 Mihomo 核心提供节点专属的本机认证入口。浏览器启动时使用临时入口，永久 BrowseForge 档案与导出文件不保存动态监听凭据。受管档案缺少必要入口时，REST/MCP 启动同样拒绝。核心失效使出口缓存失效，不自动改为直连。

全局直连规则供终端代理桥、SSH 环境路线和附加软件透明路由使用，不用于浏览器；中国大陆分流规则另外供浏览器、终端和附加软件透明路由使用，附加软件的严格代理设置可阻断其直连。macOS 终端使用 Seatbelt 网络围栏，Windows 终端当前只绑定代理环境变量，不能视为等价围栏。附加软件通过各平台原生适配器出网，不能用代理变量代替接管；当前公开状态仍是受控试运行，不能视为通用生产验收。参见[附加软件路由](application-routing-options.md)和[Claude Code 会话](claude-code-sessions.md)。

受管网页链接默认打开同一网络出口下的环境浏览器；系统浏览器是明确的环境外选项。macOS 附加软件交给系统的 HTTP(S) 链接默认仍进入系统默认浏览器，只有用户显式启用系统链接接管后才交给环境浏览器；Windows 附加软件链接和协议回调经认证的本地管道交给主进程处理。

## 数据与生命周期

数据保存在 Electron 的应用数据目录内。浏览器资料、终端 HOME/工具配置、命名 Claude 档案及每软件数据分别归属环境；网络出口是共享资源。用户选择的项目目录保持原地，不是复制品或文件系统沙箱。

- 克隆浏览器配置产生新的环境和种子，不复制原浏览器登录资料；既有环境保留自己的种子与设置。每个新环境的 CloakBrowser、Camoufox 或 BrowseForge Chromium 身份在创建时生成并持久化。
- 关闭终端视图保留 PTY；结束会话才停止进程。复制终端创建同一上下文的新空闲进程，不回放命令或运行状态；工作区最多同时打开 8 个终端会话。
- 附加软件停止、解绑和退出 Envara 保留登录与离线资料；清除数据或删除环境才删除相应资料。离线内容不作为通用缓存自动清理。
- 独立导出选择浏览器、单个 Claude 档案的终端资料或单个附加软件，以密码加密；导入创建新环境并要求明确代理映射。旧整环境导出仍可读取。
- 应用内更新只替换 Envara 应用，保留环境、配置和登录资料；下载与安装需要用户显式操作，活跃任务阻止安装，不会自动结束用户会话。
- 恢复冲突不覆盖非空目标；未完成回滚保留导入来源和恢复状态。旧工作区迁移保留原目录与备份。

复制 Cookie 或配置文件不证明跨机器登录可用；Keychain、真实账户认证和远程模型调用是独立边界。

## 构建与许可

后端、Playwright/Node、PTY 与代理资源由显式构建脚本准备，桌面用户无需系统 Go 或 Node.js。桌面模式使用随包的只读 driver，保留启动版本校验，不重复运行安装流程；资源缺失或不匹配时拒绝，不下载替代品。浏览器内核由用户按其各自许可获取，不作为通用安装包内置内核。固定版本与来源以[上游记录](../third_party/browseforge/ENVARA_UPSTREAM.md)、[driver 启动](../third_party/browseforge/internal/browser/manager.go)、[资源脚本](../scripts/prepare-playwright-driver.mjs)和[第三方声明](../THIRD_PARTY_NOTICES.md)为准。

Envara/BrowseForge 的 MIT 许可不替代 Mihomo 的 GPLv3、保留路由组件的许可或浏览器二进制许可。源代码构建、包资源校验、真实路由、登录和发布验收分别执行；GitHub 自动编译和自动发布不启用。
