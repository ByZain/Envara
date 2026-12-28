<p align="center">
  <img src="build/icon.png" width="96" alt="Envara 境舱" />
</p>

<h1 align="center">Envara · 境舱</h1>

<p align="center"><strong>给每一套工作，一个独立的境舱。</strong><br />浏览器、终端与桌面软件，放进同一个本地工作区。</p>

<p align="center">
  <a href="https://github.com/ByZain/Envara/stargazers"><img src="https://img.shields.io/github/stars/ByZain/Envara?style=flat-square&labelColor=1e293b&color=2563eb" alt="GitHub Stars" /></a>
  <a href="https://github.com/ByZain/Envara/releases/latest"><img src="https://img.shields.io/github/v/release/ByZain/Envara?style=flat-square&labelColor=1e293b&color=2563eb" alt="最新版本" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-2563eb?style=flat-square&labelColor=1e293b" alt="许可证：MIT" /></a>
  <img src="https://img.shields.io/badge/platform-Windows%20x64%20%7C%20macOS%20Apple%20Silicon%20arm64-2563eb?style=flat-square&labelColor=1e293b" alt="支持平台：Windows x64 与 macOS Apple Silicon（arm64）" />
  <a href="https://github.com/ByZain/Envara/releases"><img src="https://img.shields.io/github/downloads/ByZain/Envara/total?style=flat-square&labelColor=1e293b&color=2563eb" alt="下载量" /></a>
</p>

<p align="center">
  <a href="https://github.com/ByZain/Envara/releases/latest">下载最新版</a> · <a href="docs/user-guide.md">使用指南</a> · <a href="docs/capability-matrix.md">功能与边界</a> · <a href="CONTRIBUTING.md">参与贡献</a> · <a href="docs/SUPPORT.md">支持项目</a>
</p>

![Envara 境舱主工作区](docs/media/workspace-zh-CN.png)

<p align="center"><sub>左侧切换环境，中间管理任务，右侧查看状态。</sub></p>

## 它是什么
Envara 把浏览器、终端与桌面软件放进同一个可切换环境；网络出口独立配置、可多环境共用，避免网络与数据串线。适合需要切换项目、地区或账号的用户。

### 亮点
<table>
<tr><td><strong>大陆流量自动分流</strong><br />大陆地址直连，其余走所选代理；断线不回退直连，带规则验证器。</td><td><strong>隐私防护</strong><br />减少 DNS、WebRTC、定位与设备信息泄漏。</td></tr>
<tr><td><strong>网络出口与环境解耦</strong><br />出口单独配置、自由选用，可多环境共用。</td><td><strong>浏览器、终端、桌面软件一体</strong><br />浏览器、终端与桌面软件在同一环境协同。</td></tr>
<tr><td><strong>Claude Code 与 SSH</strong><br />Claude Code 环境内安装并固定浏览器；SSH 当前仅 macOS。</td><td><strong>数据按环境隔离、本地保存、零遥测</strong><br />数据分环境保存在本机；Envara 自身不上报遥测。</td></tr>
</table>

### 一张图看懂
```mermaid
flowchart LR
    Egress["网络出口（独立资源）"]
    Env["环境（保存数据）"]
    Browser["浏览器"]
    Terminal["终端"]
    SSH["SSH"]
    App["附加软件"]
    Split["大陆分流"]
    Direct["大陆流量：走本机"]
    Proxy["其余流量：走代理"]
    Egress --> Browser & Terminal & SSH & App
    Env -. 数据 .-> Browser & Terminal & SSH & App
    Browser & Terminal & SSH & App --> Split
    Split --> Direct & Proxy
```
网络出口独立、可多环境共用；环境保存数据。

## 快速开始
1. 支持平台为 **Windows x64** 与 **macOS Apple Silicon（arm64）**。请从 [Releases](https://github.com/ByZain/Envara/releases/latest) 下载页面实际提供的安装包并打开 Envara；若页面暂无 macOS 安装包，可参考 [CONTRIBUTING.md](CONTRIBUTING.md) 从源码构建并运行。
2. 在 `网络出口` 添加并检测代理，确认位置与时区后保存。
3. 在 `环境` 新建环境，选择出口和浏览器内核。
4. 在 `浏览器` 安装内核并启动。
5. 在 `终端` 新建会话，或按需使用附加软件 / SSH（仅 macOS）；详见[使用指南](docs/user-guide.md)。

## 附加软件
![Envara 附加软件管理与透明路由状态](docs/media/attached-apps-zh-CN.png)

<p align="center"><sub>按环境绑定本地软件并查看路由状态。</sub></p>

- 各环境/软件独立保存 `UserData`、`Home`、`Cache`、`Temp`、`Extensions`；停止或退出保留数据。
- Windows 用 Wintun + WFP + 隐私 Hook，macOS 用 `utun` + Seatbelt；只走 IPv4 TCP，阻断 UDP/IPv6。
- 受管 Chromium/Electron 以 `--no-sandbox` 运行；详见[使用指南](docs/user-guide.md#附加软件)。

## 直连分流
![Envara 直连规则、中国大陆智能分流与规则验证](docs/media/direct-rules-zh-CN.png)

<p align="center"><sub>大陆分流、白名单与规则验证。</sub></p>

- 浏览器、终端（含 SSH）与附加软件都应用大陆分流；命中走本机，其余走代理，不回退。
- 白名单最多 64 条；附加软件可严格走环境出口。
- 详见[使用指南](docs/user-guide.md#直连规则)。

## 浏览器与终端
| 模块 | 能力概览 |
| --- | --- |
| 浏览器 | CloakBrowser、Camoufox、BrowseForge Chromium；独立身份与防护 |
| 终端 | 统一 `新建会话`、保存会话与独立窗口；Claude Code 环境内安装 |
| SSH | 仅 macOS；线路固定，主机指纹保存在应用内 |

- 打开链接前验证实际出口，不回退宿主浏览器。
- 详见[浏览器与终端](docs/user-guide.md#终端)和 [Claude Code](docs/user-guide.md#claude-code)。

<details>
<summary><strong>隐私防护对照表</strong></summary>

| 范围 | Windows x64 | macOS arm64 |
| --- | --- | --- |
| 透明路由 | 用户态 Wintun + Job Object + WFP | 用户态 `utun` + Seatbelt，不启用 PF |
| 受管流量 | IPv4 TCP 经认证 SOCKS5；阻断 UDP/IPv6 | 同左 |
| 定位与设备信息 | Hook 覆盖已测试的定位、Wi-Fi、时区、语言与标识接口 | Seatbelt 拒绝定位、Wi-Fi/蓝牙、序列号与机器标识 |
| 数据与沙箱 | 按环境/软件隔离数据目录；`--no-sandbox` 关闭内层沙箱 | 同左 |

支付服务保留有限兼容规则；WebRTC 防泄漏尚未通过有效正对照验收。详见[功能与边界](docs/capability-matrix.md)。
</details>

<details>
<summary><strong>底层路由说明</strong></summary>

- **网络出口与分流**：独立保存、可多环境共用；浏览器、终端（含 SSH）与附加软件命中大陆地址走本机，其余走所选代理，直连失败不回退。
- **终端与 SSH**：macOS 托管回环使用 Seatbelt，Windows 使用会话代理桥接；SSH 主机指纹经所选路线读取并保存在应用内。
- **附加软件**：Windows 用 Wintun + WFP + 隐私 Hook，macOS 用 `utun` + Seatbelt；仅 IPv4 TCP，阻断 UDP/IPv6，其他全局 TUN VPN 冲突时中止。
- **打开链接**：终端链接走私有 IPC 并校验实际出口；macOS 附加软件网页链接默认由系统浏览器打开，可在设置中启用系统链接接管。

详见[功能与边界](docs/capability-matrix.md)。
</details>

## 能力边界
- **不是虚拟机**：隔离不替代独立系统或硬件虚拟化。
- **不承诺匿名或免封**：服务端风控仍由服务方判定。
- **附加软件以 `--no-sandbox` 运行**：外层围栏不能替代应用内沙箱。
- **macOS 附加软件的网页链接默认由系统浏览器打开**（正在改进）；可启用系统链接接管。
- **浏览器隐私防护有边界**：WebRTC 等仍需按内核与站点验证。

## 开源与支持
Envara 开源免费，打赏完全自愿；[支持项目](docs/SUPPORT.md)列出入口。原创代码采用 [MIT](LICENSE) 许可证，第三方见[声明](THIRD_PARTY_NOTICES.md)，贡献见[指南](CONTRIBUTING.md)。

## Star 趋势
<a href="https://star-history.com/#ByZain/Envara&Date"><img alt="Star 趋势图" src="https://api.star-history.com/chart?repos=ByZain/Envara&type=date" /></a>

## 贡献者
<a href="https://github.com/ByZain/Envara/graphs/contributors"><img src="https://contrib.rocks/image?repo=ByZain/Envara" alt="Envara 贡献者" /></a>
