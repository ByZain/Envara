## 改动 / Change

说明具体问题和最终行为。 / Describe the problem and resulting behavior.

## 验证 / Validation

写明执行的检查、平台和源码/打包路径；区分模拟、原生测试与未验收部分。
List the checks, platform and source/packaged path; distinguish fixtures from native acceptance.

界面改动请说明固定简体中文界面及 `跟随系统` / `浅色` / `深色` 外观检查；路由或链接改动请写明 Windows Wintun/隐私钩子、macOS 路由和打开链接前实际出口检测的验证范围，不要把源码改动写成平台实机验收。
For UI changes, note the Simplified Chinese-only interface and checked `跟随系统` / `浅色` / `深色` appearance modes. For routing or link changes, state the Windows Wintun/privacy-hook, macOS routing and pre-open egress-check scope; do not present source changes as native platform acceptance.

## 截图与边界 / Screenshots and limits

界面变化附脱敏截图；说明仍未验证的范围。 / Include redacted screenshots for UI changes and any unverified scope.

- [ ] 不包含密码、订阅链接、Cookie、API keys 或个人浏览资料。 / No credentials or personal browser data.
- [ ] 保留相关第三方源码、归属与许可。 / Relevant third-party source, attribution and licenses are preserved.

发布按维护者显式请求和手动验证流程进行；自动编译与发行保持禁用。源码改动不代表所有平台路由已完成验收。
Publication follows an explicit maintainer request and manual verification. Automatic builds and releases remain disabled; a source change does not establish platform-routing acceptance.
