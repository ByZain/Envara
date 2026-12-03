// Envara's interface is Simplified Chinese only. Source strings are the
// Chinese copy; a few long explanations have a shorter on-screen form.
const shortCopy = Object.freeze({
    '下载独立安装（推荐）': '下载安装（推荐）',
    "Camoufox 自动管理设备指纹，无需设置内存。固定模板会固定外层窗口尺寸。": "固定模板也会固定窗口尺寸。",
    "浏览器语言与 Envara 界面语言独立；网站可能自行选择语言。": "与界面语言独立。",
    "不使用境舱浏览器；链接会交给系统默认浏览器，不经过境舱网络。": "使用系统浏览器，不经过环境网络。",
    "普通终端和附加软件的链接使用境舱浏览器；关闭后改用本机浏览器。Claude 会话的链接与浏览器工具仍使用绑定的境舱浏览器。": "关闭后，终端与软件的链接改用系统浏览器（环境外）。Claude 会话不受影响。",
    "附加软件自己打开的链接（例如登录）要 macOS 允许后才能交给境舱浏览器；终端里的链接不受影响。": "允许后，软件链接可在环境浏览器中打开。",
    "先验证代理，再确认位置与时区。": "验证代理 → 确认位置",
    "点击查询后，地址会经所选代理发送给 Photon 地点服务。结果用于模拟位置。": "经所选代理向 Photon 查询，用于模拟位置。",
    "使用已确认的网络环境；定位支持取决于软件。": "定位支持取决于软件。",
});

export function translate(value, _language = 'zh-CN', vars = {}) {
  if (typeof value !== 'string') return value;
  let result = Object.hasOwn(shortCopy, value) ? shortCopy[value] : value;
  for (const [key, replacement] of Object.entries(vars ?? {})) result = result.replaceAll(`{${key}}`, String(replacement));
  return result;
}
