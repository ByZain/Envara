/** Closing the last window keeps Envara running for its terminals and
 * attached applications. On macOS the Dock still shows it; Windows and Linux
 * have no such affordance, so the last close there asks before ending that
 * work, and a confirmed close quits through the owned shutdown path. */

const ACTIVE_TERMINAL = new Set(['starting', 'running', 'closing']);
const ACTIVE_APPLICATION = new Set(['starting', 'running', 'stopping']);

export function backgroundWork({ terminals, applications } = {}) {
  const terminalCount = (terminals?.profiles ?? []).reduce((count, profile) =>
    count + (profile.sessions ?? []).filter(session => ACTIVE_TERMINAL.has(session.status)).length, 0);
  const applicationCount = (applications?.applications ?? []).filter(item => ACTIVE_APPLICATION.has(item.status)).length;
  return { terminals: terminalCount, applications: applicationCount, any: terminalCount + applicationCount > 0 };
}

/** Whether a last-window close must be held while background work is checked. */
export function holdsLastWindowClose({ platform = process.platform, remainingViews, quitting, confirmed }) {
  return platform !== 'darwin' && remainingViews === 1 && !quitting && !confirmed;
}

/** Options for dialog.showMessageBox; button 0 ends the work and quits. */
export function lastWindowCloseDialog(_language, work) {
  const terminals = work?.terminals ?? 0;
  const applications = work?.applications ?? 0;
  const message = terminals > 0 && applications > 0
    ? `仍有 ${terminals} 个终端和 ${applications} 个附加软件在运行。`
    : applications > 0
      ? `仍有 ${applications} 个附加软件在运行。`
      : `仍有 ${terminals} 个终端在运行。`;
  return {
    type: 'warning',
    title: '仍有任务在运行',
    message,
    detail: '关闭最后一个窗口会结束它们并退出境舱。',
    buttons: ['结束并退出', '取消'],
    defaultId: 1,
    cancelId: 1,
    noLink: true,
  };
}

export const lastWindowCloseLanguages = Object.freeze(['zh-CN']);
