import { claudeAccountLabel } from './claude-account-choice.mjs';
import { CLAUDE_SESSION } from './terminal-session-choice.mjs';

import { activeStatuses } from './terminal-session-status.mjs';

// Names come from the session's bound profile metadata, never credentials or
// an inferred signed-in state. The default profile may have been renamed.
export function terminalAccountName(session, t) {
  if (session?.kind !== CLAUDE_SESSION) return null;
  if (!session.claudeAccountName) return t('登录档案不可用');
  return claudeAccountLabel({ default: session.claudeAccountId === 'default', name: session.claudeAccountName }, t);
}

export function terminalSessionName(session, sessions, t) {
  if (session.savedTerminalName) {
    const named = sessions.filter(item => item.savedTerminalName === session.savedTerminalName);
    return named.length > 1 ? `${session.savedTerminalName} · ${named.findIndex(item => item.sessionId === session.sessionId) + 1}` : session.savedTerminalName;
  }
  // Unsaved terminals are named by the folder they started in; the account is
  // shown beside the name, so two accounts in one project stay distinguishable.
  const base = terminalFolderName(session, t);
  const peers = sessions.filter(item => !item.savedTerminalName && terminalFolderName(item, t) === base
    && accountKey(item) === accountKey(session));
  return peers.length > 1 ? `${base} ${peers.findIndex(item => item.sessionId === session.sessionId) + 1}` : base;
}

const accountKey = session => session?.kind === CLAUDE_SESSION ? session.claudeAccountId || 'default' : '';

export function terminalFolderName(session, t) {
  const parts = String(session?.cwd || '').split(/[\\/]+/).filter(Boolean);
  const last = parts.at(-1);
  if (!last) return t('终端');
  // The environment's own home is <environment>/home; show it as such.
  return last === 'home' && parts.at(-2) === session.profileId ? t('主目录') : last;
}

const ACCOUNT_TONES = 6;
/** A stable colour slot per account, so the same account reads the same in
 *  every tab, filter and list. The default account always takes the first. */
export function accountTone(accountId) {
  if (!accountId || accountId === 'default') return 0;
  let hash = 0;
  for (const char of String(accountId)) hash = (hash * 31 + char.codePointAt(0)) >>> 0;
  return 1 + hash % (ACCOUNT_TONES - 1);
}

export function terminalAccountChip(session, t) {
  if (session?.kind !== CLAUDE_SESSION) return null;
  const id = session.claudeAccountId || 'default';
  const name = session.claudeAccountName;
  const label = !name ? t('档案不可用') : id === 'default' && name === '默认' ? t('默认') : name;
  return { id, label, tone: accountTone(id) };
}

/** Accounts among the live tabs, in first-seen order, for the tab filter. */
export function sessionAccounts(sessions, t) {
  const accounts = new Map();
  for (const session of sessions) {
    const chip = terminalAccountChip(session, t);
    if (chip && !accounts.has(chip.id)) accounts.set(chip.id, chip);
  }
  return [...accounts.values()];
}

export function terminalsForAccount(profiles, profileId, accountId) {
  if (!profileId || !accountId) return [];
  return (profiles ?? []).filter(profile => profile.profileId === profileId)
    .flatMap(profile => profile.sessions ?? [])
    .filter(session => session.profileId === profileId && session.kind === CLAUDE_SESSION
      && session.claudeAccountId === accountId && activeStatuses.has(session.status));
}
