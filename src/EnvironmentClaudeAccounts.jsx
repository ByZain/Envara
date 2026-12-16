import React, { useEffect, useRef, useState } from 'react';
import { Plus, PencilSimple, Trash } from '@phosphor-icons/react';
import { api } from './client.js';
import { claudeAccountLabel } from './claude-account-choice.mjs';
import { accountTone } from './terminal-account-context.mjs';
import './account-tones.css';
import './environment-accounts.css';

/* The environment's Claude accounts. Every account shares this environment's
 * network, location and terminal home; only its sign-in data is separate.
 * Names only: authentication state is never read or inferred. */
export function EnvironmentClaudeAccounts({ profile, t }) {
  const id = profile?.id ?? null;
  const routed = Boolean(profile?.proxyId);
  const [state, setState] = useState({ id: null, status: 'idle', items: [], error: '' });
  const [reload, setReload] = useState(0);
  const [draft, setDraft] = useState(null); // { name } while adding
  const [editor, setEditor] = useState(null); // { id, name, confirmDelete }
  const [pending, setPending] = useState('');
  const [error, setError] = useState('');
  const mounted = useRef(true);
  useEffect(() => () => { mounted.current = false; }, []);
  useEffect(() => { setDraft(null); setEditor(null); setError(''); }, [id]);
  useEffect(() => {
    if (!id || !routed || !api.isDesktop) { setState({ id, status: 'idle', items: [], error: '' }); return; }
    let current = true;
    setState(value => ({ id, status: 'loading', items: value.id === id ? value.items : [], error: '' }));
    api.call('listClaudeAccounts', { id }).then(result => {
      if (!current) return;
      if (!Array.isArray(result?.accounts)) throw new Error('无法读取 Claude 账号，请重试。');
      setState({ id, status: 'ready', items: result.accounts, error: '' });
    }).catch(failure => { if (current) setState({ id, status: 'error', items: [], error: failure.message || '无法读取 Claude 账号，请重试。' }); });
    return () => { current = false; };
  }, [id, routed, reload]);

  const run = async (key, call) => {
    if (pending) return;
    setPending(key); setError('');
    try { await call(); if (mounted.current) setReload(value => value + 1); }
    catch (failure) { if (mounted.current) setError(failure.message || '操作未完成，请重试。'); }
    finally { if (mounted.current) setPending(''); }
  };
  const create = () => run('create', async () => {
    const result = await api.call('createClaudeAccount', { id, name: draft.name.trim() });
    if (!result?.account?.id) throw new Error('无法创建账号档案，请重试。');
    if (mounted.current) setDraft(null);
  });
  const rename = () => run('rename', async () => {
    const result = await api.call('renameClaudeAccount', { id, accountId: editor.id, name: editor.name.trim() });
    if (result?.account?.id !== editor.id) throw new Error('无法重命名账号档案，请重试。');
    if (mounted.current) setEditor(null);
  });
  const remove = () => run('delete', async () => {
    const result = await api.call('deleteClaudeAccount', { id, accountId: editor.id, confirmed: true });
    if (result?.deleted !== true) throw new Error('无法删除账号档案，请重试。');
    if (mounted.current) {
      setEditor(null);
      if (result.cleanupPending) setError('档案已移除，剩余资料尚未清理完成。请稍后再试一次删除。');
    }
  });

  if (!id) return null;
  const heading = <div className="environment-accounts-head"><span>{t('Claude 账号')}</span>
    {routed && api.isDesktop && state.status === 'ready' && !draft && <button type="button" className="environment-accounts-add" disabled={!!pending || !!editor} onClick={() => { setDraft({ name: '' }); setError(''); }}><Plus size={13} />{t('新建账号档案')}</button>}</div>;
  if (!routed) return <section className="environment-accounts">{heading}<p className="environment-accounts-note">{t('本机网络的环境不含 Claude。为环境选择代理网络出口后，可以在这里添加多个账号。')}</p></section>;
  if (!api.isDesktop) return <section className="environment-accounts">{heading}<p className="environment-accounts-note">{t('账号档案需要桌面应用。')}</p></section>;
  const busy = Boolean(pending);
  return <section className="environment-accounts" aria-label={t('Claude 账号')}>
    {heading}
    <p className="environment-accounts-note">{t('同一环境的账号共用网络出口、定位和终端主目录，只有登录信息分开。新建终端时选择账号。')}</p>
    {state.status === 'loading' && !state.items.length && <p className="environment-accounts-note" role="status">{t('正在读取…')}</p>}
    {state.status === 'error' && <div className="environment-accounts-error" role="status"><span>{t(state.error)}</span><button type="button" onClick={() => setReload(value => value + 1)}>{t('重试')}</button></div>}
    {state.items.length > 0 && <ul className="environment-accounts-list">{state.items.map(account => {
      const label = claudeAccountLabel(account, t);
      const editing = editor?.id === account.id;
      return <li key={account.id} className={editing ? 'is-editing' : ''}>
        {editing && editor.confirmDelete ? <div className="environment-accounts-confirm">
          <strong>{t('删除「{name}」？', { name: label })}</strong>
          <p>{t('这会删除此档案的登录信息、Claude 配置与会话历史。其他档案和共享终端配置会保留。')}</p>
          <div className="environment-accounts-actions"><button type="button" disabled={busy} onClick={() => setEditor(null)}>{t('取消')}</button><button type="button" className="is-danger" disabled={busy} onClick={() => void remove()}>{t(pending === 'delete' ? '删除中…' : '确认删除')}</button></div>
        </div> : editing ? <form className="environment-accounts-rename" onSubmit={event => { event.preventDefault(); if (editor.name.trim() && editor.name.trim() !== account.name) void rename(); }}>
          <span className="terminal-account-swatch" data-tone={accountTone(account.id)} />
          <input aria-label={t('账号档案名称')} maxLength={80} autoFocus value={editor.name} disabled={busy} onChange={event => setEditor(value => ({ ...value, name: event.target.value }))} onKeyDown={event => { if (event.key === 'Escape') setEditor(null); }} />
          <div className="environment-accounts-actions"><button type="button" disabled={busy} onClick={() => setEditor(null)}>{t('取消')}</button><button type="submit" disabled={busy || !editor.name.trim() || editor.name.trim() === account.name}>{t(pending === 'rename' ? '保存中…' : '保存')}</button></div>
        </form> : <>
          <span className="terminal-account-swatch" data-tone={accountTone(account.id)} />
          <span className="environment-accounts-name" title={label}>{label}</span>
          {account.inUse && <span className="environment-accounts-live">{t('终端使用中')}</span>}
          <span className="environment-accounts-row-actions">
            <button type="button" className="environment-accounts-icon" disabled={busy || !!editor || !!draft || account.inUse} title={t(account.inUse ? '先关闭使用此账号的终端，再重命名' : '重命名')} aria-label={t('重命名「{name}」', { name: label })} onClick={() => setEditor({ id: account.id, name: account.name, confirmDelete: false })}><PencilSimple size={14} /></button>
            {!account.default && <button type="button" className="environment-accounts-icon" disabled={busy || !!editor || !!draft || account.inUse} title={t(account.inUse ? '先关闭使用此账号的终端，再删除' : '删除')} aria-label={t('删除「{name}」', { name: label })} onClick={() => setEditor({ id: account.id, name: account.name, confirmDelete: true })}><Trash size={14} /></button>}
          </span>
        </>}
      </li>;
    })}</ul>}
    {draft && <form className="environment-accounts-rename environment-accounts-new" onSubmit={event => { event.preventDefault(); if (draft.name.trim()) void create(); }}>
      <input aria-label={t('新账号档案名称')} maxLength={80} autoFocus placeholder={t('例如：小号')} value={draft.name} disabled={busy} onChange={event => setDraft({ name: event.target.value })} onKeyDown={event => { if (event.key === 'Escape') setDraft(null); }} />
      <div className="environment-accounts-actions"><button type="button" disabled={busy} onClick={() => setDraft(null)}>{t('取消')}</button><button type="submit" disabled={busy || !draft.name.trim()}>{t(pending === 'create' ? '创建中…' : '创建')}</button></div>
    </form>}
    {error && <div className="environment-accounts-error" role="status"><span>{t(error)}</span></div>}
  </section>;
}
