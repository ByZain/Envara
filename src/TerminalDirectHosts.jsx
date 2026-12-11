import React, { useEffect, useState } from "react";
import { ArrowsSplit, Plus, Trash, WarningCircle } from "@phosphor-icons/react";
import { useI18n } from "./i18n.jsx";
import { api } from "./client.js";
import { Button, IconButton } from "./workspace-ui.jsx";
import { MAX_TERMINAL_DIRECT_HOSTS, normalizeTerminalDirectHost } from "../shared/terminal-direct-hosts.mjs";

const kindOf = host => host.includes("/") ? "IP 段" : /^[\d.]+$/.test(host) || host.includes(":") ? "IP" : "域名";

/** One application-wide list of hosts and ranges that every environment's
 * terminals (including SSH) reach through the host network. The main process
 * validates again and enforces the list in each terminal's proxy bridge. */
export function DirectHostsWorkspace({ onError, onSaved }) {
  const { t } = useI18n();
  const [hosts, setHosts] = useState(null);
  const [draft, setDraft] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);

  useEffect(() => {
    let live = true;
    if (!api.isDesktop) { setHosts([]); return undefined; }
    api.call("directHostsSnapshot")
      .then(result => { if (live) setHosts(result?.directHosts ?? []); })
      .catch(failure => { if (live) { setHosts([]); onError?.(failure.message || "直连规则读取失败。"); } });
    return () => { live = false; };
  }, [onError]);

  const save = async next => {
    if (!api.isDesktop) { setHosts(next); return true; }
    setSaving(true);
    try {
      const result = await api.call("setDirectHosts", { hosts: next });
      setHosts(result?.directHosts ?? next);
      onSaved?.();
      return true;
    } catch (failure) {
      setError(failure.message || "直连规则未保存，请重试。");
      return false;
    } finally { setSaving(false); }
  };

  const add = async () => {
    const values = draft.split(/[\s,，;；]+/).filter(Boolean);
    if (!values.length || !hosts) return;
    const next = [...hosts];
    try {
      for (const value of values) {
        const host = normalizeTerminalDirectHost(value);
        if (!next.includes(host)) next.push(host);
      }
      if (next.length > MAX_TERMINAL_DIRECT_HOSTS) throw new Error(`最多可设置 ${MAX_TERMINAL_DIRECT_HOSTS} 条直连规则。`);
    } catch (failure) {
      setError(failure.message);
      return;
    }
    if (next.length === hosts.length) { setDraft(""); setError(""); return; }
    if (await save(next)) { setDraft(""); setError(""); }
  };

  return <div className="page-content direct-hosts-page">
    <div className="direct-hosts-notice"><WarningCircle size={18} /><p>{t("列表中的地址对所有环境的终端（包括 SSH）都从本机网络直接连接，不经过环境的代理，对方会看到本机的真实 IP。适合 ZeroTier、VPN 或局域网里的内网机器。直连失败时不会改走代理。")}</p></div>
    <section className="settings-card direct-hosts-card" aria-labelledby="direct-hosts-heading">
      <div className="direct-hosts-head">
        <h2 id="direct-hosts-heading">{t("规则")}</h2>
        <span className="direct-hosts-count">{hosts ? `${hosts.length} / ${MAX_TERMINAL_DIRECT_HOSTS}` : ""}</span>
      </div>
      <div className="field">
        <label className="field-label" htmlFor="direct-host-input">{t("添加直连规则")}</label>
        <div className="direct-hosts-entry">
          <input id="direct-host-input" value={draft} spellCheck={false} autoCapitalize="off" autoComplete="off"
            placeholder="git.example.com · 10.0.0.0/8" aria-invalid={error ? "true" : undefined}
            aria-describedby="direct-host-hint" disabled={!hosts || saving}
            onChange={event => { setDraft(event.target.value); if (error) setError(""); }}
            onKeyDown={event => { if (event.key === "Enter") { event.preventDefault(); void add(); } }} />
          <Button icon={Plus} onClick={() => void add()} disabled={!draft.trim() || !hosts || saving}>{t("添加")}</Button>
        </div>
        {error ? <span className="field-error" role="alert">{t(error)}</span>
          : <p className="field-hint" id="direct-host-hint">{t("填写完整域名、IP 或 CIDR 网段，可一次粘贴多条。域名只匹配本身，不含子域名；网段只匹配直接用 IP 访问的连接。")}</p>}
      </div>
      {hosts === null ? <p className="direct-hosts-empty">{t("正在读取…")}</p>
        : hosts.length ? <ul className="direct-hosts-list" aria-label={t("直连规则")}>
          {hosts.map(host => <li key={host}>
            <code>{host}</code>
            <span className="direct-hosts-kind">{t(kindOf(host))}</span>
            <IconButton icon={Trash} label={t("移除 {host}", { host })} disabled={saving} onClick={() => void save(hosts.filter(item => item !== host))} />
          </li>)}
        </ul>
        : <div className="direct-hosts-empty"><ArrowsSplit size={22} /><span>{t("尚未设置直连规则，所有终端流量都经过各自环境的代理。")}</span></div>}
      <p className="field-hint">{t("修改后立即对正在运行的终端生效；被移除地址上的现有连接会断开。浏览器和附加软件不受影响。")}</p>
    </section>
  </div>;
}
