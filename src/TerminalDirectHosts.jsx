import React, { useState } from "react";
import { Plus, Trash, WarningCircle } from "@phosphor-icons/react";
import { useI18n } from "./i18n.jsx";
import { Button, IconButton } from "./workspace-ui.jsx";
import { MAX_TERMINAL_DIRECT_HOSTS, normalizeTerminalDirectHost } from "../shared/terminal-direct-hosts.mjs";

const kindOf = host => host.includes("/") ? "IP 段" : /^[\d.]+$/.test(host) || host.includes(":") ? "IP" : "域名";

/** Exact hosts and ranges a terminal reaches through the host network. The
 * main process validates again and enforces the list in its proxy bridge. */
export function TerminalDirectHostsForm({ hosts: initial = [], saving = false, onSave, onClose }) {
  const { t } = useI18n();
  const [hosts, setHosts] = useState(() => [...initial]);
  const [draft, setDraft] = useState("");
  const [error, setError] = useState("");
  const changed = hosts.length !== initial.length || hosts.some((host, index) => host !== initial[index]);

  const add = () => {
    const values = draft.split(/[\s,，;；]+/).filter(Boolean);
    if (!values.length) return;
    const next = [...hosts];
    try {
      for (const value of values) {
        const host = normalizeTerminalDirectHost(value);
        if (!next.includes(host)) next.push(host);
      }
      if (next.length > MAX_TERMINAL_DIRECT_HOSTS) throw new Error("最多可设置 32 条直连规则。");
    } catch (failure) {
      setError(failure.message);
      return;
    }
    setHosts(next); setDraft(""); setError("");
  };

  return <>
    <div className="modal-body direct-hosts">
      <div className="direct-hosts-notice"><WarningCircle size={18} /><p>{t("列表中的地址从本机网络直接连接，不经过此环境的代理，对方会看到你的真实 IP。直连失败时不会改走代理。")}</p></div>
      <div className="field">
        <label className="field-label" htmlFor="direct-host-input">{t("添加直连规则")}</label>
        <div className="direct-hosts-entry">
          <input id="direct-host-input" value={draft} spellCheck={false} autoCapitalize="off" autoComplete="off"
            placeholder="api.example.com · 10.0.0.0/8" aria-invalid={error ? "true" : undefined}
            aria-describedby="direct-host-hint"
            onChange={event => { setDraft(event.target.value); if (error) setError(""); }}
            onKeyDown={event => { if (event.key === "Enter") { event.preventDefault(); add(); } }} />
          <Button icon={Plus} onClick={add} disabled={!draft.trim() || saving}>{t("添加")}</Button>
        </div>
        {error ? <span className="field-error" role="alert">{t(error)}</span>
          : <p className="field-hint" id="direct-host-hint">{t("填写完整域名、IP 或 CIDR 网段。域名只匹配本身，不含子域名；网段只匹配直接用 IP 访问的连接。")}</p>}
      </div>
      {hosts.length ? <ul className="direct-hosts-list" aria-label={t("直连规则")}>
        {hosts.map(host => <li key={host}>
          <code>{host}</code>
          <span className="direct-hosts-kind">{t(kindOf(host))}</span>
          <IconButton icon={Trash} label={t("移除 {host}", { host })} disabled={saving} onClick={() => setHosts(current => current.filter(item => item !== host))} />
        </li>)}
      </ul> : <p className="direct-hosts-empty">{t("尚未设置直连规则，终端流量全部经过此环境的代理。")}</p>}
      <p className="field-hint">{t("保存后立即对此环境正在运行的终端生效。")}</p>
    </div>
    <div className="modal-footer">
      <Button onClick={onClose}>{t("取消")}</Button>
      <Button className="primary" disabled={!changed || saving} onClick={() => onSave(hosts)}>{saving ? t("保存中…") : t("保存")}</Button>
    </div>
  </>;
}
