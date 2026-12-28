import React, { useEffect, useMemo, useState } from "react";
import { ArrowsClockwise, ArrowsSplit, GlobeHemisphereEast, MagnifyingGlass, Plus, Trash } from "@phosphor-icons/react";
import { useI18n } from "./i18n.jsx";
import { api } from "./client.js";
import { Button, IconButton, Notice } from "./workspace-ui.jsx";
import { MAX_TERMINAL_DIRECT_HOSTS, normalizeTerminalDirectHost } from "../shared/terminal-direct-hosts.mjs";

const kindOf = host => host.includes("/") ? "IP 段" : /^[\d.]+$/.test(host) || host.includes(":") ? "IP" : "域名";

const reasonLabel = result => {
  if (!result) return "";
  switch (result.reason) {
    case "loopback": return "本机回环地址（始终直连本机）";
    case "custom-whitelist": return `命中自定义直连白名单（${result.matchedRule}）`;
    case "china-domain": return `命中中国大陆域名库（*.${result.matchedRule}）`;
    case "china-ipv4": return "命中中国大陆 IPv4 网段库";
    case "profile-no-proxy": return result.matchedRule || "所选环境未配置代理节点，将直连本机";
    default: return "未命中直连规则，默认走环境代理节点";
  }
};

function formatUpdatedAt(iso) {
  if (!iso) return "使用内置基线";
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return "使用内置基线";
  const pad = value => String(value).padStart(2, "0");
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`;
}

function formatCount(value, emptyLabel = "待同步") {
  if (!Number.isFinite(value) || value <= 0) return emptyLabel;
  return `${value.toLocaleString("zh-CN")} 条`;
}

function SwitchControl({ id, checked, disabled, label, onChange }) {
  return <button
    id={id}
    type="button"
    role="switch"
    aria-checked={checked}
    aria-label={label}
    disabled={disabled}
    className={`china-switch${checked ? " is-on" : ""}`}
    onClick={() => onChange(!checked)}
  ><span className="china-switch-thumb" /></button>;
}

/** One application-wide direct-connection policy: China mainland split routing
 * (auto-updated daily from public IP/domain repos) plus explicit custom hosts
 * and CIDR ranges. Everything else routes through the environment's proxy. */
export function DirectHostsWorkspace({ profiles = [], proxies = [], onError, onSaved }) {
  const { t } = useI18n();
  const [hosts, setHosts] = useState(null);
  const [china, setChina] = useState(null);
  const [draft, setDraft] = useState("");
  const [error, setError] = useState("");
  const [saving, setSaving] = useState(false);
  const [chinaBusy, setChinaBusy] = useState(false);

  const proxyById = useMemo(() => new Map(proxies.map(item => [item.id, item])), [proxies]);
  const defaultProfileId = useMemo(() => (profiles.find(p => p.proxyId) ?? profiles[0])?.id ?? "", [profiles]);
  const [testTarget, setTestTarget] = useState("");
  const [testProfileId, setTestProfileId] = useState("");
  const [testBusy, setTestBusy] = useState(false);
  const [testError, setTestError] = useState("");
  const [testResult, setTestResult] = useState(null);

  useEffect(() => {
    if (!testProfileId && defaultProfileId) setTestProfileId(defaultProfileId);
    else if (testProfileId && profiles.length && !profiles.some(p => p.id === testProfileId)) setTestProfileId(defaultProfileId);
  }, [defaultProfileId, profiles, testProfileId]);

  useEffect(() => {
    let live = true;
    if (!api.isDesktop) {
      setHosts([]);
      setChina({
        enabled: true,
        autoUpdateDaily: true,
        attachedAppStrictProxy: false,
        updating: false,
        lastUpdatedAt: null,
        lastError: null,
        ipv4Count: 0,
        domainCount: 58,
        sources: { ipv4: "内置基线", domains: "内置基线" },
      });
      return undefined;
    }
    const load = () => api.call("directHostsSnapshot")
      .then(result => {
        if (!live) return;
        setHosts(result?.directHosts ?? []);
        if (result?.chinaDirect) setChina(result.chinaDirect);
      })
      .catch(failure => {
        if (live) {
          setHosts([]);
          onError?.(failure.message || "直连规则读取失败。");
        }
      });
    void load();
    return () => { live = false; };
  }, [onError]);

  const isChinaDbUpdating = china?.updating === true;
  useEffect(() => {
    if (!api.isDesktop || !isChinaDbUpdating) return undefined;
    let live = true;
    const timer = setInterval(() => {
      if (!live) return;
      api.call("directHostsSnapshot").then(result => {
        if (!live) return;
        if (result?.chinaDirect) setChina(result.chinaDirect);
      }).catch(() => {});
    }, 5000);
    return () => { live = false; clearInterval(timer); };
  }, [isChinaDbUpdating]);

  const save = async next => {
    if (!api.isDesktop) { setHosts(next); return true; }
    setSaving(true);
    try {
      const result = await api.call("setDirectHosts", { hosts: next });
      setHosts(result?.directHosts ?? next);
      if (result?.chinaDirect) setChina(result.chinaDirect);
      onSaved?.();
      return true;
    } catch (failure) {
      setError(failure.message || "直连规则未保存，请重试。");
      return false;
    } finally { setSaving(false); }
  };

  const updateChinaOptions = async patch => {
    if (!api.isDesktop) {
      setChina(prev => prev ? { ...prev, ...patch } : prev);
      return;
    }
    setChinaBusy(true);
    try {
      const result = await api.call("setChinaDirectRules", patch);
      if (result?.chinaDirect) setChina(result.chinaDirect);
      onSaved?.();
    } catch (failure) {
      onError?.(failure.message || "中国大陆分流设置保存失败。");
    } finally { setChinaBusy(false); }
  };

  const refreshChinaDb = async () => {
    if (!api.isDesktop) return;
    setChinaBusy(true);
    setChina(prev => prev ? { ...prev, updating: true, lastError: null } : prev);
    try {
      const result = await api.call("refreshChinaDirectRules");
      if (result?.chinaDirect) setChina(result.chinaDirect);
      if (!result?.chinaDirect?.lastError) onSaved?.();
    } catch (failure) {
      onError?.(failure.message || "中国大陆地址库更新失败。");
    } finally { setChinaBusy(false); }
  };

  const runRuleTest = async () => {
    const trimmed = testTarget.trim();
    if (!trimmed) { setTestError("请输入要验证的域名或 IP 地址。"); return; }
    if (!api.isDesktop) {
      setTestError("");
      setTestResult({
        host: trimmed,
        action: "proxy",
        reason: "default-proxy",
        matchedRule: null,
        egress: { kind: "proxy", ip: "203.0.113.10", location: "预览模式示例出口", measured: true },
      });
      return;
    }
    setTestBusy(true);
    setTestError("");
    try {
      const result = await api.call("testDirectRule", {
        target: trimmed,
        profileId: testProfileId || undefined,
      });
      setTestResult(result);
    } catch (failure) {
      setTestResult(null);
      setTestError(failure.message || "规则验证失败，请检查输入格式。");
    } finally {
      setTestBusy(false);
    }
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

  const chinaUpdating = Boolean(china?.updating || chinaBusy);
  const sourceSummary = china?.sources
    ? (china.sources.ipv4 === china.sources.domains ? china.sources.ipv4 : `${china.sources.ipv4} / ${china.sources.domains}`)
    : "内置基线";

  return <div className="page-content direct-hosts-page">
    <Notice tone="info" title="分流与直连说明">
      {t("大陆地址库对浏览器、终端、Claude Code、SSH 与附加软件生效；自定义白名单对终端、Claude Code、SSH 与附加软件生效，不适用于浏览器。命中后通过本机网络直连（对方可见本机真实 IP）；其余公网流量默认走环境指定的代理节点，直连失败不回退。")}
    </Notice>

    {china && <section className="settings-card direct-hosts-card china-direct-card" aria-labelledby="china-direct-heading">
      <div className="china-direct-header">
        <div className="china-direct-title-group">
          <div className="china-direct-title-row">
            <GlobeHemisphereEast size={19} className="china-direct-icon" />
            <h2 id="china-direct-heading">{t("中国大陆分流策略")}</h2>
            <span className={`china-direct-badge${china.enabled ? " is-active" : ""}`}>
              {t(china.enabled ? "已启用 · 其余默认走代理" : "已关闭 · 仅白名单直连")}
            </span>
          </div>
          <p className="china-direct-subtitle">{t("自动从公开 GitHub / jsDelivr 仓库拉取中国大陆 IPv4 网段与域名列表，命中即本机直连，海外及未命中地址全部强制走境舱节点。")}</p>
        </div>
        <Button
          className="secondary china-refresh-button"
          icon={ArrowsClockwise}
          disabled={chinaUpdating}
          onClick={() => void refreshChinaDb()}
        >{china.updating ? t("正在更新…") : t("立即更新数据库")}</Button>
      </div>

      <div className="china-direct-controls">
        <div className="china-direct-row">
          <label htmlFor="china-direct-enabled" className="china-direct-row-text">
            <strong>{t("中国大陆 IP 与域名直连")}</strong>
            <span>{t("启用后，浏览器、终端、Claude Code、SSH 与附加软件访问国内站点与镜像源直接走本机出口，海外服务（如 Claude、GitHub 等）走环境出口。")}</span>
          </label>
          <SwitchControl
            id="china-direct-enabled"
            checked={china.enabled}
            disabled={chinaBusy}
            label={t("中国大陆 IP 与域名直连")}
            onChange={enabled => void updateChinaOptions({ enabled })}
          />
        </div>
        <div className="china-direct-row">
          <label htmlFor="china-direct-autoupdate" className="china-direct-row-text">
            <strong>{t("每天启动自动更新地址库")}</strong>
            <span>{t("距上次同步超过 24 小时后，在应用启动及运行期间自动刷新中国大陆 IP 与域名数据库。")}</span>
          </label>
          <SwitchControl
            id="china-direct-autoupdate"
            checked={china.autoUpdateDaily}
            disabled={chinaBusy}
            label={t("每天启动自动更新地址库")}
            onChange={autoUpdateDaily => void updateChinaOptions({ autoUpdateDaily })}
          />
        </div>
        <div className="china-direct-row">
          <label htmlFor="china-attached-strict-proxy" className="china-direct-row-text">
            <strong>{t("附加软件严格走环境出口")}</strong>
            <span>{t("开启后，附加软件（如 Claude Desktop）忽略大陆直连与白名单，100% 公网流量强制走环境出口，防止国内接口获取本机真实 IP。")}</span>
          </label>
          <SwitchControl
            id="china-attached-strict-proxy"
            checked={Boolean(china.attachedAppStrictProxy)}
            disabled={chinaBusy}
            label={t("附加软件严格走环境出口")}
            onChange={attachedAppStrictProxy => void updateChinaOptions({ attachedAppStrictProxy })}
          />
        </div>
      </div>

      <dl className="china-direct-stats">
        <div>
          <dt>{t("IPv4 网段库")}</dt>
          <dd>{formatCount(china.ipv4Count, "待首次同步")}</dd>
        </div>
        <div>
          <dt>{t("大陆域名库")}</dt>
          <dd>{formatCount(china.domainCount)}</dd>
        </div>
        <div>
          <dt>{t("上次更新时间")}</dt>
          <dd>{formatUpdatedAt(china.lastUpdatedAt)}</dd>
        </div>
        <div>
          <dt>{t("数据来源")}</dt>
          <dd title={sourceSummary}>{sourceSummary}</dd>
        </div>
      </dl>

      {china.lastError && <Notice tone="danger" compact className="china-direct-error">{t("最近更新提示：")}{china.lastError}</Notice>}
    </section>}

    <section className="settings-card direct-hosts-card rule-verify-card" aria-labelledby="rule-verify-heading">
      <div className="direct-hosts-head">
        <div>
          <h2 id="rule-verify-heading">{t("分流规则验证")}</h2>
          <p className="rule-verify-subtitle">{t("输入任意域名、IP 或网址，按当前中国大陆规则库与自定义白名单实时判定在境舱内走「本机出口」还是「环境出口」。")}</p>
        </div>
      </div>
      <div className="rule-verify-bar">
        <input
          id="rule-verify-input"
          className="rule-verify-input"
          value={testTarget}
          spellCheck={false}
          autoCapitalize="off"
          autoComplete="off"
          placeholder="claude.ai · www.baidu.com · 114.114.114.114"
          disabled={testBusy}
          aria-label={t("要验证的域名或 IP")}
          onChange={event => { setTestTarget(event.target.value); if (testError) setTestError(""); }}
          onKeyDown={event => { if (event.key === "Enter") { event.preventDefault(); void runRuleTest(); } }}
        />
        {profiles.length > 0 && (
          <select
            className="rule-verify-profile"
            value={testProfileId}
            disabled={testBusy}
            aria-label={t("选择验证环境")}
            onChange={event => setTestProfileId(event.target.value)}
          >
            {profiles.map(item => {
              const px = item.proxyId ? proxyById.get(item.proxyId) : null;
              return <option key={item.id} value={item.id}>
                {item.name}{px ? ` · ${px.name}` : ` · ${t("本机出口")}`}
              </option>;
            })}
          </select>
        )}
        <Button className="primary" icon={MagnifyingGlass} disabled={!testTarget.trim() || testBusy} onClick={() => void runRuleTest()}>
          {testBusy ? t("正在验证…") : t("验证规则")}
        </Button>
      </div>
      {testError && <Notice tone="danger" compact>{testError}</Notice>}
      {testResult && (
        <div className="rule-verify-result" role="status">
          <div className="rule-verify-result-top">
            <code className="rule-verify-host">{testResult.host}</code>
            <span className={`rule-verify-pill ${testResult.action === "direct" ? "is-direct" : "is-proxy"}`}>
              {t(testResult.action === "direct" ? "走本机出口" : "走环境出口")}
            </span>
          </div>
          <dl className="rule-verify-grid">
            <div className="rule-verify-egress">
              <dt>{t(testResult.action === "direct" ? "本机出口（参考 IP）" : "环境出口（节点参考 IP）")}</dt>
              <dd>
                <strong className="rule-verify-ip">
                  {testResult.egress?.ip || t("暂未测得参考 IP")}
                </strong>
                {testResult.egress?.location && <span className="rule-verify-meta">{testResult.egress.location}</span>}
                {testResult.action === "proxy" && (
                  <span className="rule-verify-meta">{t("此为环境节点已测出口 IP；若上游代理服务端另有二次分流，实际出站以服务端规则为准。")}</span>
                )}
              </dd>
            </div>
            <div>
              <dt>{t("命中规则")}</dt>
              <dd>{t(reasonLabel(testResult))}</dd>
            </div>
            <div>
              <dt>{t("境舱分流去向")}</dt>
              <dd>
                {testResult.action === "direct"
                  ? t(testResult.egress?.kind === "loopback" ? "本机出口 · 本机回环" : testResult.egress?.kind === "lan" ? "本机出口 · 局域网网卡" : `本机出口 · 直连网络${testResult.egress?.source ? `（${testResult.egress.source}）` : ""}`)
                  : `${t("环境出口")} · ${testResult.profileName || ""}${testResult.proxyName ? `（${testResult.proxyName}）` : ""}`}
              </dd>
            </div>
          </dl>
          {testResult.action === "proxy" && testResult.resolvedIp && (testResult.resolvedIpMatchesChina || testResult.resolvedIpCustomRule) && (
            <p className="rule-verify-dns-note">
              {t("补充说明：本机 DNS 将该域名解析到")} <code>{testResult.resolvedIp}</code>
              {testResult.resolvedIpCustomRule
                ? t("（命中自定义白名单 {rule}）", { rule: testResult.resolvedIpCustomRule })
                : t("（属于中国大陆 IPv4 网段）")}
              {t("。浏览器、终端（含 Claude Code、SSH）与附加软件均优先按域名/SNI 判定，不会被本机 DNS 污染误判直连（仅当无域名/SNI 的纯 IP 连接且未开启严格全量代理时，才会按目标 IP 判定）。")}
            </p>
          )}
        </div>
      )}
    </section>

    <div className="direct-hosts-layout">
      <section className="settings-card direct-hosts-card direct-hosts-list-card" aria-labelledby="direct-hosts-heading">
        <div className="direct-hosts-head">
          <h2 id="direct-hosts-heading">{t("自定义直连白名单")}</h2>
          <span className="direct-hosts-count">{hosts ? `${hosts.length} / ${MAX_TERMINAL_DIRECT_HOSTS}` : ""}</span>
        </div>
        {hosts === null ? <p className="direct-hosts-empty">{t("正在读取…")}</p>
          : hosts.length ? <ul className="direct-hosts-list" aria-label={t("直连规则")}>
            {hosts.map(host => <li key={host}>
              <code>{host}</code>
              <span className="direct-hosts-kind">{t(kindOf(host))}</span>
              <IconButton icon={Trash} label={t("移除 {host}", { host })} disabled={saving} onClick={() => void save(hosts.filter(item => item !== host))} />
            </li>)}
          </ul>
          : <div className="direct-hosts-empty"><ArrowsSplit size={22} /><span>{t("尚未添加自定义白名单。未命中中国大陆规则的地址默认全部走环境代理节点。")}</span></div>}
      </section>
      <section className="settings-card direct-hosts-card direct-hosts-editor-card" aria-labelledby="direct-hosts-add-heading">
        <div className="direct-hosts-head">
          <h2 id="direct-hosts-add-heading">{t("添加白名单规则")}</h2>
        </div>
        <div className="field">
          <label className="field-label" htmlFor="direct-host-input">{t("域名、IP 或 CIDR 网段")}</label>
          <div className="direct-hosts-entry">
            <input id="direct-host-input" value={draft} spellCheck={false} autoCapitalize="off" autoComplete="off"
              placeholder="git.example.com · 10.0.0.0/8" aria-invalid={error ? "true" : undefined}
              aria-describedby="direct-host-hint" disabled={!hosts || saving}
              onChange={event => { setDraft(event.target.value); if (error) setError(""); }}
              onKeyDown={event => { if (event.key === "Enter") { event.preventDefault(); void add(); } }} />
            <Button className="primary" icon={Plus} onClick={() => void add()} disabled={!draft.trim() || !hosts || saving}>{t("添加")}</Button>
          </div>
          {error ? <span className="field-error" role="alert">{t(error)}</span>
            : <p className="field-hint" id="direct-host-hint">{t("支持一次粘贴多条（用空格、逗号或换行分隔）。适合内网机器、ZeroTier、局域网或需额外放行的域名。")}</p>}
        </div>
        <dl className="direct-hosts-scope">
          <div><dt>{t("生效范围")}</dt><dd>{t("大陆地址库：浏览器、终端、Claude Code、SSH、附加软件（macOS / Windows）；自定义白名单：终端、Claude Code、SSH、附加软件")}</dd></div>
          <div><dt>{t("不影响")}</dt><dd>{t("自定义白名单不影响浏览器；两套规则都不影响代理出口检测")}</dd></div>
          <div><dt>{t("生效方式")}</dt><dd>{t("保存或更新后立即热生效，无需重启终端或软件")}</dd></div>
        </dl>
      </section>
    </div>
  </div>;
}
