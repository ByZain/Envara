const phases = new Set(['idle', 'verifying', 'authorizing', 'preparing', 'staged', 'resuming', 'running', 'stopping', 'cleaned', 'failed', 'cleanup-required']);
const canonicalRunId = value => typeof value === 'string' && /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value);
const token = value => typeof value === 'string' && /^[A-Za-z][A-Za-z0-9_.-]{0,95}$/.test(value) ? value : null;

const failureStages = new Set([...phases, 'prepare', 'register', 'inspect', 'lock', 'baseline', 'registry-lock', 'root-hook', 'group', 'group-allocation', 'context', 'sealed-context', 'pf-reference', 'transport', 'cold-stage', 'resume', 'cleanup']);
const nativeStages = new Set(['register', 'preflight', 'gui-session', 'route-read', 'transport-start', 'front-listen', 'front-spawn', 'front-handshake', 'factory-open', 'deny-commit', 'transport-ack', 'front-commit', 'front-admission', 'ticket-prepare', 'relay-fork', 'guardian']);
const registerReasons = new Set(['INVALID_NATIVE_APP_REQUEST', 'FIXED_ROOT_NATIVE_ENTRY_REQUIRED', 'APP_REGISTRY_UNAVAILABLE', 'NATIVE_APP_OPERATION_REFUSED']);
const operationReasons = new Set(['NATIVE_OPERATION_REFUSED', 'NATIVE_CONTEXT_LOAD_REFUSED', 'NATIVE_CONTROLLER_BINDING_REFUSED', 'NATIVE_ORIGINAL_SOCKET_REFUSED', 'NATIVE_LISTENER_CREDENTIAL_REFUSED', 'NATIVE_PIPE_BINDING_REFUSED', 'NATIVE_GUI_SESSION_REFUSED', 'NATIVE_APP_IDENTITY_REFUSED', 'NATIVE_HOOK_LEASE_REFUSED', 'NATIVE_PF_OPEN_REFUSED', 'NATIVE_PF_GUARD_REFUSED', 'NATIVE_FILTER_READBACK_REFUSED', 'NATIVE_FILTER_TRANSACTION_REFUSED', 'NATIVE_JOURNAL_REFUSED', 'NATIVE_TICKET_BINDING_REFUSED', 'NATIVE_TICKET_FILTER_REFUSED', 'NATIVE_SCOPE_CHECK_REFUSED', 'NATIVE_GUARD_DESCRIPTOR_REFUSED', 'NATIVE_LEASE_EXPIRED_REFUSED', 'NATIVE_NOTION_DATA_PREPARE_REFUSED', 'NATIVE_NOTION_STAGE_REFUSED', 'NATIVE_APP_KEYCHAIN_PREPARATION_REFUSED', 'NATIVE_NOTION_SUPPORTED_ARGUMENT_REFUSED', 'NATIVE_NOTION_SUPPORTED_PLIST_REFUSED', 'NATIVE_NOTION_SUPPORTED_VERSION_REFUSED', 'NATIVE_NOTION_SUPPORTED_SIGNATURE_REFUSED', 'NATIVE_NOTION_PLAN_ARGUMENT_REFUSED', 'NATIVE_NOTION_PLAN_REGISTRY_REFUSED', 'NATIVE_NOTION_PLAN_CONTEXT_REFUSED', 'NATIVE_NOTION_PLAN_REQUEST_REFUSED', 'NATIVE_NOTION_PLAN_SEALED_REFUSED', 'NATIVE_NOTION_PLAN_SUPPORTED_REFUSED', 'NATIVE_NOTION_PLAN_DIGEST_REFUSED', 'NATIVE_NOTION_PLAN_CDHASH_REFUSED', 'NATIVE_NOTION_PLAN_REQUIREMENT_REFUSED', 'NATIVE_NOTION_PLAN_DATA_REFUSED', 'NATIVE_NOTION_PLAN_ALLOCATION_REFUSED', 'NATIVE_NOTION_DATA_ARGUMENT_REFUSED', 'NATIVE_NOTION_DATA_ENTRY_REFUSED', 'NATIVE_NOTION_DATA_ANCESTOR_REFUSED', 'NATIVE_NOTION_DATA_LEAF_REFUSED', 'NATIVE_NOTION_DATA_DENY_REFUSED', 'NATIVE_NOTION_STAGE_ARGUMENT_REFUSED', 'NATIVE_NOTION_STAGE_AUTHORITY_REFUSED', 'NATIVE_NOTION_STAGE_ENTRY_REFUSED', 'NATIVE_NOTION_STAGE_SESSION_REFUSED', 'NATIVE_NOTION_STAGE_ORIGINAL_RUNNING_REFUSED', 'NATIVE_NOTION_STAGE_ACCOUNT_REFUSED', 'NATIVE_NOTION_STAGE_ENVIRONMENT_REFUSED', 'NATIVE_NOTION_STAGE_DATA_REFUSED', 'NATIVE_NOTION_STAGE_RECHECK_REFUSED', 'NATIVE_NOTION_STAGE_SPAWN_REFUSED', 'NATIVE_NOTION_STAGE_STOPPED_REFUSED', 'NATIVE_NOTION_STAGE_CHILD_REFUSED']);
const codes = new Set(['PF_INSTALLED_CANDIDATE_MISMATCH', 'PF_NOTION_CARRIER_MISMATCH', 'PF_NOTION_SIGNATURE_REFUSED', 'PF_OWNED_RUNTIME_NOT_EMPTY', 'PF_FOREIGN_ROOT_RULESET', 'PF_NOTION_TRIAL_BUSY', 'PF_NOTION_TRIAL_NOT_ENABLED', 'PF_NOTION_TRIAL_REQUEST_INVALID', 'PF_NOTION_TRIAL_STOPPED', 'PF_NOTION_TRIAL_FAILED', 'PF_NOTION_TRIAL_CONTEXT_REQUIRED', 'PF_NOTION_TRIAL_PLATFORM_REQUIRED', 'PF_HELPER_REQUEST_INVALID', 'PF_HELPER_RESPONSE_INVALID', 'PF_HELPER_CLEANUP_UNCERTAIN', 'PF_HELPER_DEADLINE', 'PF_HELPER_TIMEOUT', 'PF_HELPER_UNAVAILABLE', 'PF_HELPER_INPUT_FAILED', 'PF_HELPER_UNEXPECTED_EXIT', 'PF_HELPER_RESPONSE_TOO_LARGE', 'APPLICATION_ROUTING_AUTHORIZATION_REQUIRED', 'APPLICATION_ROUTING_NOT_READY', 'APPLICATION_PROXY_UNAVAILABLE', 'APPLICATION_ROUTING_PROTOCOL_ERROR', 'APPLICATION_APP_CONTEXT_REFUSED', 'APPLICATION_APP_IDENTITY_REFUSED', 'APPLICATION_APP_NATIVE_REFUSED', 'APPLICATION_APP_STAGE_UNCONFIRMED', 'APPLICATION_APP_TRANSPORT_UNCONFIRMED', 'APPLICATION_APP_STAGE_TIMEOUT', 'APPLICATION_APP_RESUME_TIMEOUT', 'APPLICATION_APP_STOP_TIMEOUT', 'APPLICATION_APP_RELEASE_TIMEOUT', 'APPLICATION_APP_RESUME_UNCONFIRMED', 'APPLICATION_APP_CLEANUP_UNCONFIRMED', 'APPLICATION_ROUTING_CLEANUP_UNCONFIRMED', 'APPLICATION_NATIVE_REFUSED', 'APPLICATION_ORIGINAL_RUNNING', 'APPLICATION_SANDBOX_UNAVAILABLE', 'APPLICATION_KEYCHAIN_LOCKED', 'APPLICATION_KEYCHAIN_UNAVAILABLE', 'APPLICATION_ROUTING_AUTHORIZATION_CANCELED', 'APPLICATION_ROUTING_AUTHORIZATION_DENIED', 'APPLICATION_ROUTING_UNAVAILABLE', 'APPLICATION_TUN_CONFLICT', 'APPLICATION_HOST_TAKEOVER_DISABLED', 'APPLICATION_LAUNCH_FAILED']);
const exact = (value, required, optional = []) => value && typeof value === 'object' && !Array.isArray(value) && required.every(key => Object.hasOwn(value, key)) && Object.keys(value).every(key => [...required, ...optional].includes(key));
function safeFailure(value) {
  if (!exact(value, ['stage', 'code'], ['native']) || !failureStages.has(value.stage) || !codes.has(value.code)) return null;
  const native = value.native;
  if (Object.hasOwn(value, 'native') && (!exact(native, ['stage', 'reason', 'error']) || !nativeStages.has(native.stage) ||
    !(native.stage === 'register' ? registerReasons : operationReasons).has(native.reason) || !Number.isInteger(native.error) || native.error < 1 || native.error > 1024)) return null;
  return { stage: value.stage, code: value.code, ...(native ? { native: { stage: native.stage, reason: native.reason, error: native.error } } : {}) };
}
// Failure history and timings must belong to the same verified run and environment.
function matchesDiagnostic(diagnostic, value) {
  return diagnostic?.schema === 'envara.macos-pf-notion-response-diagnostic/v1' && diagnostic.source === 'verified-authorizer-session-client' &&
    diagnostic.diagnosticOnly === true && diagnostic.runId === value.runId && diagnostic.environmentId === value.environmentId;
}
function cachedFailure(value, key) {
  const explicit = safeFailure(value[key]); if (explicit) return explicit;
  if (key !== 'initialFailure') return null;
  for (const diagnostic of [value.applicationSnapshotDiagnostic, value.sessionDiagnostics?.lastApplicationSnapshot, value.sessionDiagnostics?.lastLatePrepare]) {
    if (!matchesDiagnostic(diagnostic, value)) continue;
    const failure = safeFailure(diagnostic.initialFailure ?? diagnostic.failure); if (failure) return failure;
  }
  return null;
}

/* Diagnostic-only native launch step timing carried by the verified snapshot
 * diagnostic. Fixed step names and bounded integers only; never a status. */
const timingSteps = new Set(['front-commit', 'front-admission', 'ticket-prepare', 'relay-fork', 'ticket-claim', 'stage-fresh',
  'data-prepare', 'stage-plan', 'stage-recheck', 'stage-spawn', 'stage-stopped', 'stage-adopt', 'resume-verify',
  'keychain-begin', 'keychain-scoped', 'keychain-normal', 'keychain-stage-ready', 'keychain-select', 'keychain-published',
  'keychain-stage-cleaned', 'keychain-verify', 'keychain-host-verify', 'keychain-complete',
  'keychain-parent-context', 'keychain-parent-session', 'keychain-parent-deny',
  'keychain-parent-holds', 'keychain-parent-selector', 'keychain-parent-deadline',
  'keychain-parent-wait-policy', 'keychain-parent-stage', 'keychain-parent-account',
  'keychain-parent-identity', 'keychain-parent-environment', 'keychain-parent-pipes',
  'keychain-parent-spawn', 'keychain-parent-child', 'keychain-parent-write',
  'keychain-parent-resume', 'keychain-parent-read', 'keychain-parent-reply',
  'keychain-parent-wait-scope', 'keychain-parent-exit', 'keychain-parent-trailing',
  'keychain-parent-stage-open', 'keychain-parent-publish', 'keychain-parent-stage-close',
  'keychain-parent-verify', 'keychain-parent-host-changed', 'keychain-parent-final',
  'keychain-helper-entry', 'keychain-helper-pipes', 'keychain-helper-request-read',
  'keychain-helper-request-shape', 'keychain-helper-self-identity', 'keychain-helper-parent-identity',
  'keychain-helper-executable', 'keychain-helper-pipe-binding', 'keychain-helper-session',
  'keychain-helper-home', 'keychain-helper-holds-open', 'keychain-helper-holds-binding',
  'keychain-helper-selector', 'keychain-helper-stage-load', 'keychain-helper-sandbox',
  'keychain-helper-interaction', 'keychain-helper-select-recheck', 'keychain-helper-keychain-open',
  'keychain-helper-set-default', 'keychain-helper-select-postcheck', 'keychain-helper-copy-default',
  'keychain-helper-default-path', 'keychain-helper-default-owner', 'keychain-helper-default-status',
  'keychain-helper-search-list', 'keychain-helper-domain-search', 'keychain-helper-search-digest',
  'keychain-helper-search-missing', 'keychain-helper-metadata-postcheck', 'keychain-helper-reply-write',
  'keychain-helper-timeout']);
const timingMs = value => Number.isSafeInteger(value) && value >= 0 && value <= 86400000;
function nativeTimings(value) {
  for (const diagnostic of [value.applicationSnapshotDiagnostic, value.sessionDiagnostics?.lastApplicationSnapshot]) {
    if (!matchesDiagnostic(diagnostic, value) || !Array.isArray(diagnostic.nativeStageTimings) || diagnostic.nativeStageTimings.length > 32) continue;
    const rows = diagnostic.nativeStageTimings.filter(item => exact(item, ['step', 'stepMs', 'totalMs', 'fullChecks', 'identityChecks', 'receivedMs']) &&
      timingSteps.has(item.step) && timingMs(item.stepMs) && timingMs(item.totalMs) && timingMs(item.receivedMs) && item.stepMs <= item.totalMs &&
      [item.fullChecks, item.identityChecks].every(count => Number.isSafeInteger(count) && count >= 0 && count <= 65535));
    if (rows.length === diagnostic.nativeStageTimings.length && rows.length) return rows.map(item => ({ ...item }));
  }
  return [];
}

export function safeNotionTrial(application) {
  const value = application?.notionTrial;
  if (!value || value.applicationId !== application.id || !phases.has(value.phase)) return null;
  return { applicationId: application.id, active: value.active === true, phase: value.phase,
    ...(canonicalRunId(value.runId) ? { runId: value.runId } : {}),
    ...(canonicalRunId(value.environmentId) ? { environmentId: value.environmentId } : {}),
    cleanupRetryable: value.cleanupRetryable === true && value.cleanupUncertain === true && value.phase === 'cleanup-required',
    cleanupComplete: value.cleanupComplete === true, cleanupUncertain: value.cleanupUncertain === true, errorCode: codes.has(value.errorCode) ? value.errorCode : null, initialFailure: cachedFailure(value, 'initialFailure'), cleanupFailure: cachedFailure(value, 'cleanupFailure'),
    events: Array.isArray(value.events) ? value.events.slice(-24).flatMap(event => {
      if (!event || !Number.isSafeInteger(event.sequence) || event.sequence < 0 || !failureStages.has(event.stage)) return [];
      return [{ sequence: event.sequence, stage: token(event.stage), code: codes.has(event.code) ? event.code : null, nativeStage: nativeStages.has(event.nativeStage) ? event.nativeStage : null,
        nativeReason: (event.nativeStage === 'register' ? registerReasons : operationReasons).has(event.nativeReason) ? event.nativeReason : null,
        errno: Number.isSafeInteger(event.errno) && event.errno > 0 && event.errno <= 1024 ? event.errno : null }];
    }) : [], nativeTimings: nativeTimings(value) };
}

/** A completed IPC action returns one bound trial, not a whole workspace. Use
 * that result before waiting for any unrelated full refresh. An older action
 * may not overwrite another run that a newer snapshot already announced. */
export function applyNotionTrialOperationResult(snapshot, result, { method, applicationId, previousRunId = null } = {}) {
  if (!['runNotionTrial', 'stopNotionTrial'].includes(method) || !Array.isArray(snapshot?.applications) ||
      result?.applicationId !== applicationId || !canonicalRunId(result.runId) || !canonicalRunId(result.environmentId) ||
      !['active', 'cleanupComplete', 'cleanupUncertain'].every(key => typeof result[key] === 'boolean')) return null;
  const application = snapshot.applications.find(item => item.id === applicationId);
  if (!application?.identity || previousRunId !== null && !canonicalRunId(previousRunId)) return null;
  const current = safeNotionTrial(application);
  if (current?.runId && current.runId !== result.runId && current.runId !== previousRunId ||
      current?.environmentId && current.environmentId !== result.environmentId ||
      method === 'runNotionTrial' && (result.active || !['cleaned', 'failed', 'cleanup-required'].includes(result.phase) || result.runId === previousRunId) ||
      method === 'stopNotionTrial' && result.runId !== previousRunId) return null;
  const trial = safeNotionTrial({ id: applicationId, notionTrial: result });
  if (!trial) return null;
  return { ...snapshot, applications: snapshot.applications.map(item => item.id === applicationId ? { ...item, notionTrial: trial } : item) };
}

export function safeNotionTrialHistory(application) {
  const value = application?.notionTrialHistory;
  /* The profile is a property of the attached application, not of the history
   * shape: a Chromium/Electron application runs the front-only profile and
   * everything else runs cold. Both are legitimate diagnostic history. */
  if (!['envara.macos-pf-notion-trial-diagnostics/v1', 'envara.windows-transparent-tun-diagnostics/v1'].includes(value?.schema) || value.diagnosticOnly !== true ||
      !['seatbelt-front-only', 'cold', 'wintun-job-split'].includes(value.profile) ||
      !['ready', 'protected', 'productionReady', 'genericApplicationRouting', 'udpSupported'].every(key => value[key] === false) ||
      ![value.runId, value.environmentId].every(id => /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(id ?? ''))) return null;
  return safeNotionTrial({ id: application.id, notionTrial: value });
}

export function notionTrialControls(application, routing, desktop, pending = {}) {
  /* Any locally added application can be attached; the fixed native carrier and
   * registry decide whether a given bundle may actually launch. Nothing here
   * asserts readiness or protection. */
  const canonical = desktop === true && typeof application?.identity === 'string' && application.identity.length > 0;
  const available = canonical && routing?.controlledNotionTrialAvailable === true;
  const trial = canonical ? safeNotionTrial(application) : null;
  const history = canonical ? safeNotionTrialHistory(application) : null;
  const requestPending = !!pending[`runNotionTrial:${application?.id}`];
  const stopPending = !!pending[`stopNotionTrial:${application?.id}`];
  return { available, trial, history, requestPending, stopPending, active: trial?.active === true || requestPending,
    show: canonical && (available || !!trial && (trial.phase !== 'idle' || trial.events.length > 0 || !!trial.errorCode) || !!history),
    canRun: available && !requestPending && !stopPending && trial?.active !== true && trial?.cleanupUncertain !== true,
    canStop: canonical && (trial?.active === true || trial?.cleanupRetryable === true) && !stopPending && trial.phase !== 'stopping' };
}

/* The row status of an application started inside its environment. It shows
 * running only once the application itself runs; a start that failed shows
 * as an error until the next start, with its reason in the panel below. */
export function attachedApplicationStatus(controlled) {
  const trial = controlled?.trial;
  if (controlled?.stopPending || trial?.active && trial.phase === 'stopping') return 'stopping';
  if (trial?.active && trial.phase === 'running') return 'running';
  if (controlled?.requestPending || trial?.active) return 'starting';
  if (trial?.cleanupUncertain || ['failed', 'cleanup-required'].includes(trial?.phase)) return 'error';
  return 'stopped';
}

export function notionTrialLogLine(event) {
  return [`${event.sequence}. ${event.stage}`, event.code, event.nativeStage, event.nativeReason, event.errno != null ? `errno=${event.errno}` : null].filter(Boolean).join(' · ');
}

export function notionTrialTimingLine(item) {
  return [item.step, `${item.stepMs} ms`, `Σ ${item.totalMs} ms`, `fullChecks=${item.fullChecks}`, `identityChecks=${item.identityChecks}`].join(' · ');
}

export function notionTrialLocksConfiguration(application, pending = {}) {
  if (typeof application?.identity !== 'string' || !application.identity) return false;
  const trial = safeNotionTrial(application);
  return trial?.active === true || trial?.cleanupUncertain === true || !!pending[`runNotionTrial:${application.id}`] || !!pending[`stopNotionTrial:${application.id}`];
}

// Explanations only; they never change what a trial is allowed to do.
export const notionTrialErrorHints = Object.freeze({
  PF_OWNED_RUNTIME_NOT_EMPTY: '上次运行留下的 Envara 网络规则尚未确认清理，为避免误删，本次未启动。先在此处完成清理后重试；仍无法清理时，重启电脑可清除这些临时规则。',
  PF_FOREIGN_ROOT_RULESET: '另一款软件替换了 macOS 的系统 PF 主规则（常见于部分 VPN 或防火墙），Envara 无法在不改动它的前提下加入自己的规则，因此没有启动。虚拟机或 VPN 只是启用 PF 时可以正常共存；请暂停替换 PF 主规则的那款软件，或改用它的非 PF 模式后重试。',
  APPLICATION_ORIGINAL_RUNNING: '本机已经打开了此软件的原版或另一个运行实例。请先完全退出原实例，再从境舱启动；境舱不会强行关闭你正在使用的会话。',
  APPLICATION_SANDBOX_UNAVAILABLE: '系统隔离或本地进程校验组件不可用，请检查安装包是否完整。',
  APPLICATION_KEYCHAIN_LOCKED: 'macOS 登录钥匙串当前处于锁定状态，请先在系统「钥匙串访问」中解锁登录钥匙串后重试。',
  APPLICATION_KEYCHAIN_UNAVAILABLE: '无法为软件的独立数据目录准备 macOS 钥匙串索引。请确认系统登录钥匙串可用后重试；若此前在弹窗中点过「还原为默认」，请先清理该软件独立 Home/Library 目录。',
  APPLICATION_ROUTING_AUTHORIZATION_CANCELED: '已取消管理员授权，未启动附加软件，也未改动本机网络配置。',
  APPLICATION_ROUTING_AUTHORIZATION_DENIED: '系统管理员授权未通过，未能建立透明网络隧道。请重试并在系统授权框中允许。',
  APPLICATION_ROUTING_UNAVAILABLE: '透明网络隧道组件不可用，请检查安装包是否完整。',
  APPLICATION_LAUNCH_FAILED: '附加软件进程启动失败，请确认程序路径完整且未被安全软件拦截。',
  APPLICATION_TUN_CONFLICT: '检测到本机开启了其他接管公网路由的全局 TUN VPN（如 Clash/Surge/Mihomo 全局 TUN）。为避免路由冲突或真实 IP 泄漏，境舱未启动或已自动中止附加软件；请先关闭其他全局 TUN VPN 后重试（仅接管内网网段的公司 VPN 可正常共存）。',
  APPLICATION_HOST_TAKEOVER_DISABLED: '尚未允许境舱接管本机网络。请在附加软件页面允许后再启动。',
});
export function notionTrialErrorHint(code) { return typeof code === 'string' && Object.hasOwn(notionTrialErrorHints, code) ? notionTrialErrorHints[code] : null; }
export const notionTrialPhaseLabels = {
  idle: '已停止', verifying: '检查中…', authorizing: '等待系统授权', preparing: '处理中…', staged: '等待启动', resuming: '启动中', running: '运行中',
  stopping: '停止中', cleaned: '已清理', failed: '异常', 'cleanup-required': '清理未确认',
};

export function notionTrialFailureLine(failure) {
  const value = safeFailure(failure);
  return value ? [value.stage, value.code, value.native?.stage, value.native?.reason, value.native ? `errno=${value.native.error}` : null].filter(Boolean).join(' · ') : '';
}
