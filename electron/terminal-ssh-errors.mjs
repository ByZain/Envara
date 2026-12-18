// Also copied into the protected SSH runtime. Keep this module standalone.
const errnoReasons = new Map(Object.entries({
  ECONNREFUSED: 'refused', EHOSTUNREACH: 'host-unreachable', EHOSTDOWN: 'host-unreachable',
  ENETUNREACH: 'network-unreachable', EADDRNOTAVAIL: 'network-unreachable', EPERM: 'permission-denied',
  EACCES: 'permission-denied', ENOTFOUND: 'dns-failed', ECONNRESET: 'reset', EPIPE: 'reset',
}));
const errnoValid = value => typeof value === 'string' && /^E[A-Z0-9]{2,20}$/.test(value);

export function sshConnectDiagnostic(error, { proxy = false, reason } = {}) {
  const code = typeof error?.code === 'string' ? error.code : '';
  return {
    stage: proxy ? 'route' : 'connect',
    reason: reason ?? (code === 'ETIMEDOUT' ? 'timeout'
      : proxy ? 'proxy-unavailable' : errnoReasons.get(code) ?? (/^EAI_[A-Z0-9_]+$/.test(code) ? 'dns-failed' : 'unknown')),
    ...(errnoValid(code) ? { errno: code } : {}),
  };
}

const connectMessages = {
  timeout: 'The connection timed out',
  refused: 'The saved host refused the connection',
  'host-unreachable': 'The saved host could not be reached',
  'network-unreachable': 'The network could not be reached',
  'permission-denied': 'The operating system denied the connection',
  'dns-failed': 'The saved host name could not be resolved',
  reset: 'The connection was reset',
  closed: 'The connection closed before it was established',
  'proxy-rejected': 'The proxy rejected the connection',
  'proxy-unavailable': 'The proxy could not be reached',
  unknown: 'The connection could not be established',
};

export function sshConnectDetails({ reason, errno } = {}) {
  if (typeof reason !== 'string' || !Object.hasOwn(connectMessages, reason) || errno !== undefined && !errnoValid(errno)) return null;
  return { reason, ...(errno === undefined ? {} : { errno }) };
}

export function sshConnectMessage(details) {
  const safe = sshConnectDetails(details) ?? { reason: 'unknown' };
  const errno = safe.errno ? ` (${safe.errno})` : '';
  return `Envara SSH [SSH_DIRECT_CONNECT]: ${connectMessages[safe.reason]}${errno} on its saved route. No other route was used. Check the saved host and route, then retry.\n`;
}

export const sshCommandMessages = Object.freeze({
  SSH_ROUTE_LOST: 'The network route for this saved connection was lost. Access is restored automatically if the same route becomes available again. If the route changed, start a new terminal session. No other route was used.',
  SSH_AUTHORIZATION_EXPIRED: 'SSH authorization has expired. Start a new terminal session to load the saved connections again. No authorization was renewed.',
  SSH_TARGET_NOT_AUTHORIZED: 'This request does not match the saved SSH connection. No other network route was used. Run envara-ssh list and use the intended saved alias and user.',
  SSH_TARGET_AMBIGUOUS: 'More than one saved connection matches this host, port and user. Run envara-ssh list and use the intended saved alias.',
  SSH_OPTIONS_UNSUPPORTED: 'The -F option is not supported because Envara\'s generated config supplies the network route. Put connection settings in -o or the environment\'s ~/.ssh/config. Other OpenSSH options are passed through; run envara-ssh help for examples.',
  SSH_PASSWORD_OPTIONS_UNSUPPORTED: 'Saved password connections accept only -p, -l, -T, -t and -v. The protected password broker cannot safely forward arbitrary options because helpers such as ProxyCommand or LocalCommand could expose its one-use askpass credential. Use a saved public-key connection or an explicit host for other OpenSSH options.',
  SSH_ARGUMENT_INVALID: 'SSH arguments are invalid. Use a saved alias, host, user@host or ssh://[user@]host[:port], and run envara-ssh help for syntax.',
});

const brokerMessages = {
  ...sshCommandMessages,
  SSH_BROKER_BUSY: 'This terminal already has four connections to saved password hosts. Wait or close one, then retry.',
  SSH_BROKER_UNAVAILABLE: 'The protected SSH password broker is unavailable. Start a new terminal session.',
  SSH_BROKER_INVALID: 'The protected SSH password broker rejected the request. Start a new terminal session.',
  SSH_BROKER_CLEANUP_FAILED: 'The password connection could not be cleaned up. End this terminal session and start a new one.',
};

export function sshBrokerMessage(code, details) {
  if (code === 'SSH_DIRECT_CONNECT') return sshConnectMessage(details);
  if (Object.hasOwn(brokerMessages, code)) return `Envara SSH [${code}]: ${brokerMessages[code]}\n`;
  return undefined;
}
