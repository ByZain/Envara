// Main-process connector for a fixed saved SSH target and its resolved route.
// No listener credentials or destination selection are accepted from a terminal.
import net from 'node:net';
import tls from 'node:tls';
import { normalizeSshRoute } from './terminal-ssh-route.mjs';
import { validateSshProxyUrl, validateSshTarget } from './terminal-ssh-proxy.mjs';
import { sshConnectDiagnostic } from './terminal-ssh-errors.mjs';
import { matchesTerminalDirectHost } from '../shared/terminal-direct-hosts.mjs';

const fail = (code = 'SSH_ROUTE_UNAVAILABLE', sshDiagnostic) =>
  Object.assign(new Error('SSH 所选网络不可用，未切换其他路线。'), { code, ...(sshDiagnostic ? { sshDiagnostic } : {}) });

export async function openSshRouteSocket({ target, routeContext, signal, timeoutMs = 10000,
  connect = net.connect, secureConnect = tls.connect } = {}) {
  let checked, route, proxy, direct = false;
  try {
    checked = validateSshTarget(target?.host, target?.port);
    route = normalizeSshRoute(routeContext?.route);
    if (typeof routeContext.isActive !== 'function' || typeof connect !== 'function' || typeof secureConnect !== 'function'
      || !Number.isInteger(timeoutMs) || timeoutMs < 10 || timeoutMs > 120000) throw fail('SSH_ROUTE_INVALID');
    if (route.kind === 'environment') proxy = validateSshProxyUrl(routeContext.proxyUrl);
    else if (routeContext.proxyUrl != null) throw fail('SSH_ROUTE_INVALID');
    if (route.kind === 'environment') {
      if (typeof routeContext.directHostMatch === 'function') direct = routeContext.directHostMatch(checked.host) === true;
      else direct = matchesTerminalDirectHost(checked.host, routeContext.directHosts);
    }
  } catch { throw fail('SSH_ROUTE_INVALID', { stage: 'setup', reason: 'setup-failed' }); }
  const active = () => { try { return routeContext.isActive() === true; } catch { return false; } };
  const routeChanged = () => fail('SSH_ROUTE_CHANGED', { stage: 'route', reason: 'unknown' });
  if (!active()) throw routeChanged();
  if (signal?.aborted) throw fail('SSH_ROUTE_CANCELLED');
  return new Promise((resolve, reject) => {
    let socket, settled = false, buffer = Buffer.alloc(0);
    const cleanup = () => {
      clearTimeout(timer); signal?.removeEventListener('abort', aborted);
      socket?.off('data', response); socket?.off('error', errored); socket?.off('close', closed); socket?.off('end', closed);
      socket?.off('connect', connected); socket?.off('secureConnect', connected);
    };
    const finish = error => {
      if (settled) return;
      settled = true; cleanup();
      if (error) { socket?.destroy(); reject(error); }
      else { socket.pause(); resolve(socket); }
    };
    const aborted = () => finish(fail('SSH_ROUTE_CANCELLED'));
    const connectionFailure = (error, reason) => fail('SSH_ROUTE_UNAVAILABLE', sshConnectDiagnostic(error, { proxy: !!proxy && !direct, reason }));
    const errored = error => finish(connectionFailure(error));
    const closed = () => finish(connectionFailure(undefined, 'closed'));
    const timer = setTimeout(() => finish(connectionFailure(undefined, 'timeout')), timeoutMs);
    const response = chunk => {
      buffer = Buffer.concat([buffer, chunk]);
      const end = buffer.indexOf('\r\n\r\n');
      if (end < 0) { if (buffer.length > 16384) finish(connectionFailure()); return; }
      if (end + 4 > 16384) { finish(connectionFailure()); return; }
      const lines = buffer.subarray(0, end).toString('latin1').split('\r\n');
      const status = /^HTTP\/1\.[01] ([1-5]\d\d)(?: [\x20-\x7e]*)?$/.exec(lines.shift());
      if (status && status[1] !== '200') {
        finish(fail('SSH_ROUTE_UNAVAILABLE', { stage: 'route', reason: 'proxy-rejected', httpStatus: Number(status[1]) })); return;
      }
      if (!status
        || lines.some(line => !/^[!#$%&'*+.^_`|~\da-z-]+:[\t\x20-\x7e\x80-\xff]*$/i.test(line))) {
        finish(connectionFailure()); return;
      }
      if (!active()) { finish(routeChanged()); return; }
      socket.pause();
      const head = buffer.subarray(end + 4); buffer = null;
      socket.off('data', response);
      if (head.length) socket.unshift(head);
      finish();
    };
    const connected = () => {
      if (!active()) { finish(routeChanged()); return; }
      if (!proxy || direct) { finish(); return; }
      if (proxy.secure && socket.authorized === false) { finish(connectionFailure()); return; }
      const authority = `${net.isIP(checked.host) === 6 ? `[${checked.host}]` : checked.host}:${checked.port}`;
      socket.on('data', response);
      try { socket.write(`CONNECT ${authority} HTTP/1.1\r\nHost: ${authority}\r\nProxy-Authorization: ${proxy.authorization}\r\n\r\n`); }
      catch (error) { finish(connectionFailure(error)); }
    };
    try {
      socket = proxy && !direct ? (proxy.secure ? secureConnect : connect)({ host: proxy.host, port: proxy.port,
        allowHalfOpen: true, ...(proxy.secure ? { rejectUnauthorized: true } : {}) })
        : connect({ host: checked.host, port: checked.port, allowHalfOpen: true });
      if (!socket?.once || !socket?.pause || !socket?.destroy || !socket?.write || !socket?.unshift) throw fail();
      // The receiving transport attaches its own listeners in the next microtask.
      socket.on('error', () => {});
      socket.once('error', errored); socket.once('close', closed); socket.once('end', closed);
      socket.once(proxy?.secure ? 'secureConnect' : 'connect', connected);
      signal?.addEventListener('abort', aborted, { once: true });
      if (signal?.aborted) aborted();
    } catch (error) { finish(connectionFailure(error)); }
  });
}
