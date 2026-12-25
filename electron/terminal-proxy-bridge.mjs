import crypto from 'node:crypto';
import http from 'node:http';
import net from 'node:net';
import tls from 'node:tls';
import { domainToASCII } from 'node:url';
import { SocksClient } from 'socks';
import { endpointHostKey } from './terminal-ssh-proxy.mjs';

const HOP_HEADERS = new Set([
  'connection', 'proxy-connection', 'keep-alive', 'proxy-authenticate',
  'proxy-authorization', 'te', 'trailer', 'transfer-encoding', 'upgrade',
]);

function boundedInteger(value, fallback, minimum, maximum, name) {
  const selected = value ?? fallback;
  if (!Number.isInteger(selected) || selected < minimum || selected > maximum) {
    throw new TypeError(`Invalid terminal proxy ${name}`);
  }
  return selected;
}

function normalizedHost(value) {
  if (typeof value !== 'string' || !value || /[\s\x00-\x1f\x7f/\\@?#]/.test(value)) {
    throw new TypeError('Invalid terminal proxy host');
  }
  const unbracketed = value.startsWith('[') && value.endsWith(']') ? value.slice(1, -1) : value;
  if (net.isIP(unbracketed)) return unbracketed;
  const host = domainToASCII(value);
  if (!host || host.length > 253 || !/^[a-z\d.-]+$/i.test(host)) throw new TypeError('Invalid terminal proxy host');
  const labels = host.replace(/\.$/, '').split('.');
  if (labels.some((label) => !label || label.length > 63 || label.startsWith('-') || label.endsWith('-'))) {
    throw new TypeError('Invalid terminal proxy host');
  }
  return host;
}

function normalizedSocksProxy(proxy) {
  if (!proxy || typeof proxy !== 'object' || (proxy.type !== undefined && proxy.type !== 'socks5')
    || (proxy.protocol !== undefined && proxy.protocol !== 'socks5')) {
    throw new TypeError('Terminal bridge requires a SOCKS5 proxy');
  }
  const host = normalizedHost(proxy.host);
  const port = boundedInteger(proxy.port, undefined, 1, 65535, 'upstream port');
  const username = proxy.username ?? '';
  const password = proxy.password ?? '';
  if (typeof username !== 'string' || typeof password !== 'string'
    || Buffer.byteLength(username) > 255 || Buffer.byteLength(password) > 255
    || (!username && password)) throw new TypeError('Invalid terminal proxy credentials');
  return { host, port, type: 5, userId: username, password };
}

function normalizedUpstream(proxy) {
  const protocol = proxy?.protocol ?? proxy?.type;
  if (protocol !== 'http' && protocol !== 'https') return normalizedSocksProxy(proxy);
  const host = normalizedHost(proxy.host);
  const port = boundedInteger(proxy.port, undefined, 1, 65535, 'upstream port');
  const username = proxy.username ?? '';
  const password = proxy.password ?? '';
  if (typeof username !== 'string' || typeof password !== 'string'
    || username.length > 2048 || password.length > 2048) throw new TypeError('Invalid terminal proxy credentials');
  const authorization = username || password ? `Basic ${Buffer.from(`${username}:${password}`).toString('base64')}` : null;
  return { host, port, type: protocol, authorization };
}

function credentials() {
  const username = crypto.randomBytes(16).toString('hex');
  const password = crypto.randomBytes(32).toString('hex');
  const auth = Buffer.from(`Basic ${Buffer.from(`${username}:${password}`).toString('base64')}`);
  return { auth, url: (port) => `http://${username}:${password}@127.0.0.1:${port}` };
}

function unbracket(host) {
  return host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
}

function destinationFromHttp(value) {
  if (typeof value !== 'string' || !/^http:\/\/[^/]/i.test(value) || /[\s\x00-\x1f\x7f\\#]/.test(value)) {
    throw new TypeError('An absolute HTTP URL is required');
  }
  const [, authority, rawTarget] = /^http:\/\/([^/?]+)(.*)$/i.exec(value) ?? [];
  if (!authority || authority.includes('@')) throw new TypeError('Invalid HTTP destination');
  const url = new URL(value);
  if (url.protocol !== 'http:' || url.username || url.password || url.hash) throw new TypeError('Invalid HTTP destination');
  const host = normalizedHost(url.hostname);
  const port = boundedInteger(url.port ? Number(url.port) : 80, undefined, 1, 65535, 'destination port');
  // Match grants against the authority as written. URL parsing can turn a
  // nonliteral IPv4 form or an encoded hostname into an authorized address.
  const rawHost = /^(\[[a-f\d:.]+\]|[^:\[\]]+)(?::\d+)?$/i.exec(authority)?.[1];
  // WHATWG URL parsing validates the authority but normalizes dot segments.
  // Preserve the caller's path and query, including signed or encoded paths.
  const path = rawTarget ? (rawTarget.startsWith('?') ? `/${rawTarget}` : rawTarget) : '/';
  return { host, rawHost: rawHost && unbracket(rawHost), port, authority, hostHeader: url.host, path };
}

function destinationFromConnect(value) {
  if (typeof value !== 'string') throw new TypeError('Invalid CONNECT destination');
  const match = /^(\[[a-f\d:.]+\]|[^:\s/\\@?#]+):(\d{1,5})$/i.exec(value);
  if (!match) throw new TypeError('CONNECT requires a host and port');
  const host = normalizedHost(match[1]);
  const port = boundedInteger(Number(match[2]), undefined, 1, 65535, 'destination port');
  return { host, rawHost: unbracket(match[1]), port, authority: value };
}

function strippedHeaders(headers) {
  const blocked = new Set(HOP_HEADERS);
  for (const name of String(headers.connection ?? '').split(',')) {
    const token = name.trim().toLowerCase();
    if (token) blocked.add(token);
  }
  return Object.fromEntries(Object.entries(headers).filter(([name]) => !blocked.has(name.toLowerCase())));
}

function hasDuplicateSensitiveHeaders(request) {
  const seen = new Set();
  for (let i = 0; i < request.rawHeaders.length; i += 2) {
    const name = request.rawHeaders[i].toLowerCase();
    if (['host', 'proxy-authorization', 'authorization', 'content-length', 'transfer-encoding'].includes(name)) {
      if (seen.has(name)) return true;
      seen.add(name);
    }
  }
  return false;
}

function errorResponse(response, status, message) {
  if (response.destroyed || response.writableEnded) return;
  if (response.headersSent) {
    response.destroy();
    return;
  }
  response.writeHead(status, {
    'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store', Connection: 'close',
    ...(status === 407 ? { 'Proxy-Authenticate': 'Basic realm="Envara terminal"' } : {}),
  });
  response.end(`${message}\n`);
}

function socketErrorResponse(socket, status, message) {
  if (socket.destroyed) return;
  const body = Buffer.from(`${message}\n`);
  socket.end(`HTTP/1.1 ${status} ${http.STATUS_CODES[status]}\r\nConnection: close\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: ${body.length}\r\n${status === 407 ? 'Proxy-Authenticate: Basic realm="Envara terminal"\r\n' : ''}\r\n${body}`);
  socket.destroySoon();
}

/**
 * A loopback HTTP proxy for proxy-aware terminal clients. HTTP destinations are
 * opened through SOCKS5 (including remote DNS); CONNECT is an opaque TCP tunnel.
 * This does not intercept TLS or constrain programs that ignore proxy settings.
 */
export async function createTerminalProxyBridge(proxy, options = {}) {
  return startProxyBridge(normalizedSocksProxy(proxy), options, false);
}

export async function createTerminalHostGrantBridge(proxy, options = {}) {
  return startProxyBridge(normalizedUpstream(proxy), options, true);
}

async function startProxyBridge(upstreamProxy, options, allowHostGrants) {
  const maxConnections = boundedInteger(options.maxConnections, 32, 1, 512, 'connection limit');
  const maxRequests = boundedInteger(options.maxRequests, 32, 1, 512, 'request limit');
  const maxHeaderBytes = boundedInteger(options.maxHeaderBytes, 16 * 1024, 1024, 64 * 1024, 'header limit');
  const connectTimeoutMs = boundedInteger(options.connectTimeoutMs, 10_000, 10, 120_000, 'connection timeout');
  const requestTimeoutMs = boundedInteger(options.requestTimeoutMs, 120_000, 10, 3_600_000, 'request timeout');
  const idleTimeoutMs = boundedInteger(options.idleTimeoutMs, 120_000, 10, 3_600_000, 'idle timeout');
  const sessionCredentials = credentials();
  const upstreamOnlyCredentials = allowHostGrants ? credentials() : null;
  const sshCredentials = allowHostGrants ? credentials() : null;
  const sockets = new Set();
  const incomingSockets = new Set();
  const directStreams = new Map();
  let sshRules = compileRules([]);
  let directRules = compileRules([]);
  let extraDirectMatcher = null;
  let activeRequests = 0;
  let closing = false;
  let closePromise;

  function trackSocket(socket) {
    sockets.add(socket);
    socket.on('error', () => {});
    socket.once('close', () => sockets.delete(socket));
    return socket;
  }

  function authenticate(request) {
    if (request.rawHeaders.length > 200 || hasDuplicateSensitiveHeaders(request)) return null;
    const supplied = Buffer.from(request.headers['proxy-authorization'] ?? '');
    const matches = credential => credential && supplied.length === credential.auth.length
      && crypto.timingSafeEqual(supplied, credential.auth);
    if (matches(sessionCredentials)) return 'session';
    if (matches(upstreamOnlyCredentials)) return 'upstream';
    if (matches(sshCredentials)) return 'ssh';
    return null;
  }

  function grantFor(authentication, destination) {
    if (authentication !== 'session' && authentication !== 'ssh' || !destination.rawHost) return null;
    const key = endpointHostKey(destination.rawHost);
    return allowed(authentication, key) ? key : null;
  }

  // Ranges only match destinations given as IP literals; a DNS name is never
  // resolved here to decide whether it may bypass the proxy.
  function matches(rules, key) {
    if (rules.hosts.has(key)) return true;
    if (!rules.ranges) return false;
    const family = key.startsWith('ipv4:') ? 'ipv4' : key.startsWith('ipv6:') ? 'ipv6' : null;
    if (!family) return false;
    try { return rules.ranges.check(key.slice(5), family); } catch { return false; }
  }

  function compileRules(hosts) {
    const ranges = hosts.filter(host => host.includes('/'));
    const rules = { hosts: new Set(hosts.filter(host => !host.includes('/')).map(endpointHostKey)), ranges: null };
    if (ranges.length) {
      rules.ranges = new net.BlockList();
      for (const range of ranges) {
        const slash = range.lastIndexOf('/');
        const address = range.slice(0, slash), prefix = Number(range.slice(slash + 1));
        const family = net.isIP(address) === 6 ? 'ipv6' : net.isIP(address) === 4 ? 'ipv4' : null;
        if (!family || !Number.isInteger(prefix)) continue;
        try { rules.ranges.addSubnet(address, prefix, family); } catch { /* An invalid range grants nothing. */ }
      }
    }
    return rules;
  }

  function allowed(authentication, key) {
    const extra = typeof extraDirectMatcher === 'function' && extraDirectMatcher(key) === true;
    if (authentication === 'session') return matches(sshRules, key) || matches(directRules, key) || extra;
    return authentication === 'ssh' && (matches(directRules, key) || extra);
  }

  function revokeUnauthorizedStreams() {
    for (const [key, streams] of directStreams) {
      for (const stream of [...streams]) {
        if (allowed(stream.authentication, key)) continue;
        streams.delete(stream);
        stream.revoke();
      }
      if (!streams.size && directStreams.get(key) === streams) directStreams.delete(key);
    }
  }

  function setGrantedHosts(hosts) {
    if (closing) return;
    sshRules = compileRules(hosts);
    revokeUnauthorizedStreams();
  }

  function setDirectRules(hosts) {
    if (closing) return;
    directRules = compileRules(hosts);
    revokeUnauthorizedStreams();
  }

  function setExtraDirectMatcher(matcher) {
    if (closing) return;
    extraDirectMatcher = typeof matcher === 'function' ? matcher : null;
    revokeUnauthorizedStreams();
  }

  function trackDirect(grant, authentication, revoke) {
    if (!grant) return null;
    const stream = { authentication, revoke };
    let streams = directStreams.get(grant);
    if (!streams) directStreams.set(grant, streams = new Set());
    streams.add(stream);
    return () => {
      streams.delete(stream);
      if (!streams.size && directStreams.get(grant) === streams) directStreams.delete(grant);
    };
  }

  function connectTransport(destination, grant, ownSocket) {
    return new Promise((resolve, reject) => {
      // Dial a mapped IPv6 grant through IPv4 so it uses the same endpoint
      // even on systems that reject connections to mapped IPv6 literals.
      const host = grant ? grant.slice(grant.indexOf(':') + 1) : upstreamProxy.host;
      const port = grant ? destination.port : upstreamProxy.port;
      const secure = !grant && upstreamProxy.type === 'https';
      const socket = trackSocket(secure ? tls.connect({ host, port, rejectUnauthorized: true,
        ...(net.isIP(host) ? {} : { servername: host }) }) : new net.Socket());
      ownSocket(socket);
      let settled = false;
      const timer = setTimeout(() => socket.destroy(new Error('Terminal proxy upstream timeout')), connectTimeoutMs);
      timer.unref();
      function complete(error) {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (error || closing) {
          socket.destroy();
          reject(new Error('Upstream proxy connection failed'));
        } else {
          socket.setTimeout(idleTimeoutMs, () => socket.destroy());
          resolve(socket);
        }
      }
      socket.once('error', () => complete(true));
      socket.once('close', () => complete(true));
      socket.once(secure ? 'secureConnect' : 'connect', () => {
        if (closing) return complete(true);
        if (grant || upstreamProxy.type !== 5) return complete();
        try {
          const client = new SocksClient({ proxy: upstreamProxy, command: 'connect',
            destination: { host: destination.host, port: destination.port }, timeout: connectTimeoutMs });
          client.once('error', () => complete(true));
          client.once('established', () => complete());
          // The socket is already connected, and remains tracked during the
          // entire SOCKS handshake so shutdown cannot leave pending sockets.
          client.connect(socket);
        } catch {
          complete(true);
        }
      });
      if (closing) complete(true);
      else if (!secure) socket.connect(port, host);
    });
  }

  function upstreamAgent(socket) {
    const agent = new http.Agent({ keepAlive: false, maxSockets: 1 });
    agent.createConnection = () => socket;
    return agent;
  }

  function connectHttpTunnel(socket, authority) {
    return new Promise((resolve, reject) => {
      const agent = upstreamAgent(socket);
      const headers = { host: authority };
      if (upstreamProxy.authorization) headers['proxy-authorization'] = upstreamProxy.authorization;
      const request = http.request({ host: upstreamProxy.host, port: upstreamProxy.port, path: authority,
        method: 'CONNECT', headers, agent, maxHeaderSize: maxHeaderBytes });
      const timer = setTimeout(() => request.destroy(new Error('Upstream proxy connection timed out')), connectTimeoutMs);
      timer.unref();
      request.once('connect', (response, transport, head) => {
        clearTimeout(timer);
        agent.destroy();
        if (response.statusCode !== 200 || transport.destroyed) {
          transport.destroy();
          reject(new Error('Upstream proxy connection failed'));
          return;
        }
        if (head.length) transport.unshift(head);
        resolve(transport);
      });
      request.once('error', (error) => {
        clearTimeout(timer);
        agent.destroy();
        reject(error);
      });
      request.end();
    });
  }

  async function forwardHttp(request, response, expectContinue = false) {
    request.pause();
    request.once('error', () => response.destroy());
    if (response.destroyed || response.writableEnded) return;
    const authentication = authenticate(request);
    if (!authentication) return errorResponse(response, 407, 'Proxy authentication required');
    let destination;
    try { destination = destinationFromHttp(request.url); } catch { return errorResponse(response, 400, 'Invalid HTTP destination'); }
    if (closing || activeRequests >= maxRequests) return errorResponse(response, 503, 'Terminal proxy is busy');
    const grant = grantFor(authentication, destination);
    const forwardToHttpProxy = !grant && upstreamProxy.type !== 5;
    activeRequests += 1;
    let finished = false;
    let upstreamSocket;
    let outgoing;
    let agent;
    const releaseDirect = trackDirect(grant, authentication, () => {
      response.destroy();
      finish();
    });
    const timeout = setTimeout(() => errorResponse(response, 504, 'Terminal proxy request timed out'), requestTimeoutMs);
    timeout.unref();
    function finish() {
      if (finished) return;
      finished = true;
      releaseDirect?.();
      clearTimeout(timeout);
      activeRequests -= 1;
      outgoing?.destroy();
      upstreamSocket?.destroy();
      agent?.destroy();
    }
    response.once('close', finish);
    response.once('finish', finish);
    request.once('aborted', () => { response.destroy(); finish(); });
    if (expectContinue) response.writeContinue();
    try {
      upstreamSocket = await connectTransport(destination, grant, (socket) => { upstreamSocket = socket; });
      if (finished || closing || response.destroyed) return upstreamSocket.destroy();
      const headers = strippedHeaders(request.headers);
      if (grant) headers.host = destination.authority;
      else if (forwardToHttpProxy) headers.host ??= destination.authority;
      else headers.host = destination.hostHeader;
      if (forwardToHttpProxy && upstreamProxy.authorization) headers['proxy-authorization'] = upstreamProxy.authorization;
      delete headers.expect;
      agent = upstreamAgent(upstreamSocket);
      outgoing = http.request({
        host: forwardToHttpProxy ? upstreamProxy.host : destination.host,
        port: forwardToHttpProxy ? upstreamProxy.port : destination.port,
        path: forwardToHttpProxy ? request.url : destination.path,
        method: request.method, headers, agent, maxHeaderSize: maxHeaderBytes,
      });
      outgoing.once('error', () => errorResponse(response, 502, 'Upstream proxy request failed'));
      outgoing.once('upgrade', (_originResponse, upgradedSocket) => {
        upgradedSocket.destroy();
        errorResponse(response, 502, 'HTTP upgrade is unsupported');
      });
      outgoing.once('response', (originResponse) => {
        if (finished || response.destroyed) return originResponse.destroy();
        originResponse.once('error', () => response.destroy());
        originResponse.once('aborted', () => response.destroy());
        response.writeHead(originResponse.statusCode ?? 502, strippedHeaders(originResponse.headers));
        originResponse.pipe(response);
      });
      request.pipe(outgoing);
    } catch {
      errorResponse(response, 502, 'Upstream proxy connection failed');
    }
  }

  const server = http.createServer({
    maxHeaderSize: maxHeaderBytes, requestTimeout: requestTimeoutMs,
    headersTimeout: Math.min(requestTimeoutMs, connectTimeoutMs), keepAliveTimeout: 1_000,
    insecureHTTPParser: false,
  }, (request, response) => { void forwardHttp(request, response); });
  // Read all headers within the byte limit so none can be silently truncated
  // before authentication or hop-header validation.
  server.maxHeadersCount = 0;
  server.on('connection', (socket) => {
    trackSocket(socket);
    if (closing || incomingSockets.size >= maxConnections) return socketErrorResponse(socket, 503, 'Terminal proxy is busy');
    incomingSockets.add(socket);
    socket.setTimeout(idleTimeoutMs, () => socket.destroy());
    socket.once('close', () => incomingSockets.delete(socket));
  });
  server.on('checkContinue', (request, response) => { void forwardHttp(request, response, true); });
  server.on('clientError', (error, socket) => {
    socketErrorResponse(socket, error.code === 'HPE_HEADER_OVERFLOW' ? 431 : 400, 'Invalid proxy request');
  });
  server.on('upgrade', (_request, socket) => socketErrorResponse(socket, 501, 'HTTP upgrade is unsupported'));
  server.on('connect', (request, socket, head) => {
    const authentication = authenticate(request);
    if (!authentication) return socketErrorResponse(socket, 407, 'Proxy authentication required');
    let destination;
    try { destination = destinationFromConnect(request.url); } catch { return socketErrorResponse(socket, 400, 'Invalid CONNECT destination'); }
    if (closing || activeRequests >= maxRequests) return socketErrorResponse(socket, 503, 'Terminal proxy is busy');
    const grant = grantFor(authentication, destination);
    activeRequests += 1;
    let finished = false;
    let established = false;
    let upstreamSocket;
    const releaseDirect = trackDirect(grant, authentication, finish);
    function finish() {
      if (finished) return;
      finished = true;
      releaseDirect?.();
      activeRequests -= 1;
      upstreamSocket?.destroy();
      socket.destroy();
    }
    socket.once('close', finish);
    socket.once('end', () => { if (!established) finish(); });
    async function connect() {
      const upstream = await connectTransport(destination, grant, (transport) => { upstreamSocket = transport; });
      if (finished || closing || socket.destroyed) return upstream.destroy();
      if (!grant && upstreamProxy.type !== 5) await connectHttpTunnel(upstream, destination.authority);
      if (finished || closing || socket.destroyed) return upstream.destroy();
      established = true;
      upstream.once('error', finish);
      upstream.once('close', () => {
        if (upstream.readableEnded) socket.end();
        else finish();
      });
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) upstream.write(head);
      socket.pipe(upstream);
      upstream.pipe(socket);
    }
    void connect().catch(() => socketErrorResponse(socket, 502, 'Upstream proxy connection failed'));
  });

  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      server.off('error', reject);
      resolve();
    });
  });
  const port = server.address().port;
  return Object.freeze({
    url: sessionCredentials.url(port),
    host: '127.0.0.1', port,
    ...(allowHostGrants ? { setGrantedHosts, setDirectRules, setExtraDirectMatcher } : {}),
    ...(sshCredentials ? { sshUrl: sshCredentials.url(port) } : {}),
    ...(upstreamOnlyCredentials ? { upstreamOnlyUrl: upstreamOnlyCredentials.url(port) } : {}),
    close() {
      if (!closePromise) {
        closing = true;
        closePromise = new Promise((resolve) => {
          server.close(resolve);
          for (const socket of sockets) socket.destroy();
        });
      }
      return closePromise;
    },
  });
}
