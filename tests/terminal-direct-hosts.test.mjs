import test from 'node:test';
import assert from 'node:assert/strict';
import { matchesTerminalDirectHost, normalizeTerminalDirectHost, normalizeTerminalDirectHosts, MAX_TERMINAL_DIRECT_HOSTS } from '../shared/terminal-direct-hosts.mjs';

test('direct hosts accept exact domains, IP literals and bounded CIDR ranges in canonical form', () => {
  const cases = {
    'api.example.com': 'api.example.com', ' API.Example.COM. ': 'api.example.com', 'bücher.example': 'xn--bcher-kva.example',
    '172.27.2.2': '172.27.2.2', '[2001:DB8::1]': '2001:db8::1', '10.1.2.3/8': '10.0.0.0/8', '172.27.9.1/16': '172.27.0.0/16',
    '192.168.31.161/32': '192.168.31.161/32', 'fd00:1::5/32': 'fd00:1::/32', '2001:db8::1/128': '2001:db8::1/128',
  };
  for (const [input, expected] of Object.entries(cases)) assert.equal(normalizeTerminalDirectHost(input), expected, input);
});

test('direct hosts refuse wildcards, URLs, ports, local names, loopback and overly broad ranges', () => {
  for (const input of ['', '*.example.com', 'https://example.com', 'example.com:443', 'example.com/path', 'user@example.com',
    'localhost', 'printer.local', 'a.localhost', 'intranet', '1.2.3', '127.0.0.1', '0.0.0.0', '::1', '::', '::ffff:127.0.0.1',
    '127.0.0.0/8', '0.0.0.0/8', '10.0.0.0/7', '0.0.0.0/0', '::/0', 'fd00::/8', '::ffff:0:0/96', '10.0.0.0/33', '10.0.0.0/x', 42, null])
    assert.throws(() => normalizeTerminalDirectHost(input), { code: 'TERMINAL_DIRECT_HOST_INVALID' }, String(input));
});

test('direct host lists are de-duplicated after normalization and bounded', () => {
  assert.deepEqual(normalizeTerminalDirectHosts(['A.example.com', 'a.example.com.', '10.9.0.0/8', '10.0.0.0/8']), ['a.example.com', '10.0.0.0/8']);
  assert.throws(() => normalizeTerminalDirectHosts('a.example.com'), { code: 'TERMINAL_DIRECT_HOST_INVALID' });
  assert.throws(() => normalizeTerminalDirectHosts(Array.from({ length: MAX_TERMINAL_DIRECT_HOSTS + 1 }, (_, i) => `h${i}.example.com`)),
    { code: 'TERMINAL_DIRECT_HOST_LIMIT', message: '最多可设置 64 条直连规则。' });
});

test('direct host matching is exact for domains and IP literals, and CIDR only matches numeric destinations', () => {
  assert.equal(matchesTerminalDirectHost('API.Example.com', ['api.example.com']), true);
  assert.equal(matchesTerminalDirectHost('api.example.com.', ['api.example.com']), true);
  assert.equal(matchesTerminalDirectHost('10.20.30.40', ['10.20.0.0/16']), true);
  assert.equal(matchesTerminalDirectHost('[::ffff:10.20.30.40]', ['10.20.0.0/16']), true);
  assert.equal(matchesTerminalDirectHost('2001:db8::5', ['2001:db8::/32']), true);
  assert.equal(matchesTerminalDirectHost('api.example.com', ['10.20.0.0/16']), false);
  assert.equal(matchesTerminalDirectHost('api.example.com', ['example.com']), false);
  assert.equal(matchesTerminalDirectHost('192.0.2.5', ['192.0.2.5']), true);
});
