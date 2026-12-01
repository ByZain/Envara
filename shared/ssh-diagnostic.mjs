const stages = new Set(['setup', 'route', 'connect', 'ssh']);
const reasons = new Set(['timeout', 'refused', 'host-unreachable', 'network-unreachable', 'permission-denied',
  'dns-failed', 'reset', 'closed', 'proxy-rejected', 'proxy-unavailable', 'not-ssh', 'host-key-algorithm',
  'kex-algorithm', 'no-host-key', 'setup-failed', 'unknown']);
const fields = new Set(['stage', 'reason', 'errno', 'httpStatus', 'offered']);

// SSH name-lists are supplied by the peer. A syntactically valid name can
// still be an address, username or secret. Report recognized algorithms only.
const algorithms = [
  /^(?:ssh-(?:rsa|dss|ed25519|ed448)|rsa-sha2-(?:256|512)|ecdsa-sha2-nistp(?:256|384|521))(?:-cert-v01@openssh\.com)?$/,
  /^(?:sk-ssh-ed25519|sk-ecdsa-sha2-nistp256)(?:-cert-v01)?@openssh\.com$/,
  /^webauthn-sk-ecdsa-sha2-nistp256@openssh\.com$/,
  /^(?:diffie-hellman-group(?:1-sha1|14-sha1|14-sha256|15-sha512|16-sha512|17-sha512|18-sha512|-exchange-sha1|-exchange-sha256)|rsa(?:1024-sha1|2048-sha256))$/,
  /^(?:ecdh-sha2-nistp(?:256|384|521)|curve25519-sha256(?:@libssh\.org)?|curve448-sha512|sntrup761x25519-sha512(?:@openssh\.com)?|mlkem768x25519-sha256)$/,
  /^(?:[34]des-cbc|aes(?:128|192|256)-(?:cbc|ctr)|aes(?:128|256)-gcm@openssh\.com|chacha20-poly1305@openssh\.com|(?:blowfish|cast128)-cbc|arcfour(?:128|256)?|rijndael-cbc@lysator\.liu\.se|none)$/,
  /^(?:hmac-(?:sha1(?:-96)?|sha2-(?:256|512)|md5(?:-96)?|ripemd160)(?:-etm@openssh\.com)?|hmac-ripemd160@openssh\.com|umac-(?:64|128)(?:-etm)?@openssh\.com)$/,
];
export const isSshDiagnosticAlgorithm = value => typeof value === 'string' && /^[A-Za-z0-9@._+-]{1,64}$/.test(value)
  && algorithms.some(pattern => pattern.test(value));

export function sanitizeSshDiagnostic(value) {
  try {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
    const keys = Reflect.ownKeys(value);
    if (keys.some(key => !fields.has(key))) return null;
    const read = key => Object.getOwnPropertyDescriptor(value, key)?.value;
    const stage = read('stage'), reason = read('reason');
    if (!stages.has(stage) || !reasons.has(reason)) return null;
    const result = { stage, reason };
    if (keys.includes('errno')) {
      const errno = read('errno');
      if (typeof errno !== 'string' || !/^E[A-Z0-9]{2,20}$/.test(errno)) return null;
      result.errno = errno;
    }
    if (keys.includes('httpStatus')) {
      const httpStatus = read('httpStatus');
      if (!Number.isInteger(httpStatus) || httpStatus < 100 || httpStatus > 599) return null;
      result.httpStatus = httpStatus;
    }
    if (keys.includes('offered')) {
      const offered = read('offered');
      if (!Array.isArray(offered) || offered.length > 16 || Reflect.ownKeys(offered).length !== offered.length + 1) return null;
      result.offered = [];
      for (let i = 0; i < offered.length; i++) {
        const algorithm = Object.getOwnPropertyDescriptor(offered, i)?.value;
        if (!isSshDiagnosticAlgorithm(algorithm)) return null;
        result.offered.push(algorithm);
      }
    }
    return result;
  } catch { return null; }
}
