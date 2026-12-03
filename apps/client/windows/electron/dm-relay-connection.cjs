const { X509Certificate } = require('node:crypto');
const dns = require('node:dns/promises');
const tls = require('node:tls');
const { isIP } = require('node:net');
const { readExplicitLANRelayOrigin } = require('./friends-local-relay-policy.cjs');
const { checkAutomaticRelayTargets, parseAutomaticRelayOrigin } = require('./dm-relay-address.cjs');

const maxPendingLookups = 16;
let pendingLookups = 0;

function resolveRelayHost(hostname, signal) {
  signal.throwIfAborted();
  if (pendingLookups >= maxPendingLookups) {
    throw Object.assign(new Error('Too many pending relay lookups'), { code: 'DM_RELAY_DNS_BUSY' });
  }
  pendingLookups++;
  return new Promise((resolve, reject) => {
    const abort = () => reject(signal.reason);
    signal.addEventListener('abort', abort, { once: true });
    // Look up the absolute name. A resolver search suffix must not change it.
    dns.lookup(hostname + '.', { all: true }).then(resolve, reject).finally(() => {
      // Canceling the wait does not stop the OS resolution.
      pendingLookups--;
      signal.removeEventListener('abort', abort);
    });
  });
}

function useCheckedAddresses(hostname, addresses) {
  return (name, options, callback) => {
    if (name !== hostname) {
      callback(Object.assign(new Error('Unexpected relay hostname'), { code: 'DM_RELAY_HOST_CHANGED' }));
      return;
    }
    const eligible = options.family ? addresses.filter(address => address.family === options.family) : addresses;
    if (!eligible.length) {
      callback(Object.assign(new Error('No checked relay address in this family'), { code: 'DM_RELAY_NO_ADDRESS' }));
    } else if (options.all) {
      callback(null, eligible);
    } else {
      callback(null, eligible[0].address, eligible[0].family);
    }
  };
}

function awaitRelayHandshake(socket, signal) {
  return new Promise((resolve, reject) => {
    const finish = error => {
      socket.removeListener('secureConnect', secure);
      socket.removeListener('error', fail);
      socket.removeListener('close', close);
      signal.removeEventListener('abort', abort);
      if (error) reject(error);
      else resolve();
    };
    const secure = () => finish();
    const fail = error => finish(error);
    const close = () => finish(Object.assign(new Error('Relay closed during TLS setup'), { code: 'DM_RELAY_TLS_CLOSED' }));
    const abort = () => finish(signal.reason);
    socket.once('secureConnect', secure);
    socket.once('error', fail);
    socket.once('close', close);
    signal.addEventListener('abort', abort, { once: true });
    if (signal.aborted) abort();
  });
}

function requireFingerprint(expectedFingerprint) {
  if (typeof expectedFingerprint !== 'string' || !/^[a-f0-9]{64}$/.test(expectedFingerprint)) {
    throw Object.assign(new Error('Verified relay TLS identity required'), { code: 'DM_RELAY_PIN_REQUIRED' });
  }
}

function assertCheckedRemote(socket, target, addresses) {
  const { remoteAddress, remotePort } = socket;
  const family = typeof remoteAddress === 'string' && !remoteAddress.includes('%') ? isIP(remoteAddress) : 0;
  const actual = family === 6 ? new URL('https://[' + remoteAddress + ']').hostname.slice(1, -1) : remoteAddress;
  const checked = family > 0 && remotePort === target.port && addresses.some(entry => {
    if (entry.family === family) return entry.address === actual;
    // A mapped socket address can only satisfy an already checked IPv4
    // result. Mapped literals and DNS results remain rejected by policy.
    return family === 6 && entry.family === 4 &&
      new URL('https://[::ffff:' + entry.address + ']').hostname.slice(1, -1) === actual;
  });
  if (!checked) throw Object.assign(new Error('Relay socket did not reach a checked address'), { code: 'DM_RELAY_REMOTE_CHANGED' });
}

function assertRelayTLSPin(socket, expectedFingerprint) {
  requireFingerprint(expectedFingerprint);
  const rawCertificate = !socket.destroyed && socket.getPeerCertificate()?.raw;
  const fingerprint = rawCertificate
    && new X509Certificate(rawCertificate).fingerprint256.replaceAll(':', '').toLowerCase();
  if (fingerprint !== expectedFingerprint) {
    throw Object.assign(new Error('Relay TLS identity changed'), { code: 'DM_RELAY_PIN_MISMATCH' });
  }
}

// The caller obtains the pin from a verified route, and sends no application
// bytes until this function returns the live socket. The original origin is
// the HTTP authority for all later use of that socket.
async function openAutomaticRelayTLS(origin, expectedFingerprint, { signal } = {}) {
  requireFingerprint(expectedFingerprint);

  const timeout = AbortSignal.timeout(5000);
  const deadline = signal ? AbortSignal.any([signal, timeout]) : timeout;
  const target = parseAutomaticRelayOrigin(origin);
  const answers = target.family ? undefined : await resolveRelayHost(target.hostname, deadline);
  const { addresses } = checkAutomaticRelayTargets(target.origin, answers);
  return openCheckedRelayTLS(target, addresses, expectedFingerprint, deadline);
}

async function openExplicitLANRelayTLS(origin, expectedFingerprint, { signal } = {}) {
  requireFingerprint(expectedFingerprint);
  const target = readExplicitLANRelayOrigin(origin);
  if (!target) throw Object.assign(new Error('Invalid explicit LAN Relay'), { code: 'DM_RELAY_NON_PUBLIC' });
  const timeout = AbortSignal.timeout(5000);
  const deadline = signal ? AbortSignal.any([signal, timeout]) : timeout;
  return openCheckedRelayTLS(target, [{ address: target.hostname, family: 4 }], expectedFingerprint, deadline, true);
}

async function openCheckedRelayTLS(target, addresses, expectedFingerprint, deadline, requireTLS13 = false) {
  deadline.throwIfAborted();

  const socket = tls.connect({
    host: target.hostname,
    port: target.port,
    servername: target.family ? undefined : target.hostname,
    ...(requireTLS13 && { minVersion: 'TLSv1.3', ALPNProtocols: ['http/1.1'] }),
    ...(target.family ? { family: target.family } : {
      // Node can try other checked IPs on transport failure. This lookup's
      // answers are fixed and never trigger another OS lookup.
      lookup: useCheckedAddresses(target.hostname, addresses),
      autoSelectFamily: true,
    }),
    // The advertised certificate pin, checked below before handoff, supports
    // PawTalk's self-signed certificates without using the OS trust store.
    rejectUnauthorized: false,
  });
  try {
    await awaitRelayHandshake(socket, deadline);
    deadline.throwIfAborted();
    assertCheckedRemote(socket, target, addresses);
    assertRelayTLSPin(socket, expectedFingerprint);
    if (requireTLS13 && (socket.getProtocol() !== 'TLSv1.3' || (socket.alpnProtocol && socket.alpnProtocol !== 'http/1.1'))) {
      throw Object.assign(new Error('Invalid explicit LAN Relay TLS session'), { code: 'DM_RELAY_TLS_CLOSED' });
    }
    return { socket, origin: target.origin };
  } catch (error) {
    socket.destroy();
    throw error;
  }
}

module.exports = { openAutomaticRelayTLS, openExplicitLANRelayTLS, assertRelayTLSPin };
