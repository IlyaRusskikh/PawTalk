import assert from 'node:assert/strict';
import { X509Certificate } from 'node:crypto';
import dns from 'node:dns/promises';
import { EventEmitter } from 'node:events';
import { createRequire } from 'node:module';
import tls from 'node:tls';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { openAutomaticRelayTLS, openExplicitLANRelayTLS } = require('../electron/dm-relay-connection.cjs');
const { readExplicitLANCommunityAddress } = require('../electron/friends-local-relay-policy.cjs');
const { fetchCheckedFriendsRelayEnrollment } = require('../electron/friends-relay-enrollment-fetch.cjs');
const origin = 'https://relay.pawtalk.dev:18443';
const certificate = new X509Certificate(tls.rootCertificates[0]);
const pin = certificate.fingerprint256.replaceAll(':', '').toLowerCase();
const answer = { address: '8.8.4.4', family: 4 };

function fakeHandshake(t, rawCertificate, start = socket => queueMicrotask(() => socket.emit('secureConnect'))) {
  const socket = new EventEmitter();
  socket.destroy = t.mock.fn();
  socket.getPeerCertificate = () => ({ raw: rawCertificate });
  const dial = t.mock.method(tls, 'connect', options => {
    socket.remoteAddress = answer.address;
    socket.remotePort = options.port;
    start(socket);
    return socket;
  });
  return { socket, dial };
}

test('hands all checked fallback addresses to Node while preserving the origin and TLS name', async t => {
  const alternate = { address: '2606:4700::1111', family: 6 };
  const lookup = t.mock.method(dns, 'lookup', async () => [answer, alternate]);
  const { socket, dial } = fakeHandshake(t, certificate.raw);
  const result = await openAutomaticRelayTLS(origin, pin);
  assert.deepEqual(lookup.mock.calls.map(call => call.arguments), [['relay.pawtalk.dev.', { all: true }]]);
  const [{ lookup: checked, ...options }] = dial.mock.calls[0].arguments;
  assert.deepEqual(options, {
    host: 'relay.pawtalk.dev', port: 18443, servername: 'relay.pawtalk.dev',
    rejectUnauthorized: false, autoSelectFamily: true,
  });
  checked('relay.pawtalk.dev', { all: true }, (error, answers) => {
    assert.equal(error, null);
    assert.deepEqual(answers, [answer, alternate]);
  });
  checked('relay.pawtalk.dev', { family: 6 }, (error, address, family) => {
    assert.equal(error, null);
    assert.deepEqual({ address, family }, alternate);
  });
  checked('other.pawtalk.dev', { all: true }, error => {
    assert.equal(error.code, 'DM_RELAY_HOST_CHANGED');
  });
  assert.equal(lookup.mock.callCount(), 1);
  assert.deepEqual(result, { socket, origin });
  assert.equal(socket.destroy.mock.callCount(), 0);
});

test('aborts before any dial on missing identity or a changed DNS answer set', async t => {
  const lookup = t.mock.method(dns, 'lookup', async () => [answer, { address: '127.0.0.1', family: 4 }]);
  const { dial } = fakeHandshake(t, certificate.raw);
  await assert.rejects(openAutomaticRelayTLS(origin, null), { code: 'DM_RELAY_PIN_REQUIRED' });
  assert.equal(lookup.mock.callCount(), 0);
  await assert.rejects(openAutomaticRelayTLS(origin, pin), { code: 'DM_RELAY_NON_PUBLIC' });
  assert.equal(lookup.mock.callCount(), 1);
  assert.equal(dial.mock.callCount(), 0);
});

test('enrollment starts no credential-bearing handoff for a private DNS answer or a revoked lease after TLS', async t => {
  const lookup = t.mock.method(dns, 'lookup', async () => [{ address: '127.0.0.1', family: 4 }]);
  const { dial, socket } = fakeHandshake(t, certificate.raw);
  const withSend = t.mock.fn();
  const url = origin + '/api/v3/session/open';
  const options = { method: 'POST', pawtalkTLSFingerprint: pin, body: '{"proof":"fixture"}' };
  await assert.rejects(fetchCheckedFriendsRelayEnrollment(url, options, { requireCurrent: () => true, withSend }),
    { code: 'DM_RELAY_NON_PUBLIC' });
  assert.equal(dial.mock.callCount(), 0);
  assert.equal(withSend.mock.callCount(), 0);
  lookup.mock.mockImplementation(async () => [answer]);
  let current = true;
  await assert.rejects(fetchCheckedFriendsRelayEnrollment(url, options, { requireCurrent: () => current, withSend },
    async (...args) => {
      const peer = await openAutomaticRelayTLS(...args);
      current = false;
      return peer;
    }), { code: 'FRIENDS_RELAY_ENROLLMENT_UNAVAILABLE' });
  assert.equal(dial.mock.callCount(), 1);
  assert.equal(socket.destroy.mock.callCount(), 1);
  assert.equal(withSend.mock.callCount(), 0);
});

test('explicit LAN TLS permits only the same pinned RFC1918 literal, requires TLS 1.3 and performs no DNS lookup', async t => {
  const address = '192.168.10.2';
  const origin = `https://${address}:7443`;
  const lookup = t.mock.method(dns, 'lookup', () => assert.fail('literal LAN must not resolve DNS'));
  let negotiated = 'TLSv1.3';
  const { socket, dial } = fakeHandshake(t, certificate.raw, socket => {
    socket.remoteAddress = address;
    socket.getProtocol = () => negotiated;
    queueMicrotask(() => socket.emit('secureConnect'));
  });
  for (const host of ['127.0.0.1', '169.254.169.254', '100.64.1.1', '8.8.8.8', 'relay.pawtalk.dev', '192.168.010.2']) {
    assert.equal(readExplicitLANCommunityAddress(`pawtalk://${host}:7443/${pin}/v3`), null);
    await assert.rejects(openExplicitLANRelayTLS(`https://${host}:7443`, pin), { code: 'DM_RELAY_NON_PUBLIC' });
  }
  assert.equal(dial.mock.callCount(), 0);
  assert.deepEqual(readExplicitLANCommunityAddress(`pawtalk://${address}:7443/${pin}/v3`), { origin, tlsFingerprint: pin });
  assert.equal(readExplicitLANCommunityAddress(`pawtalk://${address}:7443/${pin}/v3#anything`), null);
  await assert.rejects(openAutomaticRelayTLS(origin, pin), { code: 'DM_RELAY_NON_PUBLIC' });
  const result = await openExplicitLANRelayTLS(origin, pin);
  assert.deepEqual(result, { socket, origin });
  assert.deepEqual(dial.mock.calls[0].arguments[0], { host: address, port: 7443, servername: undefined,
    minVersion: 'TLSv1.3', ALPNProtocols: ['http/1.1'], family: 4, rejectUnauthorized: false });
  negotiated = 'TLSv1.2';
  await assert.rejects(openExplicitLANRelayTLS(origin, pin), { code: 'DM_RELAY_TLS_CLOSED' });
  assert.equal(socket.destroy.mock.callCount(), 1);
  assert.equal(lookup.mock.callCount(), 0);
});

test('redoes lookup for each connection and never hands over a socket with a changed pin', async t => {
  const lookup = t.mock.method(dns, 'lookup', async () => [answer]);
  const { socket, dial } = fakeHandshake(t, certificate.raw);
  await assert.rejects(openAutomaticRelayTLS(origin, '0'.repeat(64)), { code: 'DM_RELAY_PIN_MISMATCH' });
  assert.equal(socket.destroy.mock.callCount(), 1);
  lookup.mock.mockImplementation(async () => [{ address: '192.168.1.10', family: 4 }]);
  await assert.rejects(openAutomaticRelayTLS(origin, pin), { code: 'DM_RELAY_NON_PUBLIC' });
  assert.equal(lookup.mock.callCount(), 2);
  assert.equal(dial.mock.callCount(), 1);
});

test('requires the connected endpoint itself to match a checked result before releasing a pinned socket', async t => {
  t.mock.method(dns, 'lookup', async () => [answer]);
  const { socket } = fakeHandshake(t, certificate.raw, peer => queueMicrotask(() => {
    peer.remoteAddress = '8.8.8.8';
    peer.emit('secureConnect');
  }));
  await assert.rejects(openAutomaticRelayTLS(origin, pin), { code: 'DM_RELAY_REMOTE_CHANGED' });
  assert.equal(socket.destroy.mock.callCount(), 1);
});

test('recognizes the mapped representation only of an already checked public IPv4 peer', async t => {
  t.mock.method(dns, 'lookup', async () => [answer]);
  const { socket } = fakeHandshake(t, certificate.raw, peer => queueMicrotask(() => {
    peer.remoteAddress = '::ffff:8.8.4.4';
    peer.emit('secureConnect');
  }));
  assert.deepEqual(await openAutomaticRelayTLS(origin, pin), { socket, origin });
});

test('canceling a handshake destroys the socket', async t => {
  const controller = new AbortController();
  const { socket } = fakeHandshake(t, certificate.raw, () => queueMicrotask(() => controller.abort()));
  await assert.rejects(openAutomaticRelayTLS('https://8.8.4.4', pin, { signal: controller.signal }), {
    name: 'AbortError',
  });
  assert.equal(socket.destroy.mock.callCount(), 1);
});

test('peer closure ends the handshake without waiting for a timeout', async t => {
  const { socket } = fakeHandshake(t, certificate.raw, peer => queueMicrotask(() => peer.emit('close')));
  await assert.rejects(openAutomaticRelayTLS('https://8.8.4.4', pin), { code: 'DM_RELAY_TLS_CLOSED' });
  assert.equal(socket.destroy.mock.callCount(), 1);
});

test('canceled OS lookups hold their budget until the underlying work settles', async t => {
  const pending = [];
  const lookup = t.mock.method(dns, 'lookup', () => new Promise(resolve => pending.push(resolve)));
  const { dial } = fakeHandshake(t, certificate.raw);
  const stopped = [];
  for (let i = 0; i < 16; i++) {
    const controller = new AbortController();
    stopped.push(assert.rejects(openAutomaticRelayTLS(origin, pin, { signal: controller.signal }), {
      name: 'AbortError',
    }));
    controller.abort();
  }
  await Promise.all(stopped);
  await assert.rejects(openAutomaticRelayTLS(origin, pin), { code: 'DM_RELAY_DNS_BUSY' });
  assert.equal(lookup.mock.callCount(), 16);
  assert.equal(dial.mock.callCount(), 0);
  for (const resolve of pending) resolve([answer]);
  await new Promise(resolve => setImmediate(resolve));

  lookup.mock.mockImplementation(async () => [answer]);
  await openAutomaticRelayTLS(origin, pin);
  assert.equal(dial.mock.callCount(), 1);
});
