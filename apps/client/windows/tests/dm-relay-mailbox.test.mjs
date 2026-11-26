import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign } from 'node:crypto';
import { once } from 'node:events';
import https from 'node:https';
import { createRequire } from 'node:module';
import test from 'node:test';
import tls from 'node:tls';
import { setTimeout as delay } from 'node:timers/promises';

const { openRelayMailbox } = createRequire(import.meta.url)('../electron/dm-relay-mailbox.cjs');

const hexId = digit => digit.repeat(64);
const bytes = Buffer.from([0, 0x80, 0xff, 0x0a]);
const address = { senderId: hexId('a'), senderDeviceId: hexId('b'), envelopeId: hexId('c') };
const destination = { recipientId: hexId('d'), recipientDeviceId: hexId('e'), envelopeId: address.envelopeId,
  expiresAtMs: 1_800_000_001_000, ciphertext: bytes };
const digest = createHash('sha256').update(bytes).digest('hex');
const nonce = hexId('6');
const signature = Buffer.alloc(64, 2).toString('base64url');
const token = 'ptrel1.' + Buffer.alloc(32, 7).toString('base64url');
const denied = { code: 'DM_RELAY_MAILBOX_DENIED' };
const protocol = { code: 'DM_RELAY_MAILBOX_PROTOCOL' };
const closed = { code: 'DM_RELAY_MAILBOX_CLOSED' };
const invalid = { code: 'DM_RELAY_MAILBOX_INVALID' };

// An ephemeral self-signed X.509 certificate for an actual loopback TLS
// connection, using only Node's built-in crypto and no persistent key files.
function fixtureCertificate() {
  const der = (tag, ...parts) => {
    const body = Buffer.concat(parts);
    const length = body.length < 128 ? [body.length] : body.length < 256 ? [0x81, body.length]
      : [0x82, body.length >> 8, body.length & 255];
    return Buffer.concat([Buffer.from([tag, ...length]), body]);
  };
  const seq = (...parts) => der(0x30, ...parts);
  const cn = seq(der(0x31, seq(der(6, Buffer.from('550403', 'hex')), der(0x0c, Buffer.from('loopback fixture')))));
  const algorithm = seq(der(6, Buffer.from('2b6570', 'hex')));
  const validity = seq(der(0x18, Buffer.from('20200101000000Z')), der(0x18, Buffer.from('20990101000000Z')));
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const tbs = seq(der(0xa0, der(2, Buffer.of(2))), der(2, Buffer.of(1)), algorithm, cn, validity, cn,
    publicKey.export({ type: 'spki', format: 'der' }));
  const certificate = seq(tbs, algorithm, der(3, Buffer.of(0), sign(null, tbs, privateKey)));
  const lines = certificate.toString('base64').match(/.{1,64}/g).join('\n');
  return { key: privateKey.export({ type: 'pkcs8', format: 'pem' }), cert: '-----BEGIN CERTIFICATE-----\n' + lines
    + '\n-----END CERTIFICATE-----\n', fingerprint: createHash('sha256').update(certificate).digest('hex') };
}

async function fixture(t, onOperation = () => false, mutateChallenge = value => value) {
  const { key, cert, fingerprint } = fixtureCertificate();
  const expected = { fingerprint, relayId: hexId('1'), generationId: hexId('2'), profileId: hexId('3'),
    deviceId: hexId('4'), rosterHead: hexId('5'), scopes: 12 };
  const challenge = { relayId: expected.relayId, generationId: expected.generationId,
    profileId: expected.profileId, deviceId: expected.deviceId, rosterHead: expected.rosterHead, scopes: expected.scopes,
    runtimeId: '1'.repeat(32), nonce, issuedMs: 1_800_000_000_000, expiresMs: 1_800_000_005_000 };
  const seen = [];
  const sockets = new Set();
  let connects = 0;
  let tlsOpened = 0;
  let signingCalls = 0;
  let active = 0;
  let maxActive = 0;
  let failure;
  let injectedSocket;
  function reply(response, status, body, additionalHeaders = {}) {
    const encoded = Buffer.from(JSON.stringify(body));
    response.writeHead(status, { 'Content-Type': 'application/json', 'Content-Length': encoded.length, ...additionalHeaders });
    response.end(encoded);
  }
  const server = https.createServer({ key, cert, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3' }, async (request, response) => {
    try {
      active++;
      maxActive = Math.max(active, maxActive);
      assert.equal(request.httpVersion, '1.1');
      assert.equal(request.method, 'POST');
      assert.equal(request.url, '/api/dm/v1/mailbox');
      const chunks = [];
      for await (const chunk of request) chunks.push(chunk);
      const input = JSON.parse(Buffer.concat(chunks));
      seen.push(input);
      switch (input.op) {
        case 'begin':
          assert.equal(request.headers.authorization, undefined);
          assert.deepEqual(input, { op: 'begin', profileId: expected.profileId, deviceId: expected.deviceId,
            rosterHead: expected.rosterHead, scopes: expected.scopes });
          reply(response, 200, { challenge: mutateChallenge(challenge) });
          break;
        case 'finish':
          assert.equal(request.headers.authorization, undefined);
          assert.deepEqual(input, { op: 'finish', nonce, signature });
          reply(response, 200, { credential: token });
          break;
        default:
          assert.equal(request.headers.authorization === 'Bearer ' + token, true);
          if (await onOperation(input, response, reply)) break;
          await delay(5);
          if (input.op === 'submit') reply(response, 200, { sequence: '9223372036854775807' });
          else if (input.op === 'fetch') reply(response, 200, { ciphertext: bytes.toString('base64'), expiresAtMs: destination.expiresAtMs });
          else {
            assert.equal(input.op, 'acknowledge');
            reply(response, 200, { ok: true });
          }
      }
    } catch (error) {
      failure = error;
      response.destroy();
    } finally {
      active--;
    }
  });
  server.on('secureConnection', socket => {
    connects++;
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  const origin = 'https://127.0.0.1:' + server.address().port;
  t.after(async () => {
    injectedSocket?.destroy();
    for (const socket of sockets) socket.destroy();
    await new Promise(resolve => server.close(resolve));
    assert.equal(failure, undefined);
  });
  return {
    seen, expected,
    counts: () => ({ connects, tlsOpened, signingCalls, maxActive }),
    async open(options = {}) {
      return openRelayMailbox({ origin, expected, async signChallenge(input) {
        signingCalls++;
        assert.equal(input.socket, injectedSocket);
        assert.deepEqual(input.expected, expected);
        assert.deepEqual(input.challenge, challenge);
        return { nonce, signature };
      }, async openTLS(selectedOrigin, _fingerprint, { signal }) {
        assert.equal(selectedOrigin, origin);
        tlsOpened++;
        const socket = tls.connect({ host: '127.0.0.1', port: server.address().port, rejectUnauthorized: false,
          minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', signal });
        injectedSocket = socket;
        await once(socket, 'secureConnect');
        return { socket, origin };
      }, ...options });
    },
  };
}

test('authenticates and serializes the mailbox on one pinned HTTP/1.1 socket', async t => {
  const relay = await fixture(t);
  const mailbox = await relay.open();
  const submitted = Buffer.from(bytes);
  const sequence = mailbox.submit({ ...destination, ciphertext: submitted });
  submitted.fill(0);
  const fetched = mailbox.fetch(address);
  const ack = mailbox.acknowledge(address, digest);
  assert.deepEqual(await Promise.all([sequence, fetched, ack]), [
    '9223372036854775807', { ciphertext: bytes, expiresAtMs: destination.expiresAtMs }, undefined,
  ]);
  assert.deepEqual(relay.seen.slice(2), [
    { op: 'submit', ...destination, ciphertext: bytes.toString('base64') },
    { op: 'fetch', ...address },
    { op: 'acknowledge', ...address, digest },
  ]);
  assert.deepEqual(relay.counts(), { connects: 1, tlsOpened: 1, signingCalls: 1, maxActive: 1 });
  mailbox.close();
  mailbox.close();
  await assert.rejects(mailbox.fetch(address), closed);
  assert.equal(relay.seen.length, 5);
});

test('a framed denial stays generic and does not prevent a following operation', async t => {
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op !== 'fetch') return false;
    reply(response, 403, { error: 'denied' });
    return true;
  });
  const mailbox = await relay.open();
  await assert.rejects(mailbox.fetch(address), denied);
  assert.equal(await mailbox.acknowledge(address, digest), undefined);
  assert.equal(relay.counts().connects, 1);
  mailbox.close();
});

test('fails closed for redirects, unsolicited response shape, oversized replies and interrupted streams', async t => {
  const scenarios = [
    ['redirect', protocol, (response, reply) => reply(response, 302, {}, { Location: 'https://127.0.0.1:1/' })],
    ['saturation', protocol, (response, reply) => reply(response, 503, { error: 'unavailable' }, { Connection: 'close' })],
    ['remote error detail', protocol, (response, reply) => reply(response, 403, { error: 'unexpected detail' })],
    ['noncanonical base64', protocol, (response, reply) => reply(response, 200, { ciphertext: 'AQI', expiresAtMs: 1 })],
    ['oversized response', protocol, (response, reply) => reply(response, 200, { ciphertext: 'A'.repeat(400_000), expiresAtMs: 1 })],
    ['extra property', protocol, (response, reply) => reply(response, 200, { ciphertext: 'AQ==', expiresAtMs: 1, extra: 1 })],
    ['duplicate property', protocol, response => {
      const body = '{"ciphertext":"AQ==","ciphertext":"Ag==","expiresAtMs":1}';
      response.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': body.length });
      response.end(body);
    }],
    ['truncated response', closed, response => {
      response.writeHead(200, { 'Content-Type': 'application/json', 'Content-Length': '500' });
      response.write('{"ciphertext":');
      response.destroy();
    }],
  ];
  for (const [name, error, fault] of scenarios) {
    await t.test(name, async t => {
      const relay = await fixture(t, (_input, response, reply) => { fault(response, reply); return true; });
      const mailbox = await relay.open();
      await assert.rejects(mailbox.fetch(address), error);
      await assert.rejects(mailbox.fetch(address), closed);
      assert.deepEqual(relay.seen.map(input => input.op), ['begin', 'finish', 'fetch']);
      assert.equal(relay.counts().connects, 1);
      assert.equal(relay.counts().tlsOpened, 1);
    });
  }
});

test('invalid local operations send no bytes and cancellation closes the existing socket', async t => {
  const relay = await fixture(t);
  const controller = new AbortController();
  const mailbox = await relay.open({ signal: controller.signal });
  await assert.rejects(mailbox.submit({ ...destination, ciphertext: Buffer.alloc(256 * 1024 + 1) }), invalid);
  await assert.rejects(mailbox.fetch({ ...address, senderDeviceId: 'wrong-device' }), invalid);
  await assert.rejects(mailbox.acknowledge(address, 'wrong-digest'), invalid);
  assert.deepEqual(relay.seen.map(input => input.op), ['begin', 'finish']);
  controller.abort();
  await assert.rejects(mailbox.fetch(address), closed);
  assert.equal(relay.counts().connects, 1);
});

test('the exact raw ciphertext byte ceiling works in both directions', async t => {
  const ceiling = Buffer.alloc(256 * 1024, 0xa5);
  const encoded = ceiling.toString('base64');
  const relay = await fixture(t, (input, response, reply) => {
    if (input.op === 'submit') assert.equal(input.ciphertext === encoded, true);
    if (input.op !== 'fetch') return false;
    reply(response, 200, { ciphertext: encoded, expiresAtMs: destination.expiresAtMs });
    return true;
  });
  const mailbox = await relay.open();
  assert.equal(await mailbox.submit({ ...destination, ciphertext: ceiling }), '9223372036854775807');
  assert.deepEqual(await mailbox.fetch(address), { ciphertext: ceiling, expiresAtMs: destination.expiresAtMs });
  assert.equal(relay.counts().connects, 1);
  mailbox.close();
});

test('substituted begin challenge never reaches the trusted signer', async t => {
  const relay = await fixture(t, () => false, value => ({ ...value, rosterHead: hexId('9') }));
  await assert.rejects(relay.open(), protocol);
  assert.deepEqual(relay.seen.map(input => input.op), ['begin']);
  assert.equal(relay.counts().signingCalls, 0);
  assert.equal(relay.counts().tlsOpened, 1);
});

test('pending mailbox operations are bounded while the peer stalls', { timeout: 3000 }, async t => {
  const reached = Promise.withResolvers();
  const release = Promise.withResolvers();
  const relay = await fixture(t, async input => {
    assert.equal(input.op, 'fetch');
    reached.resolve();
    await release.promise;
    return false;
  });
  const mailbox = await relay.open();
  const queued = Array.from({ length: 8 }, () => mailbox.fetch(address));
  const finished = Promise.all(queued);
  try {
    await reached.promise;
    await assert.rejects(mailbox.fetch(address), { code: 'DM_RELAY_MAILBOX_BUSY' });
    assert.deepEqual(relay.seen.map(input => input.op), ['begin', 'finish', 'fetch']);
  } finally {
    release.resolve();
  }
  assert.equal((await finished).length, 8);
  assert.equal(relay.counts().maxActive, 1);
  assert.equal(relay.counts().connects, 1);
  mailbox.close();
});

test('passes the raw origin to the strict connector and rejects a wrong TLS pin before HTTP', async t => {
  const relay = await fixture(t);
  const fingerprint = hexId('0');
  await assert.rejects(relay.open({ expected: { ...relay.expected, fingerprint } }), closed);
  assert.deepEqual(relay.seen, []);

  const raw = 'https://relay.invalid/./';
  let supplied;
  await assert.rejects(openRelayMailbox({ origin: raw, expected: relay.expected, signChallenge() {
    assert.fail('failed connection must not sign');
  }, openTLS(origin) {
    supplied = origin;
    throw new Error('fixture connector denied dot segment');
  } }), closed);
  assert.equal(supplied, raw);
});
