'use strict';

const assert = require('node:assert/strict');
const { createHash, createPrivateKey } = require('node:crypto');
const { once } = require('node:events');
const { readFileSync } = require('node:fs');
const { connect } = require('node:tls');
const { openRelayMailbox } = require('../electron/dm-relay-mailbox.cjs');
const { signRelayDeviceChallenge } = require('../electron/dm-relay-session.cjs');

const deny = error => error.code === 'DM_RELAY_MAILBOX_DENIED';
const digest = bytes => createHash('sha256').update(bytes).digest('hex');

async function main() {
  const fixture = JSON.parse(readFileSync(0, 'utf8'));
  const { origin, certPem, envelopeId, expiresAtMs } = fixture;
  const endpoint = new URL(origin);
  assert.equal(endpoint.protocol, 'https:');
  assert.equal(endpoint.hostname, '127.0.0.1');
  const ciphertext = Buffer.from(fixture.ciphertext, 'base64');
  const signal = AbortSignal.timeout(20_000);
  const sessions = [];

  async function openTLS(requestedOrigin, fingerprint, { signal }) {
    assert.equal(requestedOrigin, origin);
    const socket = connect({
      host: endpoint.hostname, port: Number(endpoint.port), ca: certPem, rejectUnauthorized: true,
      minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ALPNProtocols: ['http/1.1'], signal
    });
    try {
      await once(socket, 'secureConnect', { signal });
      assert.equal(socket.getProtocol(), 'TLSv1.3');
      assert.equal(socket.authorized, true);
      assert.equal(digest(socket.getPeerCertificate().raw), fingerprint);
      return { socket, origin };
    } catch (error) {
      socket.destroy();
      throw error;
    }
  }

  async function open(device) {
    const encoded = Buffer.from(device.deviceKey, 'base64');
    let deviceKey;
    try {
      deviceKey = createPrivateKey({ key: encoded, type: 'pkcs8', format: 'der' });
    } finally {
      encoded.fill(0);
    }
    const client = await openRelayMailbox({
      origin, expected: device.expected, signal, openTLS,
      signChallenge: input => signRelayDeviceChallenge({ ...input, deviceKey })
    });
    sessions.push(client);
    return client;
  }

  try {
    const sender = await open(fixture.sender);
    const recipient = await open(fixture.recipient);
    const sibling = await open(fixture.sibling);
    const key = {
      senderId: fixture.sender.expected.profileId, senderDeviceId: fixture.sender.expected.deviceId, envelopeId
    };
    const submission = {
      recipientId: fixture.recipient.expected.profileId, recipientDeviceId: fixture.recipient.expected.deviceId,
      envelopeId, expiresAtMs, ciphertext
    };
    const sequence = await sender.submit(submission);
    assert.equal(sequence, '41');
    assert.equal(await sender.submit({ ...submission, ciphertext: Buffer.from(ciphertext) }), sequence);

    const empty = { items: [], nextCursor: null };
    await assert.rejects(sender.pending(null), deny);
    assert.deepEqual(await sibling.pending(null), empty);
    assert.deepEqual(await recipient.pending(null), { items: [{ ...key, expiresAtMs }], nextCursor: null });

    const ciphertextDigest = digest(ciphertext);
    await assert.rejects(sibling.fetch(key), deny);
    await assert.rejects(sibling.acknowledge(key, ciphertextDigest), deny);
    assert.deepEqual(await recipient.fetch(key), { ciphertext, expiresAtMs });
    await assert.rejects(recipient.acknowledge(key, digest(Buffer.from('different synthetic packet'))), deny);
    assert.deepEqual(await recipient.fetch(key), { ciphertext, expiresAtMs });
    await recipient.acknowledge(key, ciphertextDigest);
    await recipient.acknowledge(key, ciphertextDigest);
    assert.deepEqual(await recipient.pending(null), empty);
    await assert.rejects(recipient.fetch(key), deny);
    assert.equal(await sender.submit(submission), sequence);
  } finally {
    await Promise.allSettled(sessions.map(client => client.close()));
  }
}

main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
