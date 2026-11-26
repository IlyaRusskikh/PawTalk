'use strict';

const assert = require('node:assert/strict');
const { createPrivateKey, generateKeyPairSync } = require('node:crypto');
const { once } = require('node:events');
const { readFileSync } = require('node:fs');
const { connect } = require('node:tls');
const { signRelayDeviceChallenge } = require('../electron/dm-relay-session.cjs');

const frameLimit = 2048;

function readFrame(socket) {
  return new Promise((resolve, reject) => {
    let buffer = Buffer.alloc(0);
    function fail(error) {
      cleanup();
      reject(error);
    }
    function end() {
      fail(new Error('fixture TLS socket closed before receiving a frame'));
    }
    function cleanup() {
      socket.off('data', data);
      socket.off('error', fail);
      socket.off('end', end);
    }
    function data(chunk) {
      if (buffer.length + chunk.length > frameLimit) {
        fail(new Error('fixture TLS frame exceeded its byte limit'));
        return;
      }
      buffer = Buffer.concat([buffer, chunk]);
      const newline = buffer.indexOf(0x0a);
      if (newline < 0) return;
      if (newline !== buffer.length - 1) {
        fail(new Error('unexpected extra fixture TLS data'));
        return;
      }
      cleanup();
      try {
        resolve(JSON.parse(buffer.toString('utf8')));
      } catch (error) {
        reject(error);
      }
    }
    socket.on('data', data);
    socket.once('error', fail);
    socket.once('end', end);
  });
}

function openFixtureConnection(port, ca) {
  const socket = connect({
    host: '127.0.0.1', port, ca, rejectUnauthorized: true, minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3'
  });
  socket.setTimeout(10_000, () => socket.destroy(new Error('fixture TLS socket timed out')));
  socket.on('error', () => {});
  return socket;
}

async function exchangeProof(socket, proof, accepted) {
  const response = readFrame(socket);
  socket.write(JSON.stringify(proof) + '\n');
  assert.deepEqual(await response, { accepted });
}

async function main() {
  const { port, certPem, deviceKey, expected } = JSON.parse(readFileSync(0, 'utf8'));
  const keyBytes = Buffer.from(deviceKey, 'base64');
  let key;
  try {
    key = createPrivateKey({ key: keyBytes, format: 'der', type: 'pkcs8' });
  } finally {
    keyBytes.fill(0);
  }

  const original = openFixtureConnection(port, certPem);
  let other;
  try {
    await once(original, 'secureConnect');
    other = openFixtureConnection(port, certPem);
    await once(other, 'secureConnect');
    assert.equal(original.getProtocol(), 'TLSv1.3');
    assert.equal(other.getProtocol(), 'TLSv1.3');
    const challenge = await readFrame(original);
    const options = {
      socket: original, expected, challenge, deviceKey: key, maxChallengeMs: 10_000, maxClockSkewMs: 5_000
    };

    for (const [name, overrides] of [
      ['mismatched pin', { expected: { ...expected, fingerprint: '0'.repeat(64) } }],
      ['changed roster', { challenge: { ...challenge, rosterHead: '1'.repeat(64) } }],
      ['changed generation', { challenge: { ...challenge, generationId: '1'.repeat(64) } }],
      ['expanded scopes', { challenge: { ...challenge, scopes: challenge.scopes | 2 } }],
      ['expired challenge', { clock: () => challenge.expiresMs }],
      ['wrong private key', { deviceKey: generateKeyPairSync('ed25519').privateKey }]
    ]) {
      await assert.rejects(async () => signRelayDeviceChallenge({ ...options, ...overrides }), name);
    }

    const proof = await signRelayDeviceChallenge(options);
    await exchangeProof(other, proof, false);
    await exchangeProof(original, proof, true);
    await exchangeProof(original, proof, false);
  } finally {
    original.destroy();
    other?.destroy();
  }
}

main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
