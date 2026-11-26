'use strict';

const { createPrivateKey } = require('node:crypto');
const { readFileSync } = require('node:fs');
const { signFriendsSignalPreKeyProof } = require('../electron/friends-signal-prekey.cjs');

const { fields, seedHex } = JSON.parse(readFileSync(0, 'utf8'));
if (typeof seedHex !== 'string' || seedHex.length !== 64 || /[^a-f0-9]/.test(seedHex)) {
  throw new Error('Invalid Ed25519 interop fixture');
}
const seed = Buffer.from(seedHex, 'hex');
const encoded = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), seed]);
try {
  const devicePrivateKey = createPrivateKey({ key: encoded, type: 'pkcs8', format: 'der' });
  process.stdout.write(JSON.stringify(signFriendsSignalPreKeyProof({ ...fields, devicePrivateKey })));
} finally {
  seed.fill(0);
  encoded.fill(0);
}
