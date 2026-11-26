'use strict';

const { createHash, createPublicKey, verify } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');

function friendsProfileIdForRoot(profileKey) {
  if (typeof profileKey !== 'string' || profileKey.length !== 43) return null;
  const bytes = Buffer.from(profileKey, 'base64url');
  if (bytes.length !== 32 || bytes.toString('base64url') !== profileKey) return null;
  return createHash('sha256').update(signatureFrame('pawtalk-friends-profile-id-v1', profileKey)).digest('hex');
}

function verifyFriendsRootSignature(profileKey, bytes, signature) {
  if (friendsProfileIdForRoot(profileKey) === null || !Buffer.isBuffer(signature) || signature.length !== 64) return false;
  try {
    const key = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: profileKey } });
    return verify(null, bytes, key, signature);
  } catch {
    return false;
  }
}

module.exports = { friendsProfileIdForRoot, verifyFriendsRootSignature };
