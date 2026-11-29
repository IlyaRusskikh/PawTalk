'use strict';

const { verifyFriendsSignalIdentityProof } = require('./friends-signal-identity.cjs');
const { verifyFriendsSignalPreKeyProof } = require('./friends-signal-prekey.cjs');

const signalDevice = 1;

function nativePublicKey(type, encoded, verifiedKey) {
  const bytes = Buffer.from(encoded, 'base64url');
  const key = verifiedKey ?? type.deserialize(bytes);
  if (!Buffer.from(key.serialize()).equals(bytes)) throw new Error('Noncanonical Signal public key');
  return key;
}

// Only call with a proof already verified against the current route and roster.
// Libsignal verifies the protocol signatures when preparing the session.
function buildVerifiedOrdinaryPreKeyBundle(api, preKey, verifiedIdentity) {
  const publicKey = nativePublicKey(api.PublicKey, preKey.signalPublicKey, verifiedIdentity);
  const signed = nativePublicKey(api.PublicKey, preKey.signedPreKeyPublic);
  const ec = nativePublicKey(api.PublicKey, preKey.ecPreKeyPublic);
  const pq = nativePublicKey(api.KEMPublicKey, preKey.pqPreKeyPublic);
  const bundle = api.PreKeyBundle.new(preKey.registrationId, signalDevice, preKey.ecPreKeyId, ec,
    preKey.signedPreKeyId, signed, Buffer.from(preKey.signedPreKeySignature, 'base64url'), publicKey,
    preKey.pqPreKeyId, pq, Buffer.from(preKey.pqPreKeySignature, 'base64url'));
  return Object.freeze({ bundle, publicKey, expiresAtMs: preKey.expiresAtMs });
}

function createFriendsSignalPreKeyBundle({ api, route, device, identityProof, preKeyProof, nowMs }) {
  const preKey = verifyFriendsSignalPreKeyProof({ proof: preKeyProof, route, device, nowMs });
  if (!preKey) return null;
  const identity = verifyFriendsSignalIdentityProof({ api, proof: identityProof, device,
    peerProfileId: preKey.profileId, nowMs });
  if (!identity) return null;
  try {
    return buildVerifiedOrdinaryPreKeyBundle(api, preKey, identity.publicKey);
  } catch {
    return null;
  }
}

module.exports = { buildVerifiedOrdinaryPreKeyBundle, createFriendsSignalPreKeyBundle };
