'use strict';

const { contactCardLifetimeMs } = require('./friends-contact-exchange.cjs');
const { verifyPrivateContactCard } = require('./friends-contact-card.cjs');
const { verifyPrivateFriendRequest } = require('./friends-request-proof.cjs');
const { verifyFriendsSignalPreKeyProof } = require('./friends-signal-prekey.cjs');
const { createDMSignalBinding } = require('./dm-signal-binding.cjs');

const signalDevice = 1;
const maxFirstContactBytes = 2048;
const requestFields = ['requestId', 'senderProfileId', 'senderRoot', 'recipientProfileId',
  'issuedAtMs', 'expiresAtMs', 'signature'];
const identityCardFields = ['version', 'profileId', 'profileRoot', 'issuedAtMs', 'expiresAtMs', 'purpose', 'routes', 'signature'];
const hexId = /^[0-9a-f]{64}$/;

function exactSnapshot(value, fields) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== fields.length ||
      !fields.every(field => Object.hasOwn(value, field))) return null;
  return Object.fromEntries(fields.map(field => [field, value[field]]));
}

function nativePublicKey(type, encoded) {
  const bytes = Buffer.from(encoded, 'base64url');
  const key = type.deserialize(bytes);
  if (!Buffer.from(key.serialize()).equals(bytes)) throw new Error('Noncanonical Signal public key');
  return key;
}

function createFirstContactSignalSealer({ api, local, device, route, preKeyProof, senderCard, nowMs }) {
  const sender = { profileId: local?.profileId, deviceId: local?.deviceId, registrationId: local?.registrationId };
  const card = exactSnapshot(senderCard, identityCardFields);
  if (!card || card.purpose !== 'identity-only' || !Array.isArray(card.routes) || card.routes.length !== 0 ||
      typeof sender.deviceId !== 'string' || sender.deviceId.length !== 64 || !hexId.test(sender.deviceId) ||
      !Number.isInteger(sender.registrationId) || sender.registrationId < 0 || sender.registrationId > 0x3fff) return null;
  card.routes = [];
  const verifiedCard = verifyPrivateContactCard({
    card, expectedProfileId: sender.profileId, pinnedRoot: null, nowMs, maxLifetimeMs: contactCardLifetimeMs,
  });
  if (verifiedCard.status !== 'verified-card') return null;
  const preKey = verifyFriendsSignalPreKeyProof({ proof: preKeyProof, route, device, nowMs });
  if (!preKey || preKey.profileId === sender.profileId) return null;

  let bind;
  let bundle;
  try {
    const identity = nativePublicKey(api.PublicKey, preKey.signalPublicKey);
    const signed = nativePublicKey(api.PublicKey, preKey.signedPreKeyPublic);
    const ec = nativePublicKey(api.PublicKey, preKey.ecPreKeyPublic);
    const pq = nativePublicKey(api.KEMPublicKey, preKey.pqPreKeyPublic);
    bundle = api.PreKeyBundle.new(preKey.registrationId, signalDevice, preKey.ecPreKeyId, ec, preKey.signedPreKeyId,
      signed, Buffer.from(preKey.signedPreKeySignature, 'base64url'), identity,
      preKey.pqPreKeyId, pq, Buffer.from(preKey.pqPreKeySignature, 'base64url'));
    bind = createDMSignalBinding({ api, local: sender,
      peer: { profileId: preKey.profileId, deviceId: preKey.deviceId, publicKey: identity } });
  } catch {
    return null;
  }

  // Main calls this only while its current route and roster lease is held.
  // Use the same writer for the session advance, ciphertext and request state.
  async function sealPacket({ tx, localProfileId, peerProfileId, envelopeId, proof, expiresAtMs }) {
    const request = exactSnapshot(proof, requestFields);
    if (!request || localProfileId !== sender.profileId || peerProfileId !== preKey.profileId ||
        request.requestId !== envelopeId || !Number.isSafeInteger(expiresAtMs) ||
        expiresAtMs <= nowMs || expiresAtMs > request.expiresAtMs) throw new Error('Invalid first-contact packet context');
    const verified = await verifyPrivateFriendRequest({
      proof: request, expectedSenderProfileId: sender.profileId, expectedRecipientProfileId: preKey.profileId,
      pinnedSenderRoot: card.profileRoot, nowMs,
    });
    if (verified.status !== 'verified') throw new Error('Invalid first-contact request proof');

    const plaintext = Buffer.from(JSON.stringify({ version: 1, kind: 'friend-request', proof: request, senderCard: card }));
    try {
      if (plaintext.length > maxFirstContactBytes) throw new Error('First-contact packet exceeds size limit');
      const signal = bind(tx);
      await signal.prepareSession(bundle);
      const ciphertext = await signal.encryptMessage({
        senderProfileId: sender.profileId, senderDeviceId: sender.deviceId,
        recipientProfileId: preKey.profileId, recipientDeviceId: preKey.deviceId, envelopeId,
      }, plaintext);
      if (ciphertext[0] !== api.CiphertextMessageType.PreKey) throw new Error('First-contact packet must establish a Signal session');
      return ciphertext;
    } finally {
      plaintext.fill(0);
    }
  }
  return Object.freeze(Object.assign(sealPacket, { peerSignalPublicKey: preKey.signalPublicKey }));
}

module.exports = { createFirstContactSignalSealer };
