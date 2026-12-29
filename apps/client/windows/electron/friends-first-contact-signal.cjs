'use strict';

const { contactCardLifetimeMs } = require('./friends-contact-exchange.cjs');
const { verifyPrivateContactCard } = require('./friends-contact-card.cjs');
const { snapshotVersionedRequestProof, verifyVersionedRequest } = require('./friends-request-versioned.cjs');
const { verifyFriendsSignalPreKeyProof } = require('./friends-signal-prekey.cjs');
const { buildVerifiedOrdinaryPreKeyBundle } = require('./friends-signal-prekey-bundle.cjs');
const { createDMSignalBinding } = require('./dm-signal-binding.cjs');

const maxFirstContactBytes = 2048;
const identityCardFields = ['version', 'profileId', 'profileRoot', 'issuedAtMs', 'expiresAtMs', 'purpose', 'routes', 'signature'];
const hexId = /^[0-9a-f]{64}$/;

function exactSnapshot(value, fields) {
  if (!value || typeof value !== 'object' || Array.isArray(value) || Object.keys(value).length !== fields.length ||
      !fields.every(field => Object.hasOwn(value, field))) return null;
  return Object.fromEntries(fields.map(field => [field, value[field]]));
}

function createFirstContactSignalSealer({ api, local, device, route, preKeyProof, senderCard,
  senderDeviceKey, senderRosterHead, nowMs }) {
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
    const verified = buildVerifiedOrdinaryPreKeyBundle(api, preKey);
    bundle = verified.bundle;
    bind = createDMSignalBinding({ api, local: sender,
      peer: { profileId: preKey.profileId, deviceId: preKey.deviceId, publicKey: verified.publicKey } });
  } catch {
    return null;
  }

  // Main calls this only while its current route and roster lease is held.
  // Use the same writer for the session advance, ciphertext and request state.
  async function sealPacket({ tx, localProfileId, peerProfileId, envelopeId, proof, expiresAtMs, crossing = false }) {
    const request = snapshotVersionedRequestProof(proof);
    if (!request || localProfileId !== sender.profileId || peerProfileId !== preKey.profileId ||
        request.requestId !== envelopeId || !Number.isSafeInteger(expiresAtMs) ||
        expiresAtMs <= nowMs || expiresAtMs > request.expiresAtMs) throw new Error('Invalid first-contact packet context');
    const verified = await verifyVersionedRequest({
      proof: request, expectedSenderProfileId: sender.profileId, expectedRecipientProfileId: preKey.profileId,
      pinnedSenderRoot: card.profileRoot, nowMs,
      verifySenderDevice: request.version === 2 ? () => ({ authoritative: true,
        deviceId: sender.deviceId, deviceKey: senderDeviceKey,
        rosterHead: senderRosterHead }) : undefined,
      verifyRecipientDevice: () => ({ authoritative: true, deviceId: device.deviceId,
        deviceKey: device.deviceKey }),
    });
    if (verified.status !== 'verified') throw new Error('Invalid first-contact request proof');

    const plaintext = Buffer.from(JSON.stringify({ version: request.version === 2 ? 2 : 1,
      kind: 'friend-request', proof: request, senderCard: card }));
    try {
      if (plaintext.length > maxFirstContactBytes) throw new Error('First-contact packet exceeds size limit');
      const signal = bind(tx);
      // The Relay still requires the addressed claim. A crossed request
      // answers on the existing authenticated session and leaves it in place.
      if (!crossing) await signal.prepareSession(bundle);
      const ciphertext = await signal.encryptMessage({
        senderProfileId: sender.profileId, senderDeviceId: sender.deviceId,
        recipientProfileId: preKey.profileId, recipientDeviceId: preKey.deviceId, envelopeId,
      }, plaintext, { requireWhisper: crossing });
      if (!crossing && ciphertext[0] !== api.CiphertextMessageType.PreKey) {
        throw new Error('First-contact packet must establish a Signal session');
      }
      return ciphertext;
    } finally {
      plaintext.fill(0);
    }
  }
  return Object.freeze(Object.assign(sealPacket, { peerSignalPublicKey: preKey.signalPublicKey }));
}

module.exports = { createFirstContactSignalSealer };
