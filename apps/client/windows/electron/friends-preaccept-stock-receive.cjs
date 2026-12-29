'use strict';

const { createHash } = require('node:crypto');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { createPreacceptSignalReceiver, commitPreacceptEventAndReceipt,
  readCommittedPreacceptReceiptFromTransaction } = require('./friends-preaccept-receive.cjs');

const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const exact = (value, fields) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const pendingFields = ['senderId', 'senderDeviceId', 'requestId', 'eventId', 'expiresAtMs'];

// Operates on one bounded pending item from the authenticated pinned mailbox.
// The caller owns the current route/roster lease and chooses the exact Signal
// peer. No transport ACK occurs until the protected local result and its
// identical reverse receipt have both survived a Relay handoff.
async function receiveExactPreacceptEvent({ mailbox, pending, storage, scope, devices, api, local, peer,
  localRoot, senderRoot, peerDeviceKey, peerRosterHead,
  policy, maximumRequests, withCurrent, requireCurrent, signal,
  now = Date.now, openAndSeal }) {
  if (!mailbox?.supportsPreacceptEvents || !exact(pending, pendingFields) ||
      ![pending.senderId, pending.senderDeviceId, pending.requestId, pending.eventId].every(hex) ||
      pending.senderId !== scope?.peerProfileId || pending.senderDeviceId !== scope?.peerDeviceId ||
      pending.requestId !== scope?.requestId || !Number.isSafeInteger(pending.expiresAtMs) ||
      typeof storage?.transaction !== 'function' || typeof devices?.usePreacceptReceiptSigner !== 'function' ||
      typeof withCurrent !== 'function' || typeof requireCurrent !== 'function' ||
      !['fetchOpaqueFriendEvent', 'submitOpaqueFriendReceipt', 'ackOpaqueFriendEvent'].every(
        name => typeof mailbox[name] === 'function') || !requireCurrent()) return { status: 'unavailable' };

  const receiver = openAndSeal ?? (api && local && peer ? createPreacceptSignalReceiver({ api, local, peer }) : null);
  if (typeof receiver !== 'function') return { status: 'unavailable' };

  const pairs = new FriendsPairStore({ storage, localProfileId: scope.localProfileId });
  async function currentHandoff(work) {
    const result = await withCurrent(async current => {
      if (typeof current !== 'function' || !current() || !requireCurrent()) return false;
      return work(current);
    });
    if (result !== true) throw new Error('Preaccept route authority changed before handoff');
  }
  const beforeFetch = start => currentHandoff(current => storage.transaction(async tx => {
    const snapshot = await pairs.readPairFromTransaction(tx, scope.localProfileId, scope.peerProfileId);
    const row = snapshot?.pair.requests.find(item => item.requestId === scope.requestId &&
      item.senderProfileId === scope.peerProfileId && item.recipientProfileId === scope.localProfileId);
    if (!snapshot || snapshot.pair.blocked || !row || !current() || !requireCurrent() ||
        now() >= pending.expiresAtMs) return false;
    start();
    return true;
  }));
  const fetched = await mailbox.fetchOpaqueFriendEvent({ senderId: pending.senderId,
    envelopeId: pending.eventId }, { signal, withSend: beforeFetch });
  if (!Buffer.isBuffer(fetched?.ciphertext) || fetched.ciphertext.length < 2 ||
      fetched.ciphertext.length > 3072 || fetched.expiresAtMs !== pending.expiresAtMs) {
    return { status: 'unavailable' };
  }
  const ciphertext = Buffer.from(fetched.ciphertext);
  try {
    const outcome = await withCurrent(current => devices.usePreacceptReceiptSigner({
      profileId: scope.localProfileId, deviceId: scope.localDeviceId,
      requireCurrent: () => current() && requireCurrent(), signal,
      work: ({ localDeviceKey, signReceipt }) => commitPreacceptEventAndReceipt({ storage, scope,
        eventId: pending.eventId, expiresAtMs: pending.expiresAtMs, ciphertext,
        localRoot, senderRoot, localDeviceKey, openAndSeal: receiver, signReceipt,
        verifyRecipientDevice: () => ({ authoritative: true, deviceId: scope.localDeviceId,
          deviceKey: localDeviceKey }),
        verifySenderDevice: () => ({ authoritative: true, deviceId: scope.peerDeviceId,
          deviceKey: peerDeviceKey, rosterHead: peerRosterHead }),
        checkpoint: devices.createPreacceptDecisionCheckpoint?.(),
        requireCurrent: () => current() && requireCurrent(), policy, maximumRequests, now }),
    }));
    if (!['committed', 'already-committed'].includes(outcome?.status)) return outcome ?? { status: 'unavailable' };
    const packet = outcome.packet;
    const beforeReceipt = start => currentHandoff(current => storage.transaction(async tx => {
      const saved = await readCommittedPreacceptReceiptFromTransaction(tx, scope, pending.eventId);
      if (!saved || saved.recipientId !== packet.recipientId ||
          saved.recipientDeviceId !== packet.recipientDeviceId || saved.requestId !== packet.requestId ||
          saved.envelopeId !== packet.envelopeId || saved.expiresAtMs !== packet.expiresAtMs ||
          !saved.ciphertext.equals(packet.ciphertext) || !current() || !requireCurrent() ||
          now() >= packet.expiresAtMs) return false;
      start();
      return true;
    }));
    await mailbox.submitOpaqueFriendReceipt(packet, { signal, withSend: beforeReceipt });
    const digest = createHash('sha256').update(ciphertext).digest('hex');
    const beforeAck = start => currentHandoff(current => {
      if (!current() || !requireCurrent() || now() >= pending.expiresAtMs) return false;
      start();
      return true;
    });
    await mailbox.ackOpaqueFriendEvent({ senderId: pending.senderId, envelopeId: pending.eventId,
      digest }, { signal, withSend: beforeAck });
    return { status: outcome.status, receiptPublished: true, transportAcknowledged: true };
  } finally { ciphertext.fill(0); }
}

module.exports = { receiveExactPreacceptEvent };
