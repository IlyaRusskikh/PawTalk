'use strict';

const { createHash } = require('node:crypto');
const { readStagedPreacceptEventFromTransaction,
  listStagedPreacceptEvents } = require('./friends-preaccept-event-outbox.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { createPreacceptReceiptSignalOpener,
  commitPreacceptApplicationReceipt } = require('./friends-preaccept-outcome.cjs');

const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const exact = (value, fields) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const receiptFields = ['senderId', 'senderDeviceId', 'requestId', 'envelopeId', 'expiresAtMs'];

async function currentProtectedAudience(tx, storage, scope, saved, allowAccepted = false) {
  if (!saved) return false;
  const snapshot = await new FriendsPairStore({ storage, localProfileId: scope.localProfileId })
    .readPairFromTransaction(tx, scope.localProfileId, scope.peerProfileId);
  if (!snapshot || snapshot.pair.blocked) return false;
  const request = snapshot.pair.requests.find(item => item.requestId === scope.requestId &&
    item.requestDigest === saved.requestDigest && item.senderProfileId === scope.localProfileId &&
    item.recipientProfileId === scope.peerProfileId);
  return Boolean(request && (request.status === 'pending' ||
    (allowAccepted && request.status === 'accepted') ||
    (saved.kind === 'withdraw' && request.status === 'withdrawn' &&
      request.decisionFloor === 'decision-epoch-v2')));
}

async function handoff({ withCurrent, requireCurrent, storage, check, now, expiresAtMs }, start) {
  const result = await withCurrent(async current => {
    if (typeof current !== 'function' || !current() || !requireCurrent() || now() >= expiresAtMs) return false;
    return storage.transaction(async tx => {
      if (!await check(tx) || !current() || !requireCurrent() || now() >= expiresAtMs) return false;
      start();
      return true;
    });
  });
  if (result !== true) throw new Error('Preaccept authority changed before handoff');
}

// Never seals again after an uncertain HTTP result. The protected writer has
// already advanced every Signal session and committed every exact wire packet.
async function sendStagedPreacceptEvent({ mailbox, storage, scope, logicalId, requireCurrent,
  withCurrent, expectedRecipientDeviceId, signal, now = Date.now }) {
  if (!mailbox?.supportsPreacceptEvents || typeof mailbox.submitOpaqueFriendEvent !== 'function' ||
      typeof storage?.transaction !== 'function' || typeof requireCurrent !== 'function' ||
      typeof withCurrent !== 'function' || !hex(logicalId) || !requireCurrent()) {
    return { status: 'unavailable' };
  }
  const staged = await listStagedPreacceptEvents({ storage, scope, requireCurrent, now });
  const row = staged.find(item => item.logicalId === logicalId);
  if (!row || expectedRecipientDeviceId &&
      (row.packets.length !== 1 || row.packets[0].recipientDeviceId !== expectedRecipientDeviceId)) {
    for (const item of staged) for (const packet of item.packets) packet.ciphertext.fill(0);
    return { status: 'unavailable' };
  }
  let sent = 0;
  try {
    for (const packet of row.packets) {
      await mailbox.submitOpaqueFriendEvent(packet, { signal,
        withSend: start => handoff({ withCurrent, requireCurrent, storage, now,
          expiresAtMs: packet.expiresAtMs,
          check: async tx => {
            const saved = await readStagedPreacceptEventFromTransaction(tx, scope, logicalId);
            const found = saved?.packets.find(item => item.envelopeId === packet.envelopeId);
            return await currentProtectedAudience(tx, storage, scope, saved) && found &&
              found.recipientId === packet.recipientId &&
              found.recipientDeviceId === packet.recipientDeviceId && found.requestId === packet.requestId &&
              found.opaqueBearer === packet.opaqueBearer && found.expiresAtMs === packet.expiresAtMs &&
              found.ciphertext === packet.ciphertext.toString('base64url');
          } }, start),
      });
      sent++;
    }
    return { status: 'submitted', count: sent };
  } finally {
    for (const item of staged) for (const packet of item.packets) packet.ciphertext.fill(0);
  }
}

// One reverse item from the same authenticated pinned mailbox. The event ID
// selects a committed audience member; an arbitrary Relay page cannot select
// a different logical operation or expand its audience.
async function receiveExactPreacceptReceipt({ mailbox, pending, storage, scope, logicalId,
  deviceKey, api, local, peer, openPacket, requireCurrent, withCurrent,
  signal, now = Date.now }) {
  if (!mailbox?.supportsPreacceptEvents || !exact(pending, receiptFields) ||
      ![pending.senderId, pending.senderDeviceId, pending.requestId, pending.envelopeId].every(hex) ||
      pending.senderId !== scope?.peerProfileId ||
      !Number.isSafeInteger(pending.expiresAtMs) || pending.expiresAtMs <= now() ||
      !hex(logicalId) || typeof storage?.transaction !== 'function' ||
      typeof requireCurrent !== 'function' || typeof withCurrent !== 'function' || !requireCurrent() ||
      !['fetchOpaqueFriendReceipt', 'ackOpaqueFriendReceipt'].every(name => typeof mailbox[name] === 'function')) {
    return { status: 'unavailable' };
  }
  const opener = openPacket ?? (api && local && peer ?
    createPreacceptReceiptSignalOpener({ api, local, peer }) : null);
  if (typeof opener !== 'function') return { status: 'unavailable' };
  const check = async tx => {
    const saved = await readStagedPreacceptEventFromTransaction(tx, scope, logicalId);
    return await currentProtectedAudience(tx, storage, scope, saved, true) &&
      saved.expiresAtMs === pending.expiresAtMs && saved.packets.some(packet =>
      packet.envelopeId === pending.requestId && packet.recipientDeviceId === pending.senderDeviceId);
  };
  const guard = start => handoff({ withCurrent, requireCurrent, storage, check,
    now, expiresAtMs: pending.expiresAtMs }, start);
  const fetched = await mailbox.fetchOpaqueFriendReceipt({ senderId: pending.senderId,
    requestId: pending.requestId, envelopeId: pending.envelopeId }, { signal, withSend: guard });
  if (!Buffer.isBuffer(fetched?.ciphertext) || fetched.ciphertext.length < 2 ||
      fetched.ciphertext.length > 3072 || fetched.expiresAtMs !== pending.expiresAtMs) {
    return { status: 'unavailable' };
  }
  const ciphertext = Buffer.from(fetched.ciphertext);
  try {
    const result = await commitPreacceptApplicationReceipt({ storage, scope, logicalId,
      eventId: pending.requestId, receiptId: pending.envelopeId,
      senderDeviceId: pending.senderDeviceId, deviceKey, expiresAtMs: pending.expiresAtMs,
      ciphertext, openPacket: opener, requireCurrent, now });
    if (!['committed', 'already-committed'].includes(result?.status)) return result;
    const digest = createHash('sha256').update(ciphertext).digest('hex');
    await mailbox.ackOpaqueFriendReceipt({ senderId: pending.senderId,
      requestId: pending.requestId, envelopeId: pending.envelopeId, digest },
    { signal, withSend: guard });
    return { ...result, transportAcknowledged: true };
  } finally { ciphertext.fill(0); }
}

module.exports = { sendStagedPreacceptEvent, receiveExactPreacceptReceipt };
