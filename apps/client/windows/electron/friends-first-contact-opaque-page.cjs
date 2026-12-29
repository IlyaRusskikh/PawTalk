'use strict';

const { stageOpaqueWithdrawal } = require('./friends-first-contact-v2-inbox.cjs');
const { findFirstContactReturnFromTransaction } = require('./friends-first-contact-return.cjs');

const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const maxPage = 16;

// Store unopened generic preaccept packets before the first-contact request.
// No transport ACK or application receipt is emitted here: either requires
// an authenticated outcome after the original request has been decrypted.
async function processEarlyOpaquePage({ mailbox, storage, localProfileId, localDeviceId,
  relayId, generationId, receiveKnown = false,
  cursor = null, signal, requireCurrent, withSend, now = Date.now }) {
  if (!mailbox?.supportsPreacceptEvents || typeof mailbox.pendingOpaqueFriendEvents !== 'function' ||
      typeof mailbox.fetchOpaqueFriendEvent !== 'function') return { nextCursor: null, staged: 0, known: [] };
  if (![localProfileId, localDeviceId].every(hex) || typeof storage?.transaction !== 'function' ||
      typeof requireCurrent !== 'function' || typeof withSend !== 'function' ||
      (receiveKnown && ![relayId, generationId].every(hex)) ||
      (cursor !== null && !hex(cursor))) throw new Error('Invalid early opaque receiver');
  const guard = { signal, withSend };
  if (!requireCurrent()) return { nextCursor: null, staged: 0, known: [] };
  const page = await mailbox.pendingOpaqueFriendEvents(cursor, guard);
  if (!Array.isArray(page?.items) || page.items.length > maxPage ||
      (page.nextCursor !== null && !hex(page.nextCursor))) throw new Error('Invalid early opaque page');
  let staged = 0;
  const known = [];
  for (const item of page.items) {
    if (![item.senderId, item.senderDeviceId, item.requestId, item.eventId].every(hex) ||
        item.senderId === localProfileId || !Number.isSafeInteger(item.expiresAtMs) ||
        !requireCurrent()) throw new Error('Invalid early opaque item');
    if (receiveKnown) {
      const locator = await storage.transaction(tx => findFirstContactReturnFromTransaction(tx, {
        direction: 'incoming', localProfileId, localDeviceId, peerProfileId: item.senderId,
        requestId: item.requestId }, now()));
      if (locator && locator.peerDeviceId === item.senderDeviceId &&
          locator.route?.relayId === relayId && locator.route?.generationId === generationId) {
        known.push(item);
        continue;
      }
    }
    const fetched = await mailbox.fetchOpaqueFriendEvent({ senderId: item.senderId,
      envelopeId: item.eventId }, guard);
    if (!Buffer.isBuffer(fetched?.ciphertext) || fetched.expiresAtMs !== item.expiresAtMs ||
        !requireCurrent()) throw new Error('Invalid early opaque ciphertext');
    const ciphertext = Buffer.from(fetched.ciphertext);
    try {
      const result = await stageOpaqueWithdrawal({ storage, localProfileId, localDeviceId,
        senderProfileId: item.senderId, senderDeviceId: item.senderDeviceId,
        requestId: item.requestId, eventId: item.eventId, expiresAtMs: item.expiresAtMs,
        ciphertext, requireCurrent, now });
      if (result.status === 'staged') staged++;
      else if (!['capacity', 'duplicate'].includes(result.status)) throw new Error('Early opaque stage refused');
    } finally { ciphertext.fill(0); }
  }
  return { nextCursor: page.nextCursor, staged, known };
}

module.exports = { processEarlyOpaquePage };
