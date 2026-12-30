'use strict';

const { listStagedPreacceptEvents } = require('./friends-preaccept-event-outbox.cjs');

const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const maxPageItems = 32;

// One page per invocation. A future stock scheduler must continue polling
// independently of decrypted kind and local terminal state until the public
// original expiry. A result from one page never claims global withdrawal.
async function pollPreacceptPage({ mailbox, direction, cursor = null, scope, storage,
  receive, requireCurrent, withCurrent, signal, now = Date.now }) {
  if (!mailbox?.supportsPreacceptEvents || !['event', 'receipt'].includes(direction) ||
      (cursor !== null && !hex(cursor)) || typeof receive !== 'function' ||
      typeof requireCurrent !== 'function' || typeof withCurrent !== 'function' ||
      typeof storage?.transaction !== 'function' || !requireCurrent() ||
      typeof mailbox[direction === 'event' ? 'pendingOpaqueFriendEvents' :
        'pendingOpaqueFriendReceipts'] !== 'function') return { status: 'unavailable' };

  const poll = direction === 'event' ? mailbox.pendingOpaqueFriendEvents.bind(mailbox) :
    mailbox.pendingOpaqueFriendReceipts.bind(mailbox);
  const page = await poll(cursor, { signal, withSend: start => withCurrent(current => {
    if (typeof current !== 'function' || !current() || !requireCurrent()) return false;
    start();
    return true;
  }) });
  if (!Array.isArray(page?.items) || page.items.length > maxPageItems ||
      !(page.nextCursor === null || hex(page.nextCursor)) ||
      (cursor !== null && page.nextCursor === cursor)) {
    throw new Error('Invalid bounded preaccept page');
  }
  const eventOwner = new Map();
  if (direction === 'receipt') {
    const { peerDeviceId: _peerDeviceId, ...outboxScope } = scope;
    const staged = await listStagedPreacceptEvents({ storage, scope: outboxScope, requireCurrent, now });
    try {
      for (const row of staged) for (const packet of row.packets) {
        if (eventOwner.has(packet.envelopeId)) throw new Error('Duplicate protected preaccept event');
        eventOwner.set(packet.envelopeId, { logicalId: row.logicalId,
          deviceId: packet.recipientDeviceId, expiresAtMs: packet.expiresAtMs });
      }
    } finally {
      for (const row of staged) for (const packet of row.packets) packet.ciphertext.fill(0);
    }
  }
  let processed = 0;
  for (const pending of page.items) {
    if (!requireCurrent()) throw new Error('Preaccept authority changed during poll');
    if (pending?.senderId !== scope.peerProfileId || pending.senderDeviceId !== scope.peerDeviceId ||
        now() >= pending.expiresAtMs) continue;
    let result;
    if (direction === 'event') {
      if (pending.requestId !== scope.requestId) continue;
      result = await receive({ pending });
    } else {
      const owner = eventOwner.get(pending.requestId);
      if (!owner || owner.deviceId !== pending.senderDeviceId ||
          owner.expiresAtMs !== pending.expiresAtMs) continue;
      result = await receive({ pending, logicalId: owner.logicalId });
    }
    if (!['committed', 'already-committed'].includes(result?.status) ||
        result.transportAcknowledged !== true) {
      return { status: 'deferred', processed, nextCursor: cursor };
    }
    processed++;
  }
  return { status: 'page', processed, nextCursor: page.nextCursor };
}

module.exports = { pollPreacceptPage };
