'use strict';

const { createFriendsTypingProtectedPendingProbe } = require('./friends-typing-priority-scheduler.cjs');
const { hasPendingOutgoingDMTextFromTransaction } = require('./dm-outgoing-text.cjs');
const { listPendingFriendsTextFromTransaction } = require('./friends-pending-text.cjs');
const { hasPendingFriendsFileIntentFromTransaction } = require('./dm-outgoing-file-intent.cjs');
const { hasPendingDMReadReceiptFromTransaction } = require('./dm-read-receipt-outbox.cjs');

const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);

// A read-only stock snapshot. The caller must additionally prove that these
// exact worker scopes still belong to the same active profile after the read.
function createFriendsTypingStockPendingProbe({ storage, profileId, deviceId, interactiveOutbox, now = Date.now }) {
  if (typeof storage?.transaction !== 'function' || !id(profileId) || !id(deviceId) ||
      typeof interactiveOutbox?.hasPendingFromTransaction !== 'function' || typeof now !== 'function') {
    throw new Error('Typing ordinary queue scope unavailable');
  }
  return requested => {
    const nowMs = now();
    if (!Number.isSafeInteger(nowMs) || nowMs <= 0) throw new Error('Typing ordinary queue time unavailable');
    return createFriendsTypingProtectedPendingProbe({ storage,
    async text(tx) {
      return await hasPendingOutgoingDMTextFromTransaction(tx, { storage, senderProfileId: profileId,
        senderDeviceId: deviceId, nowMs }) ||
        (await listPendingFriendsTextFromTransaction(tx, { localProfileId: profileId, localDeviceId: deviceId })).length > 0;
    },
    interactive: tx => interactiveOutbox.hasPendingFromTransaction(tx),
    file: tx => hasPendingFriendsFileIntentFromTransaction(tx, { profileId, deviceId }),
    receipt: tx => hasPendingDMReadReceiptFromTransaction(tx, { senderProfileId: profileId,
      senderDeviceId: deviceId, nowMs }),
    })(requested);
  };
}

module.exports = { createFriendsTypingStockPendingProbe };
