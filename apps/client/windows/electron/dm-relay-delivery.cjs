'use strict';

const { createHash } = require('node:crypto');
const { requireDirectMailbox } = require('./dm-relay-mailbox.cjs');
const { copyDMAddress, receiveDMText, retryDMReceipt, acceptDMReceipt } = require('./dm-message-delivery.cjs');

function fetchAddress(address, reverse = false) {
  return reverse
    ? { senderId: address.recipientProfileId, senderDeviceId: address.recipientDeviceId, envelopeId: address.envelopeId }
    : { senderId: address.senderProfileId, senderDeviceId: address.senderDeviceId, envelopeId: address.envelopeId };
}

function requireLiveExpiry(expiresAtMs) {
  if (!Number.isSafeInteger(expiresAtMs) || expiresAtMs <= Date.now()) {
    throw new Error('DM envelope expiry is missing or expired');
  }
}

async function fetchExact(mailbox, reference, expiresAtMs) {
  requireLiveExpiry(expiresAtMs);
  const packet = await mailbox.fetch(reference);
  if (packet.expiresAtMs !== expiresAtMs) throw new Error('DM envelope expiry differs from the addressed transfer');
  requireLiveExpiry(expiresAtMs);
  return packet.ciphertext;
}

function receiptPublisher(mailbox, target, expiresAtMs) {
  if (mailbox != null) requireDirectMailbox(mailbox, target.recipientProfileId, target.recipientDeviceId, 'send');
  return async (_address, ciphertext) => {
    requireDirectMailbox(mailbox, target.recipientProfileId, target.recipientDeviceId, 'send');
    requireLiveExpiry(expiresAtMs);
    await mailbox.submit({
      recipientId: target.senderProfileId, recipientDeviceId: target.senderDeviceId,
      envelopeId: target.envelopeId, expiresAtMs, ciphertext,
    });
  };
}

// Trusted callers supply the exact transfer address, an immutable deadline,
// freshly authorized mailbox handles, and the pair-bound crypto store.
async function receiveRelayDMText({ address, expiresAtMs, storage, inbox, receiptRoute }) {
  const target = copyDMAddress(address);
  requireDirectMailbox(inbox, target.recipientProfileId, target.recipientDeviceId, 'receive');
  const publishReceipt = receiptPublisher(receiptRoute, target, expiresAtMs);
  const reference = fetchAddress(target);
  const ciphertext = await fetchExact(inbox, reference, expiresAtMs);
  return receiveDMText({
    address: target, ciphertext, storage, relay: {
      publishReceipt,
      acknowledge: (_address, digest) => inbox.acknowledge(reference, digest),
    },
  });
}

async function retryRelayDMReceipt({ address, expiresAtMs, storage, receiptRoute }) {
  const target = copyDMAddress(address);
  requireLiveExpiry(expiresAtMs);
  requireDirectMailbox(receiptRoute, target.recipientProfileId, target.recipientDeviceId, 'send');
  return retryDMReceipt({
    address: target, storage, relay: { publishReceipt: receiptPublisher(receiptRoute, target, expiresAtMs) },
  });
}

async function receiveRelayDMReceipt({ address, expiresAtMs, storage, inbox }) {
  const target = copyDMAddress(address);
  requireDirectMailbox(inbox, target.senderProfileId, target.senderDeviceId, 'receive');
  const reference = fetchAddress(target, true);
  const ciphertext = await fetchExact(inbox, reference, expiresAtMs);
  const digest = createHash('sha256').update(ciphertext).digest('hex');
  const result = await acceptDMReceipt({ address: target, ciphertext, storage });
  try {
    await inbox.acknowledge(reference, digest);
    return { ...result, relayAcknowledged: true };
  } catch (error) {
    if (typeof error?.code !== 'string' || !error.code.startsWith('DM_RELAY_MAILBOX_')) throw error;
    // Delivery is durable even when the Relay settlement response is lost.
    return { ...result, relayAcknowledged: false };
  }
}

module.exports = { receiveRelayDMText, receiveRelayDMReceipt, retryRelayDMReceipt };
