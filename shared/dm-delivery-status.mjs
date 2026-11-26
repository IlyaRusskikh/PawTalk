// Project user-visible state from facts persisted for one logical message.
// The caller verifies and commits addressed-device receipts before supplying
// them. Broker acknowledgements never imply a device receipt.
// 'delivery-ended' means the current envelopes can no longer be delivered.
// Exhausting sender retries does not end delivery of still-retained envelopes.
export function dmDeliveryStatus({ phase, envelopes }) {
  let accepted = null;
  let delivered = false;
  for (const envelope of envelopes) {
    if (envelope.deviceReceipt === 'read-and-saved') {
      return { state: 'read', accepted: null };
    }
    if (envelope.deviceReceipt === 'saved') delivered = true;
    if (envelope.relayAcceptance === 'persistent') {
      accepted = 'persistent';
    } else if (accepted === null && envelope.relayAcceptance === 'volatile') {
      accepted = 'volatile';
    }
  }
  if (delivered) return { state: 'delivered', accepted: null };
  if (phase === 'delivery-ended') return { state: 'failed', accepted };
  if (accepted !== null) return { state: 'sent', accepted };
  if (phase === 'transmitting') return { state: 'sending', accepted: null };
  return { state: 'queued', accepted: null };
}
