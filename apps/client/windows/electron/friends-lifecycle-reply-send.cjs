'use strict';

const { nativeInteractiveScope } = require('./friends-native-interactive-scope.cjs');
const { readLifecycleReplyOutbox } = require('./friends-lifecycle-challenge-receive.cjs');
const { submitStagedRelayDMInteractive } = require('./dm-relay-interactive-outbox-worker.cjs');
const { outgoingAcceptanceKey, removeOutgoingAcceptance } = require('./dm-outgoing-history.cjs');

const replySpace = 'friends-lifecycle-reply-v1';
const unavailable = Object.freeze({ status: 'unavailable' });
const pairKey = scope => [scope.localProfileId, scope.localDeviceId, scope.peerProfileId, scope.peerDeviceId].join('.');

function createLifecycleReplySender({ clock = Date.now }) {
  const submitting = new Set();
  async function send({ storage, lease, signal, requireCurrent }) {
    const binding = nativeInteractiveScope(lease, true);
    if (!binding || typeof lease?.verifyPair !== 'function' || typeof lease?.withCurrent !== 'function' ||
        typeof requireCurrent !== 'function' || !storage?.transaction) return unavailable;
    const { permission } = binding;
    const slot = pairKey(permission);
    if (submitting.has(slot)) return { status: 'queued' };
    submitting.add(slot);
    const live = () => !signal?.aborted && requireCurrent() === true && lease.requireCurrent() === true;
    const lookup = { senderProfileId: permission.localProfileId, senderDeviceId: permission.localDeviceId,
      recipientProfileId: permission.peerProfileId, recipientDeviceId: permission.peerDeviceId };
    try {
      const selected = await lease.withCurrent(() => storage.transaction(async tx => {
        if (!live() || await lease.verifyPair(tx) !== true) return null;
        return readLifecycleReplyOutbox(tx, lookup);
      }));
      if (!selected || selected.accepted || clock() < selected.observedAtMs || clock() >= selected.expiresAtMs) return unavailable;
      const { address, expiresAtMs } = selected;
      const readPrepared = async (tx, requested) => {
        if (!live() || await lease.verifyPair(tx) !== true) return null;
        const current = await readLifecycleReplyOutbox(tx, lookup);
        return current && !current.accepted && current.address.envelopeId === requested.envelopeId &&
          current.challengeId === selected.challengeId && current.expiresAtMs === expiresAtMs
          ? { expiresAtMs, ciphertext: Buffer.from(current.ciphertext, 'base64'), receiptDigest: null } : null;
      };
      const result = await submitStagedRelayDMInteractive({ storage, outbox: { readPrepared },
        route: { address, routeRevision: binding.routeRevision,
          relayId: permission.route.relayId, generationId: permission.route.generationId,
          mailbox: lease.mailbox, requireCurrent: live, withCurrent: lease.withCurrent, readPrepared },
        address, expiresAtMs, signal, mayProceed: live, now: clock });
      if (result.status !== 'relay-accepted') return result.status === 'retry' ? { status: 'queued' } : unavailable;
      const saved = await lease.withCurrent(() => storage.transaction(async tx => {
        const current = await readLifecycleReplyOutbox(tx, lookup);
        if (!current || current.address.envelopeId !== address.envelopeId || !live() ||
            await lease.verifyPair(tx) !== true) return false;
        const bytes = Buffer.from(JSON.stringify({ ...current, accepted: true }));
        try { await tx.putState(replySpace, slot, bytes); }
        finally { bytes.fill(0); }
        await removeOutgoingAcceptance(tx, outgoingAcceptanceKey(address));
        return true;
      }));
      return saved ? { status: 'submitted' } : unavailable;
    } finally { submitting.delete(slot); }
  }
  return Object.freeze({ send });
}

module.exports = { createLifecycleReplySender };
