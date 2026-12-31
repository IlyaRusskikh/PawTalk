'use strict';

const { createHash } = require('node:crypto');
const { verifyVersionedRequest } = require('./friends-request-versioned.cjs');
const { matchFriendDecisionHostChain } = require('./friends-decision-host-chain.cjs');

const namespace = 'friends-successor-import-v1';
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const keyFor = (requestId, localDeviceId) => createHash('sha256').update(namespace).update('\0')
  .update(requestId).update('\0').update(localDeviceId).digest('hex');

// Invoke inside the same protected transaction that commits the final Signal
// receive and assembled page. Host observation is completed before opening it;
// the exact signed artifact and current authority are rechecked here.
async function importSuccessorRequestControlFromTransaction(tx, { payload, localProfileId,
  localDeviceId, pinnedSenderRoot, verifySenderDevice, verifyRecipientDevice,
  hostDecision, hostObserved, requireCurrent, nowMs }) {
  if (typeof tx?.getState !== 'function' || typeof tx?.insertState !== 'function' ||
      typeof requireCurrent !== 'function' || !requireCurrent() ||
      !hex(localProfileId) || !hex(localDeviceId) || !payload ||
      payload.version !== 1 || payload.kind !== 'successor-request-transfer' ||
      typeof pinnedSenderRoot !== 'string' || hostDecision?.expectedHostSchema !== 2 ||
      !Number.isSafeInteger(nowMs) || nowMs <= 0) return { status: 'unavailable' };
  const verified = await verifyVersionedRequest({ proof: payload.requestProof,
    expectedSenderProfileId: payload.record?.scope?.peerProfileId,
    expectedRecipientProfileId: localProfileId, pinnedSenderRoot, nowMs,
    verifySenderDevice, verifyRecipientDevice });
  const request = verified?.request;
  const current = request && matchFriendDecisionHostChain({ ...hostDecision,
    request, record: payload.record, nowMs });
  if (verified?.status !== 'verified' || request.version !== 2 ||
      request.decisionFloor !== 'decision-epoch-v2' ||
      request.requestDigest !== payload.record?.scope?.requestDigest ||
      request.requestId !== payload.record?.scope?.requestId ||
      payload.record?.scope?.localProfileId !== localProfileId ||
      payload.record?.pending?.intent?.toDeviceId !== localDeviceId ||
      !current?.matched || !hostObserved?.matched ||
      hostObserved.head !== current.head || hostObserved.epoch !== current.epoch ||
      hostObserved.holderDeviceId !== current.holderDeviceId || !requireCurrent()) {
    return { status: 'unavailable' };
  }
  const key = keyFor(request.requestId, localDeviceId);
  const bytes = Buffer.from(JSON.stringify(payload));
  try {
    const previous = await tx.getState(namespace, key);
    try {
      if (!requireCurrent()) return { status: 'unavailable' };
      if (previous !== null) return previous.equals(bytes)
        ? { status: 'already-imported', digest: digest(payload) } : { status: 'conflict' };
      await tx.insertState(namespace, key, bytes);
      return { status: 'imported', digest: digest(payload) };
    } finally { previous?.fill(0); }
  } finally { bytes.fill(0); }
}

module.exports = { importSuccessorRequestControlFromTransaction };
