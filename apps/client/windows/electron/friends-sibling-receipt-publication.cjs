'use strict';

const { readFriendsDirectRouteFromTransaction } = require('./friends-consent-revocations.cjs');
const { siblingBootstrapEnvelopeId } = require('./friends-sibling-bootstrap-id.cjs');

const siblingIngressNamespace = 'friends-sibling-signal-ingress';
const maxConsentReceiptBytes = 1024;
const isId = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);

function sameAuthority(left, right) {
  return left && right && left.grantId === right.grantId && left.grantRevision === right.grantRevision &&
    left.localRosterHead === right.localRosterHead && left.peerRosterHead === right.peerRosterHead;
}

async function readSavedReceipt(tx, consentDigest, address) {
  const marker = await tx.getState(siblingIngressNamespace, consentDigest);
  if (!Buffer.isBuffer(marker)) return null;
  try {
    if (marker.length !== 64 || marker.subarray(0, 32).toString('hex') !== address.envelopeId) return null;
    const saved = await tx.getIncoming(address);
    const receipt = saved?.receipt;
    if (!Buffer.isBuffer(receipt)) return null;
    if (saved.digest === marker.subarray(32).toString('hex') && receipt.length >= 2 && receipt.length <= maxConsentReceiptBytes) {
      return receipt;
    }
    receipt.fill(0);
    return null;
  } finally {
    marker.fill(0);
  }
}

// Recovery only publishes the ciphertext the protected inbox already committed
// with the initial packet. No Signal or history mutation can occur on this path.
async function publishSavedSiblingReceipt({ record, authority, storage, signal, requireCurrent, clock = Date.now }) {
  const { localProfileId, digest, direct, active } = record ?? {};
  const { context, binding, bootstrapRole, pin } = direct ?? {};
  const mailbox = authority?.mailbox;
  if (!active || context?.kind !== 'sibling' || bootstrapRole !== 'receiver' || context.localProfileId !== localProfileId ||
      !isId(digest) || !isId(binding) || authority?.binding !== binding ||
      !sameAuthority(direct.authority, authority.authority) || mailbox?.supportsConsentReceiptRecovery !== true ||
      typeof mailbox.publishConsentReceipt !== 'function') return false;

  const exact = { senderProfileId: context.peerProfileId, senderDeviceId: context.peerDeviceId,
    recipientProfileId: localProfileId, recipientDeviceId: context.localDeviceId };
  const envelopeId = siblingBootstrapEnvelopeId({ ...exact, digest, generationId: context.route.generationId });
  const address = Object.freeze({ ...exact, envelopeId });
  const current = nowMs => !signal.aborted && requireCurrent() === true && authority.requireCurrent() === true &&
    nowMs >= active.observedAtMs && nowMs < active.expiresAtMs;

  function guarded(work) {
    if (!current(clock())) return null;
    return authority.withCurrent(() => storage.transaction(async tx => {
      const nowMs = clock();
      if (!current(nowMs)) return null;
      const live = await readFriendsDirectRouteFromTransaction(tx, { localProfileId, digest, nowMs });
      if (!live?.active || live.direct.binding !== binding || live.direct.pin !== pin ||
          live.active.sendRevision !== active.sendRevision || live.active.receiveRevision !== active.receiveRevision ||
          !sameAuthority(live.direct.authority, authority.authority)) return null;
      const saved = await readSavedReceipt(tx, digest, address);
      try {
        const checkedAt = clock();
        if (!saved || checkedAt < nowMs || !current(checkedAt) || checkedAt >= live.active.expiresAtMs) return null;
        return work(saved);
      } finally {
        saved?.fill(0);
      }
    }));
  }

  const ciphertext = await guarded(saved => Buffer.from(saved));
  if (!ciphertext) return false;
  try {
    let handedOff = false;
    await mailbox.publishConsentReceipt({ digest, ciphertext }, { signal, withSend: start => guarded(saved => {
      if (!saved.equals(ciphertext)) return;
      start();
      handedOff = true;
    }) });
    return handedOff && current(clock());
  } finally {
    ciphertext.fill(0);
  }
}

module.exports = { publishSavedSiblingReceipt, readSavedReceipt };
