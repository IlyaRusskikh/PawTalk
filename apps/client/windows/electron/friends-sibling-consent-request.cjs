'use strict';

const { prepareSiblingConsentRequestFromTransaction, recheckSiblingConsentRequestFromTransaction } =
  require('./friends-accepted-consent.cjs');

const isId = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const unavailable = Object.freeze({ status: 'unavailable' });
const retry = Object.freeze({ status: 'retry' });
const retryable = new Set(['DM_RELAY_MAILBOX_CLOSED', 'DM_RELAY_MAILBOX_BUSY']);

class SiblingRequestAuthorityLost extends Error {}

// Explicit, trusted reconciliation of an existing device intent. The retained
// device requests an offer only. No Signal state, consent confirmation, or
// delivery entitlement is changed here.
function createFriendsSiblingConsentRequestWorker({ consent, clock = Date.now }) {
  if (typeof consent?.withTextRoster !== 'function' || typeof consent.authorize !== 'function' || typeof clock !== 'function') {
    throw new TypeError('Trusted sibling consent authority is required');
  }

  return async function request({ storage, profileId, peerId, operationId, signal, requireCurrent }) {
    if (![profileId, peerId, operationId].every(isId) || profileId === peerId ||
        typeof storage?.transaction !== 'function' || typeof requireCurrent !== 'function' || !signal) return unavailable;
    let observedAt = 0;
    const readTime = () => {
      const at = clock();
      if (!isTime(at) || at < observedAt) throw new SiblingRequestAuthorityLost();
      observedAt = at;
      return at;
    };
    const live = () => !signal.aborted && requireCurrent() === true;
    if (!live()) return unavailable;
    try {
      const plan = await consent.withTextRoster({ storage, profileId, peerId, signal, requireCurrent: live }, roster =>
        storage.transaction(tx => prepareSiblingConsentRequestFromTransaction(tx, {
          localProfileId: profileId, peerProfileId: peerId, roster, operationId, nowMs: readTime(),
        }), () => {
          if (!live() || !roster.requireCurrent()) throw new SiblingRequestAuthorityLost();
        }));
      if (!plan || !live() || readTime() >= plan.expiresAtMs) return unavailable;

      const { context, binding, authority: expectedAuthority } = plan.anchor.direct;
      const requirePlan = () => live() && readTime() < plan.expiresAtMs;
      const retained = await consent.authorize({ operation: 'lookup', context: { ...context, expiresAtMs: plan.expiresAtMs },
        binding, storage, signal, requireCurrent: requirePlan, expectedAuthority });
      if (!retained?.mailbox?.supportsSiblingConsent || retained.binding !== binding ||
          !requirePlan() || !retained.requireCurrent()) return unavailable;

      function verify(tx, offer) {
        return recheckSiblingConsentRequestFromTransaction(tx, { storage, plan, nowMs: readTime(), offer });
      }

      const reply = await retained.mailbox.requestSiblingConsent({ anchorDigest: plan.job.anchorDigest,
        attemptId: operationId, siblingDeviceId: plan.job.peerDeviceId, replaceDigest: '' }, { signal,
        async withSend(start) {
          const handedOff = await retained.withCurrent(() => storage.transaction(async tx => {
            if (!requirePlan() || !retained.requireCurrent() || !await verify(tx) || !requirePlan() || !retained.requireCurrent()) return false;
            start();
            return true;
          }));
          if (handedOff !== true) throw new SiblingRequestAuthorityLost();
        },
      });

      const at = readTime();
      const waiting = reply.state === 'pending' && isTime(reply.expiresAtMs) && reply.expiresAtMs > at;
      const ready = reply.state === 'ready' && reply.peerProfileId === peerId && reply.peerDeviceId === plan.job.peerDeviceId &&
        isId(reply.digest) && isTime(reply.challengeExpiresAtMs) && reply.challengeExpiresAtMs > at &&
        isTime(reply.routeExpiresAtMs) && reply.routeExpiresAtMs > reply.challengeExpiresAtMs;
      if (!waiting && !ready) return unavailable;
      const offer = ready && { digest: reply.digest, challengeExpiresAtMs: reply.challengeExpiresAtMs, routeExpiresAtMs: reply.routeExpiresAtMs };
      const checkCommit = () => {
        if (!requirePlan() || !retained.requireCurrent() || (offer && readTime() >= offer.challengeExpiresAtMs)) {
          throw new SiblingRequestAuthorityLost();
        }
      };
      const current = await retained.withCurrent(() => storage.transaction(async tx =>
        requirePlan() && retained.requireCurrent() && await verify(tx, offer), checkCommit));
      if (!current) return unavailable;
      checkCommit();
      if (waiting) {
        if (reply.expiresAtMs <= readTime()) return unavailable;
        return Object.freeze({ status: 'pending', expiresAtMs: Math.min(plan.expiresAtMs, reply.expiresAtMs) });
      }
      return Object.freeze({ status: 'ready', digest: reply.digest, peerProfileId: reply.peerProfileId, peerDeviceId: reply.peerDeviceId,
        challengeExpiresAtMs: reply.challengeExpiresAtMs, routeExpiresAtMs: reply.routeExpiresAtMs,
        expiresAtMs: Math.min(plan.expiresAtMs, reply.challengeExpiresAtMs) });
    } catch (error) {
      if (!live() || error instanceof SiblingRequestAuthorityLost || error?.code === 'DM_RELAY_MAILBOX_DENIED' ||
          error?.code === 'DM_RELAY_MAILBOX_PROTOCOL') return unavailable;
      if (retryable.has(error?.code)) return retry;
      throw error;
    }
  };
}

module.exports = { createFriendsSiblingConsentRequestWorker };
