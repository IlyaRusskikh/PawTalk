'use strict';

const { prepareSiblingConsentRequestFromTransaction, recheckSiblingConsentRequestFromTransaction } =
  require('./friends-accepted-consent.cjs');
const { createFriendsSignalPreKeyBundle } = require('./friends-signal-prekey-bundle.cjs');
const { verifyFriendsSignalIdentityProof } = require('./friends-signal-identity.cjs');

const isId = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const unavailable = Object.freeze({ status: 'unavailable' });
const waiting = Object.freeze({ status: 'waiting-for-prekeys' });
const retry = Object.freeze({ status: 'retry' });
const retryable = new Set(['DM_RELAY_MAILBOX_CLOSED', 'DM_RELAY_MAILBOX_BUSY']);

class SiblingSignalAuthorityLost extends Error {}

// The caller supplies the same writer callback that must store the first
// ciphertext and session together. A claim alone never installs a session.
function createFriendsSiblingSignalClaim({ api, consent, clock = Date.now }) {
  if (typeof consent?.withTextRoster !== 'function' || typeof consent.authorize !== 'function' || typeof clock !== 'function') {
    throw new TypeError('Trusted Friends Signal claim authority is required');
  }

  return async function withBundle({ storage, profileId, peerId, operationId, signal, requireCurrent }, write) {
    if (![profileId, peerId, operationId].every(isId) || profileId === peerId || !signal ||
        typeof storage?.transaction !== 'function' || typeof requireCurrent !== 'function' || typeof write !== 'function') return unavailable;
    const live = () => !signal.aborted && requireCurrent() === true;
    let lastTime = 0;
    function now() {
      const at = clock();
      if (!isTime(at) || at < lastTime || !live()) throw new SiblingSignalAuthorityLost();
      lastTime = at;
      return at;
    }
    try {
      if (!live()) return unavailable;
      const plan = await consent.withTextRoster({ storage, profileId, peerId, signal, requireCurrent: live }, roster =>
        storage.transaction(tx => prepareSiblingConsentRequestFromTransaction(tx, {
          localProfileId: profileId, peerProfileId: peerId, roster, operationId, nowMs: now(),
        }), () => {
          if (!live() || !roster.requireCurrent()) throw new SiblingSignalAuthorityLost();
        }));
      if (!plan?.job.offer) return unavailable;
      const { digest, routeExpiresAtMs } = plan.job.offer;
      const initialDeadline = Math.min(plan.expiresAtMs, routeExpiresAtMs);
      const { scope, job: { peerDeviceId } } = plan;
      const requireOffer = () => live() && now() < initialDeadline;
      if (!requireOffer()) return unavailable;
      const context = { ...plan.anchor.direct.context, peerDeviceId, expiresAtMs: initialDeadline };
      const held = await consent.authorize({ operation: 'lookup', context, binding: digest, storage, signal,
        requireCurrent: requireOffer, expectedAuthority: scope.authority });
      if (!held?.mailbox?.supportsConsentPreKey || held.binding !== digest || !held.requireCurrent()) return unavailable;
      const { mailbox, peerDevice } = held;
      const exactPeer = { peerProfileId: peerId, peerDeviceId, peerRosterHead: scope.authority.peerRosterHead };
      if (peerDevice?.peerProfileId !== peerId || peerDevice.deviceId !== peerDeviceId ||
          peerDevice.rosterHead !== exactPeer.peerRosterHead) return unavailable;
      let deadline = initialDeadline;
      const current = () => live() && now() < deadline && held.requireCurrent() === true;
      async function verify(tx) {
        return current() && await recheckSiblingConsentRequestFromTransaction(tx, {
          storage, plan, nowMs: now(), expectedDigest: digest,
        }) && current();
      }
      const guard = { signal, async withSend(start) {
        const sent = await held.withCurrent(() => storage.transaction(async tx => {
          if (!await verify(tx)) return false;
          start();
          return true;
        }));
        if (sent !== true) throw new SiblingSignalAuthorityLost();
      } };
      const route = await mailbox.lookupDirectConsent({ digest }, guard);
      if (!route.active || !current()) return unavailable;
      deadline = Math.min(deadline, route.expiresAtMs);
      if (!current()) return unavailable;
      const identityProof = await mailbox.fetchConsentSignalIdentity({ digest, ...exactPeer }, guard);
      if (!current() || !verifyFriendsSignalIdentityProof({
        api, proof: identityProof, device: peerDevice, peerProfileId: peerId, nowMs: now(),
      })) return unavailable;
      const preKeyProof = await mailbox.claimConsentSignalPreKey({ digest, attemptId: operationId, ...exactPeer }, guard);
      if (!current()) return unavailable;
      if (preKeyProof === null) {
        const verified = await held.withCurrent(() => storage.transaction(verify));
        return verified && current() ? waiting : unavailable;
      }
      const verifiedBundle = createFriendsSignalPreKeyBundle({ api, route: scope.route, device: peerDevice,
        identityProof, preKeyProof, nowMs: now() });
      if (!verifiedBundle) return unavailable;
      deadline = Math.min(deadline, verifiedBundle.expiresAtMs);
      const checkCommit = () => { if (!current()) throw new SiblingSignalAuthorityLost(); };
      return await held.withCurrent(() => storage.transaction(async tx => {
        if (!await verify(tx)) return null;
        const value = await write(tx, Object.freeze({ ...verifiedBundle, expiresAtMs: deadline, digest, scope, peerDeviceId,
          routeExpiresAtMs, activeExpiresAtMs: route.expiresAtMs, identityProof, preKeyProof, peerDevice,
          sendRevision: route.sendRevision, receiveRevision: route.receiveRevision, requireCurrent: current }));
        checkCommit();
        return value;
      }, checkCommit)) ?? unavailable;
    } catch (error) {
      if (!live() || error instanceof SiblingSignalAuthorityLost || error?.code === 'DM_RELAY_MAILBOX_DENIED' ||
          error?.code === 'DM_RELAY_MAILBOX_PROTOCOL') return unavailable;
      if (retryable.has(error?.code)) return retry;
      throw error;
    }
  };
}

module.exports = { createFriendsSiblingSignalClaim };
