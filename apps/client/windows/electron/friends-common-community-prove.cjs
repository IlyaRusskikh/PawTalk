'use strict';

const { randomBytes } = require('node:crypto');
const { readSharedCommunityProofInput, sameSharedCommunityProofInput } =
  require('./friends-common-community-proof-input.cjs');
const { verifyCurrentStoredCommonCommunityCard } =
  require('./friends-common-community-current-card.cjs');

const unavailable = Object.freeze({ status: 'unavailable' });

// Every display attempt obtains a fresh Host-attested answer. No remote
// response, peer candidate or local consent intent is cached as a card.
async function proveCurrentSharedCommunity({ storage, mailbox, consent, scope,
  localDeviceId, peerDeviceId, localProfileId, peerProfileId, localRoot,
  currentEpisode, readPolicyHead, withCurrent, requireCurrent,
  signal, clock = Date.now }) {
  if (typeof storage?.transaction !== 'function' ||
      typeof mailbox?.proveCommonCommunityV3 !== 'function' ||
      [currentEpisode, readPolicyHead, withCurrent, requireCurrent, clock].some(fn => typeof fn !== 'function') ||
      requireCurrent() !== true || signal?.aborted) return unavailable;
  try {
    const started = clock();
    if (!Number.isSafeInteger(started) || started < 1) return unavailable;
    const expiresAtMs = started + 5000;
    if (!Number.isSafeInteger(expiresAtMs)) return unavailable;
    const nonce = randomBytes(32).toString('hex');
    async function readInput(tx) {
      const nowMs = clock();
      if (!Number.isSafeInteger(nowMs) || nowMs < started || nowMs >= expiresAtMs ||
          requireCurrent() !== true || signal?.aborted) throw new Error('Shared Community proof expired');
      const policy = await readPolicyHead(tx, scope);
      return readSharedCommunityProofInput(tx, { consent, scope,
        localDeviceId, peerDeviceId,
        policyRevision: policy?.revision, policyDigest: policy?.digest,
        nonce, nowMs, expiresAtMs, currentEpisode });
    }
    const initial = await withCurrent(() => storage.transaction(readInput));
    const reply = await mailbox.proveCommonCommunityV3(initial.storedRequest, { signal,
      withSend: start => withCurrent(() => storage.transaction(async tx => {
        const current = await readInput(tx);
        if (!sameSharedCommunityProofInput(initial, current)) throw new Error('Shared Community proof changed');
        start();
      })) });
    if (requireCurrent() !== true || signal?.aborted) return unavailable;
    const result = await verifyCurrentStoredCommonCommunityCard({ storage, localProfileId, peerProfileId,
      localRoot, scope, storedRequest: initial.storedRequest,
      proof: reply?.proof, hostAttestation: reply?.hostAttestation,
      requireCurrent, clock });
    if (result.status !== 'ready') return unavailable;
    const after = await withCurrent(() => storage.transaction(readInput));
    return sameSharedCommunityProofInput(initial, after) && requireCurrent() === true ? result : unavailable;
  } catch { return unavailable; }
}

module.exports = { proveCurrentSharedCommunity };
