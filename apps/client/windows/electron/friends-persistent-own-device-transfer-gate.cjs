'use strict';

const { persistentOwnDeviceContentConsentDigest, persistentOwnDeviceContentAuthorizedInTransaction } =
  require('./friends-persistent-own-device-content-consent.cjs');
const { readOwnTransferApproval, enqueueOwnTransferJobFromTransaction, listCurrentOwnTransferJobsFromTransaction,
  acceptOwnTransferOfferFromTransaction, readAcceptedOwnTransferOfferFromTransaction } =
  require('./friends-own-transfer-jobs.cjs');

const eligible = new Set(['text-history', 'thumbnail', 'poll', 'checklist']);

// Every caller must hold a live exact-pair transport and roster fence. These
// wrappers are used at job creation, retry, receipt and import; an old protected
// job alone is never authority to move data after consent or grants change.
async function approval(tx, { terms, localDeviceId, requireCurrent, nowMs }) {
  if (!eligible.has(terms?.category) || !terms.deviceIds?.includes(localDeviceId) ||
      !await persistentOwnDeviceContentAuthorizedInTransaction(tx,
        { localDeviceId, terms, requireCurrent, nowMs })) return null;
  const peerDeviceId = terms.deviceIds.find(deviceId => deviceId !== localDeviceId);
  try {
    return readOwnTransferApproval({ profileId: terms.profileId, deviceId: localDeviceId, peerDeviceId,
      category: terms.category, consentDigest: persistentOwnDeviceContentConsentDigest(terms),
      rosterHead: terms.rosterHead, relayId: terms.relayId, generationId: terms.generationId,
      expiresAtMs: terms.expiresAtMs });
  } catch { return null; }
}

async function enqueue(tx, scope) {
  const current = await approval(tx, scope);
  if (!current || scope.peerId !== scope.terms.peerId || scope.expectedEpisodeId !== scope.terms.episodeId) return null;
  return enqueueOwnTransferJobFromTransaction(tx, { storage: scope.storage, approval: current, role: scope.role,
    peerId: scope.peerId, expectedEpisodeId: scope.expectedEpisodeId, messageId: scope.messageId,
    reviewedText: scope.reviewedText, nowMs: scope.nowMs, expiresAtMs: scope.expiresAtMs });
}

async function jobs(tx, scope) {
  const current = await approval(tx, scope);
  if (!current) return [];
  return (await listCurrentOwnTransferJobsFromTransaction(tx,
    { storage: scope.storage, approval: current, nowMs: scope.nowMs }))
    .filter(job => job.peerId === scope.terms.peerId && job.episodeId === scope.terms.episodeId);
}

async function accept(tx, scope) {
  const current = await approval(tx, scope);
  if (!current || scope.offer?.peerId !== scope.terms.peerId || scope.offer?.episodeId !== scope.terms.episodeId) return null;
  return acceptOwnTransferOfferFromTransaction(tx, { storage: scope.storage, approval: current,
    offer: scope.offer, expiresAtMs: scope.expiresAtMs, revision: scope.revision, nowMs: scope.nowMs });
}

async function accepted(tx, scope) {
  const current = await approval(tx, scope);
  if (!current) return null;
  const result = await readAcceptedOwnTransferOfferFromTransaction(tx, { storage: scope.storage,
    approval: current, peerId: scope.terms.peerId, nowMs: scope.nowMs });
  return result?.job.episodeId === scope.terms.episodeId ? result : null;
}

module.exports = { readPersistentOwnTransferApprovalFromTransaction: approval,
  enqueuePersistentOwnTransferJobFromTransaction: enqueue,
  listCurrentPersistentOwnTransferJobsFromTransaction: jobs,
  acceptPersistentOwnTransferOfferFromTransaction: accept,
  readAcceptedPersistentOwnTransferOfferFromTransaction: accepted };
