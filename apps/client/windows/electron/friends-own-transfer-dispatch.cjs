'use strict';

const { createHash } = require('node:crypto');
const { createDMOwnDeviceSync } = require('./dm-own-device-sync.cjs');
const { readOwnDeviceSyncAuthority } = require('./friends-own-device-sync-authority.cjs');
const { readOwnTransferApproval, listCurrentOwnTransferJobsFromTransaction,
  ownTransferOfferFromJob, acceptOwnTransferOfferFromTransaction,
  readAcceptedOwnTransferOfferFromTransaction } = require('./friends-own-transfer-jobs.cjs');

function exactJob(jobs, wanted) {
  return jobs.find(item => item.operationId === wanted.operationId && item.role === wanted.role &&
    item.peerId === wanted.peerId && item.episodeId === wanted.episodeId &&
    item.expiresAtMs === wanted.expiresAtMs) ?? null;
}

// Limited direct path: one explicitly reviewed text dialogue per current
// category consent. The protected job is checked in every Signal transaction.
async function dispatchFriendsOwnTextTransfer({ api, storage, sender, recipient, choice, openTransport,
  requireCurrent, signal, progress, clock = Date.now }) {
  const outbound = readOwnDeviceSyncAuthority(sender);
  const inbound = readOwnDeviceSyncAuthority(recipient);
  if (!outbound || !inbound || outbound.category !== 'text-history' || inbound.category !== 'text-history' ||
      sender.role !== 'sender' || recipient.role !== 'recipient' || sender.deviceId !== recipient.deviceId ||
      typeof requireCurrent !== 'function' || typeof openTransport !== 'function' || !progress) return;
  const context = sender.context;
  if (recipient.context.profileId !== context.profileId || recipient.context.rosterHead !== context.rosterHead ||
      recipient.context.senderDeviceId !== context.recipientDeviceId ||
      recipient.context.recipientDeviceId !== context.senderDeviceId ||
      recipient.context.temporaryRoom?.relayId !== context.temporaryRoom?.relayId ||
      recipient.context.temporaryRoom?.generationId !== context.temporaryRoom?.generationId) return;
  let approval;
  try { approval = readOwnTransferApproval({ profileId: context.profileId, deviceId: sender.deviceId,
    peerDeviceId: context.recipientDeviceId, category: choice.category, consentDigest: choice.digest,
    rosterHead: context.rosterHead, relayId: context.temporaryRoom.relayId,
    generationId: context.temporaryRoom.generationId, expiresAtMs: choice.permissionExpiresAtMs }); } catch { return; }
  const current = () => !signal.aborted && requireCurrent() === true && outbound.current() && inbound.current();
  if (!current()) return;
  const jobs = () => storage.transaction(tx => listCurrentOwnTransferJobsFromTransaction(tx,
    { storage, approval, nowMs: clock() }));
  const selected = await jobs();
  if (!current()) return;
  const sending = selected.find(job => job.role === 'sender');
  const receiving = selected.find(job => job.role === 'recipient');

  if (sending) {
    const expiresAtMs = Math.min(sending.expiresAtMs, context.expiresAtMs, recipient.context.expiresAtMs);
    if (expiresAtMs <= clock()) return;
    const authorize = async tx => !!exactJob(await listCurrentOwnTransferJobsFromTransaction(tx,
      { storage, approval, nowMs: clock() }), sending);
    const offer = createDMOwnDeviceSync({ api, storage, capability: sender, clock,
      offer: { requireCurrent: current, capture: async (tx, _deadline, revision) =>
        await authorize(tx) ? ownTransferOfferFromJob(sending, revision) : null } });
    const offered = await offer.readOfferProgress();
    if (offered.status !== 'progress') return;
    const priorDigest = offered.revision ? createHash('sha256').update(JSON.stringify(
      ownTransferOfferFromJob(sending, offered.revision))).digest('hex') : null;
    const reuse = offered.bodyDigest === priorDigest && offered.expiresAtMs > clock();
    const plannedRevision = reuse ? offered.revision : offered.revision + 1;
    if (!reuse && offered.accepted && plannedRevision <= 24) {
      await offer.stageOffer({ operationId: sending.operationId, expectedRevision: offered.revision, expiresAtMs });
    }
    if (current()) {
      const transport = await openTransport(sender);
      if (transport && current()) await offer.sendPending({ transport, signal });
    }
    const settled = await offer.readOfferProgress();
    const wantedDigest = plannedRevision <= 24 ? createHash('sha256').update(JSON.stringify(
      ownTransferOfferFromJob(sending, plannedRevision))).digest('hex') : null;
    if (settled.status !== 'progress' || !settled.accepted || settled.revision !== plannedRevision ||
        settled.bodyDigest !== wantedDigest || settled.expiresAtMs <= clock()) return;
    if (current()) {
      const history = createDMOwnDeviceSync({ api, storage, capability: sender, clock,
        history: { peerId: sending.peerId, episodeId: sending.episodeId,
          transferId: ownTransferOfferFromJob(sending, plannedRevision).transferId,
          requireCurrent: current, authorizeInTransaction: authorize,
          reviewedText: { ...sending.reviewedText, expiresAtMs: settled.expiresAtMs } } });
      // The current room capability can expire before the reviewed job. A
      // shorter packet deadline preserves the exact reviewed rows and consent.
      const state = await history.readHistoryProgress();
      if (state.status === 'progress' && current()) {
        const request = { operationId: sending.operationId, expectedRevision: state.stagedThrough,
          expiresAtMs: settled.expiresAtMs };
        if (state.stagedThrough === state.relayAcceptedThrough) await history.stageHistoryText(request);
        const transport = await openTransport(sender);
        if (transport && current()) await history.sendPending({ transport, signal });
      }
    }
  }

  if (!receiving || !current()) return;
  const transport = await openTransport(recipient);
  if (!transport || !current()) return;
  const offer = createDMOwnDeviceSync({ api, storage, capability: recipient, clock,
    offer: { requireCurrent: current, apply: (tx, value, expiresAtMs, revision) =>
      acceptOwnTransferOfferFromTransaction(tx, { storage, approval, offer: value, expiresAtMs,
        revision, nowMs: clock() }) } });
  const cursor = progress.receiveTransport === transport ? progress.receiveCursor ?? null : null;
  const { items, nextCursor } = await transport.pending(cursor, { signal });
  for (const reference of items.slice(0, 8)) {
    if (!current()) return;
    const offered = await offer.receive({ reference, transport, signal });
    if (offered.status === 'applied' || offered.status === 'duplicate') continue;
    const accepted = await storage.transaction(tx => readAcceptedOwnTransferOfferFromTransaction(tx,
      { storage, approval, peerId: receiving.peerId, nowMs: clock() }));
    if (!accepted || !current()) continue;
    const authorize = async tx => {
      const held = await readAcceptedOwnTransferOfferFromTransaction(tx,
        { storage, approval, peerId: receiving.peerId, nowMs: clock() });
      return held?.transferId === accepted.transferId && held.reviewedText.snapshotDigest === accepted.reviewedText.snapshotDigest &&
        held.reviewedText.expiresAtMs === accepted.reviewedText.expiresAtMs;
    };
    const history = createDMOwnDeviceSync({ api, storage, capability: recipient, clock,
      history: { peerId: receiving.peerId, episodeId: receiving.episodeId, transferId: accepted.transferId,
        requireCurrent: current, authorizeInTransaction: authorize, reviewedText: accepted.reviewedText } });
    await history.receive({ reference, transport, signal });
  }
  progress.receiveTransport = transport;
  progress.receiveCursor = nextCursor !== cursor ? nextCursor : null;
}

module.exports = { dispatchFriendsOwnTextTransfer };
