'use strict';

const { createHash } = require('node:crypto');
const { createDMOwnDeviceSync } = require('./dm-own-device-sync.cjs');
const { readOwnDeviceSyncAuthority } = require('./friends-own-device-sync-authority.cjs');
const { readOwnTransferApproval, listCurrentOwnTransferJobsFromTransaction,
  ownTransferOfferFromJob, acceptOwnTransferOfferFromTransaction,
  readAcceptedOwnTransferOfferFromTransaction } = require('./friends-own-transfer-jobs.cjs');
const { listOwnInteractiveAuthorJobsFromTransaction, completeOwnInteractiveAuthorJobFromTransaction } =
  require('./friends-own-interactive-author-jobs.cjs');
const { createOwnInteractiveAuthorImporter } = require('./friends-own-interactive-author-import.cjs');
const { readTemporaryOwnDeviceSelectionFromTransaction } = require('./friends-temporary-own-device-choice.cjs');

const completionNamespace = 'own-interactive-completion';
const completionKey = (approval, peerId, episodeId, transferId, eventId) => createHash('sha256')
  .update(JSON.stringify(['pawtalk-own-interactive-completion-marker-v1', approval.profileId,
    approval.deviceId, approval.peerDeviceId, approval.category, approval.consentDigest,
    approval.rosterHead, approval.relayId, approval.generationId, peerId, episodeId, transferId, eventId]))
  .digest('hex');

async function readCompletion(tx, approval, peerId, episodeId, transferId, eventId) {
  const raw = await tx.getState(completionNamespace, completionKey(approval, peerId, episodeId, transferId, eventId));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 256) throw new Error('Invalid interactive completion marker');
    const saved = JSON.parse(raw.toString('utf8'));
    if (JSON.stringify(saved) !== raw.toString('utf8') ||
        JSON.stringify(Object.keys(saved)) !== JSON.stringify(['version', 'snapshotDigest']) ||
        saved.version !== 1 || !/^[a-f0-9]{64}$/.test(saved.snapshotDigest)) throw new Error('Invalid interactive completion marker');
    return saved.snapshotDigest;
  } finally { raw.fill(0); }
}

async function writeCompletion(tx, approval, peerId, episodeId, transferId, eventId, snapshotDigest) {
  const prior = await readCompletion(tx, approval, peerId, episodeId, transferId, eventId);
  if (prior !== null) {
    if (prior !== snapshotDigest) throw new Error('Conflicting interactive completion marker');
    return 'duplicate';
  }
  const bytes = Buffer.from(JSON.stringify({ version: 1, snapshotDigest }));
  try { await tx.insertState(completionNamespace,
    completionKey(approval, peerId, episodeId, transferId, eventId), bytes); }
  finally { bytes.fill(0); }
  return 'applied';
}

function exactJob(jobs, wanted) {
  return jobs.find(item => item.operationId === wanted.operationId && item.role === wanted.role &&
    item.peerId === wanted.peerId && item.episodeId === wanted.episodeId &&
    item.expiresAtMs === wanted.expiresAtMs) ?? null;
}

function matchesOriginalSource(source, wanted, deviceId) {
  return !!wanted && source?.deviceId === deviceId && source.originAuthorization === wanted.originAuthorization &&
    source.definitionDigest === wanted.definitionDigest && source.eventDigest === wanted.bodyDigest &&
    Number.isSafeInteger(source.pairRevision) && source.pairRevision > 0 &&
    source.pairRevision <= wanted.pairRevision && source.friendSinceMs === wanted.friendSinceMs &&
    JSON.stringify(source.scope) === JSON.stringify(wanted.scope) &&
    JSON.stringify(source.body) === JSON.stringify(wanted.body);
}

const operationFor = (job, transferId, kind, revision) => createHash('sha256')
  .update(JSON.stringify(['pawtalk-own-transfer-operation-v1', job.operationId, transferId, kind, revision]))
  .digest('hex').slice(0, 32);

// The mailbox transfer ID is 128 bits. Lifecycle challenges require a full
// 256-bit operation digest; passing the mailbox ID directly makes every
// original-author freshness check fail closed, even for an active episode.
function interactiveFreshnessOperation(transferId) {
  if (typeof transferId !== 'string' || !/^[a-f0-9]{32}$/.test(transferId)) {
    throw new Error('Invalid interactive transfer ID');
  }
  return createHash('sha256').update(JSON.stringify(['pawtalk-own-interactive-freshness-v1', transferId])).digest('hex');
}

async function dispatchInteractive({ api, storage, sender, recipient, choice, openTransport,
  requireCurrent, requestCurrent, requestSignal, signal, progress, packetTTL, clock,
  authorizeEpisode, requestFreshness, readOriginal, limits, approval }) {
  // The protected author job exists only on the exact original author device.
  // An offer advertises one event ID; the recipient never guesses an author
  // from a sibling's retelling or a locally reconstructed journal.
  if (typeof authorizeEpisode !== 'function' || typeof readOriginal !== 'function' ||
      typeof requestCurrent !== 'function' || !limits ||
      !(requestSignal instanceof AbortSignal) || !Number.isSafeInteger(packetTTL) || packetTTL <= 0) return;
  const context = sender.context;
  const current = () => !signal.aborted && requireCurrent() === true &&
    readOwnDeviceSyncAuthority(sender)?.current() && readOwnDeviceSyncAuthority(recipient)?.current();
  const route = { relayId: context.temporaryRoom.relayId, generationId: context.temporaryRoom.generationId };
  const currentConsent = async tx => {
    const selected = await readTemporaryOwnDeviceSelectionFromTransaction(tx,
      { profileId: context.profileId, deviceId: approval.deviceId, peerDeviceId: approval.peerDeviceId });
    const held = selected?.choice;
    return held?.status === 'active' && held.digest === approval.consentDigest &&
      held.approval?.category === approval.category && held.approval.rosterHead === approval.rosterHead &&
      held.approval.permissionExpiresAtMs === approval.expiresAtMs &&
      selected.temporaryRoom.relayId === approval.relayId &&
      selected.temporaryRoom.generationId === approval.generationId && clock() < approval.expiresAtMs;
  };
  const freshnessScope = (role, transferId) => ({ profileId: context.profileId, peerId: progress.peerId,
      episodeId: progress.episodeId, category: choice.category,
      operationId: interactiveFreshnessOperation(transferId),
      senderDeviceId: role === 'sender' ? context.senderDeviceId : context.recipientDeviceId,
      recipientDeviceId: role === 'sender' ? context.recipientDeviceId : context.senderDeviceId,
      route, nowMs: clock(), role });
  const request = async (role, transferId) => {
    if (typeof requestFreshness === 'function' && current() && requestCurrent() &&
        await storage.transaction(currentConsent)) await requestFreshness({ storage,
      ...freshnessScope(role, transferId), signal: requestSignal, requireCurrent: requestCurrent });
  };
  const fenceFor = (role, transferId, held) => async tx => {
    const fence = await authorizeEpisode(tx, freshnessScope(role, transferId));
    if (typeof fence !== 'function' || fence() !== true || !current()) return false;
    held.set(tx, fence);
    return true;
  };
  const checkFor = held => tx => held.get(tx)?.() === true && current();
  const transferJobs = () => storage.transaction(tx => listCurrentOwnTransferJobsFromTransaction(tx,
    { storage, approval, nowMs: clock() }));
  const jobs = await transferJobs();
  if (!current()) return;
  const sending = jobs.find(job => job.role === 'sender');
  const receiving = jobs.find(job => job.role === 'recipient');
  if (sending) {
    const completed = progress.completedInteractiveOperations ??= new Set();
    const authored = await storage.transaction(tx => listOwnInteractiveAuthorJobsFromTransaction(tx,
      { profileId: context.profileId, deviceId: sender.deviceId, nowMs: clock() }));
    const pending = authored.filter(job => JSON.stringify(job.approval) === JSON.stringify(approval) &&
      job.peerId === sending.peerId && job.episodeId === sending.episodeId && job.pairRevision === sending.pairRevision &&
      job.friendSinceMs === sending.friendSinceMs && !completed.has(job.operationId))
      .sort((left, right) => left.createdAtMs - right.createdAtMs ||
        left.body.writerSequence - right.body.writerSequence ||
        left.operationId.localeCompare(right.operationId));
    if (pending.length && current()) {
      progress.peerId = sending.peerId;
      progress.episodeId = sending.episodeId;
      const authorizeJob = async (tx, wanted) => {
        if (!await currentConsent(tx)) return false;
        const active = await listCurrentOwnTransferJobsFromTransaction(tx, { storage, approval, nowMs: clock() });
        const original = await listOwnInteractiveAuthorJobsFromTransaction(tx,
          { profileId: context.profileId, deviceId: sender.deviceId, nowMs: clock() });
        if (!exactJob(active, sending) || !original.some(item =>
          item.operationId === wanted.operationId && JSON.stringify(item) === JSON.stringify(wanted))) return false;
        const source = await readOriginal(tx, { storage, profileId: context.profileId, deviceId: sender.deviceId,
          peerId: wanted.peerId, objectId: wanted.scope.objectId, eventId: wanted.body.event.id,
          requireCurrent: current });
        return matchesOriginalSource(source, wanted, sender.deviceId) && await currentConsent(tx);
      };
      let selected = pending[0];
      const offerFences = new WeakMap();
      // The exact offer ID is learned before the recipient can request its
      // nonce-bound lifecycle challenge. The offer contains no original E;
      // every page capture, retry, import and Relay handoff requires a fence.
      const offer = createDMOwnDeviceSync({ api, storage, capability: sender, clock,
        offer: { requireCurrent: current, check: tx => offerFences.get(tx)?.() === true && current(),
          capture: async (tx, _deadline, revision) => {
            if (!await authorizeJob(tx, selected)) return null;
            const body = ownTransferOfferFromJob(sending, revision, selected.body.event.id);
            const fence = await authorizeEpisode(tx, freshnessScope('sender', body.transferId));
            if (typeof fence !== 'function' || fence() !== true || !current()) return null;
            offerFences.set(tx, fence);
            return body;
          } } });
      const offered = await offer.readOfferProgress();
      if (offered.status !== 'progress') return;
      const matching = pending.find(item => offered.revision && offered.bodyDigest === createHash('sha256')
        .update(JSON.stringify(ownTransferOfferFromJob(sending, offered.revision, item.body.event.id))).digest('hex'));
      if (matching) selected = matching;
      const offerFor = revision => ownTransferOfferFromJob(sending, revision, selected.body.event.id);
      let reuse = !!matching && offered.accepted && offered.expiresAtMs > clock();
      if (matching && offered.accepted) {
        const prior = offerFor(offered.revision);
        await request('sender', prior.transferId);
        const snapshotDigest = createHash('sha256').update(JSON.stringify(selected)).digest('hex');
        const held = new WeakMap();
        const authorizeFresh = fenceFor('sender', prior.transferId, held);
        const receipt = createDMOwnDeviceSync({ api, storage, capability: recipient, clock,
          interactiveCompletion: { peerId: sending.peerId, episodeId: sending.episodeId,
            transferId: prior.transferId, eventId: selected.body.event.id, snapshotDigest,
            requireCurrent: current, authorizeInTransaction: async tx => await authorizeJob(tx, selected) && authorizeFresh(tx),
            check: checkFor(held), apply: tx => writeCompletion(tx, approval, sending.peerId,
              sending.episodeId, prior.transferId, selected.body.event.id, snapshotDigest) } });
        const receiptTransport = await openTransport(recipient);
        if (receiptTransport && current()) {
          const response = await receiptTransport.pending(null, { signal });
          for (const reference of response.items) {
            if (!current()) return;
            await receipt.receive({ reference, transport: receiptTransport, signal });
          }
        }
        const confirmed = await storage.transaction(async tx => {
          const digest = await readCompletion(tx, approval, sending.peerId,
            sending.episodeId, prior.transferId, selected.body.event.id);
          if (digest !== snapshotDigest || !await authorizeJob(tx, selected)) return null;
          await completeOwnInteractiveAuthorJobFromTransaction(tx, selected);
          return digest;
        });
        if (confirmed === snapshotDigest) {
          completed.add(selected.operationId);
          const next = pending.find(item => item.operationId !== selected.operationId);
          if (next) { selected = next; reuse = false; }
          else return;
        }
      }
      const revision = reuse ? offered.revision : offered.revision + 1;
      if (revision > 24) return;
      await request('sender', offerFor(revision).transferId);
      const expiresAtMs = Math.min(sending.expiresAtMs, context.expiresAtMs, recipient.context.expiresAtMs,
        clock() + Math.min(packetTTL, 20_000));
      if (expiresAtMs <= clock()) return;
      if (!reuse && (offered.accepted || offered.expiresAtMs <= clock())) {
        await offer.stageOffer({ operationId: operationFor(sending, offerFor(revision).transferId, 'offer', revision),
          expectedRevision: offered.revision, expiresAtMs });
      }
      if (current()) {
        const transport = await openTransport(sender);
        if (transport && current()) await offer.sendPending({ transport, signal });
      }
      const settled = await offer.readOfferProgress();
      if (settled.status !== 'progress' || !settled.accepted || settled.revision !== revision ||
          settled.bodyDigest !== createHash('sha256').update(JSON.stringify(offerFor(revision))).digest('hex') ||
          settled.expiresAtMs <= clock()) return;
      const held = new WeakMap();
      const transferId = offerFor(revision).transferId;
      await request('sender', transferId);
      const authorizeFresh = fenceFor('sender', transferId, held);
      const interactive = createDMOwnDeviceSync({ api, storage, capability: sender, clock,
        interactive: { peerId: sending.peerId, episodeId: sending.episodeId, transferId,
          eventId: selected.body.event.id, requireCurrent: current,
          authorizeInTransaction: async tx => await authorizeJob(tx, selected) && authorizeFresh(tx),
          check: checkFor(held), capture: async tx => await authorizeJob(tx, selected) ? selected : null } });
      for (let attempt = 0; attempt < 96 && current(); attempt++) {
        const state = await interactive.readHistoryProgress();
        if (state.status !== 'progress' || state.complete) break;
        if (state.stagedThrough === state.relayAcceptedThrough) {
          const staged = await interactive.stageInteractive({ operationId: operationFor(sending, transferId, 'page', state.stagedThrough + 1),
            expectedRevision: state.stagedThrough, expiresAtMs: settled.expiresAtMs });
          if (!['staged', 'already-staged'].includes(staged?.status)) break;
        }
        const transport = await openTransport(sender);
        if (!transport || !current()) break;
        if ((await interactive.sendPending({ transport, signal })).status !== 'relay-accepted') break;
      }
    }
  }
  if (!receiving || !current()) return;
  progress.peerId = receiving.peerId;
  progress.episodeId = receiving.episodeId;
  const transport = await openTransport(recipient);
  if (!transport || !current()) return;
  const offer = createDMOwnDeviceSync({ api, storage, capability: recipient, clock,
    offer: { requireCurrent: current, apply: async (tx, value, expiresAtMs, revision) => {
      if (!await currentConsent(tx)) return null;
      return acceptOwnTransferOfferFromTransaction(tx, { storage, approval, offer: value, expiresAtMs,
        revision, nowMs: clock() });
    } } });
  const cursor = progress.receiveTransport === transport ? progress.receiveCursor ?? null : null;
  const { items, nextCursor } = await transport.pending(cursor, { signal });
  const importer = createOwnInteractiveAuthorImporter({ storage, profileId: context.profileId,
    limits, requireCurrent: current, resolveObject: () => null });
  for (const reference of items) {
    if (!current()) return;
    const offered = await offer.receive({ reference, transport, signal });
    if (offered.status === 'applied' || offered.status === 'duplicate') continue;
    const accepted = await storage.transaction(tx => readAcceptedOwnTransferOfferFromTransaction(tx,
      { storage, approval, peerId: receiving.peerId, nowMs: clock() }));
    if (!accepted || !current()) continue;
    const eventId = accepted.eventId;
    await request('recipient', accepted.transferId);
    const held = new WeakMap();
    const authorizeFresh = fenceFor('recipient', accepted.transferId, held);
    const authorize = async tx => {
      if (!await currentConsent(tx)) return false;
      const currentOffer = await readAcceptedOwnTransferOfferFromTransaction(tx,
        { storage, approval, peerId: receiving.peerId, nowMs: clock() });
      return currentOffer?.transferId === accepted.transferId && currentOffer.eventId === eventId &&
        await authorizeFresh(tx);
    };
    const interactive = createDMOwnDeviceSync({ api, storage, capability: recipient, clock,
      interactive: { peerId: receiving.peerId, episodeId: receiving.episodeId,
        transferId: accepted.transferId, eventId, requireCurrent: current,
        authorizeInTransaction: authorize, check: checkFor(held),
        apply: (tx, job) => importer.apply(tx, job, { approval, accepted,
          authorDeviceId: context.recipientDeviceId, nowMs: clock(), current: checkFor(held).bind(null, tx) }) } });
    await interactive.receive({ reference, transport, signal });
  }
  progress.receiveTransport = transport;
  progress.receiveCursor = nextCursor !== cursor ? nextCursor : null;
  const accepted = await storage.transaction(tx => readAcceptedOwnTransferOfferFromTransaction(tx,
    { storage, approval, peerId: receiving.peerId, nowMs: clock(), allowExpiredCompletion: true }));
  if (!accepted || !current()) return;
  const eventId = accepted.eventId;
  await request('recipient', accepted.transferId);
  const source = createDMOwnDeviceSync({ api, storage, capability: recipient, clock,
    interactive: { peerId: receiving.peerId, episodeId: receiving.episodeId,
      transferId: accepted.transferId, eventId, requireCurrent: current,
      authorizeInTransaction: async () => false, check: () => false,
      apply: async () => { throw new Error('Completion source does not receive events'); } } });
  const complete = await storage.transaction(tx => source.readCompletedInteractiveInTransaction(tx));
  if (!complete) return;
  const held = new WeakMap();
  const authorizeFresh = fenceFor('recipient', accepted.transferId, held);
  const authorize = async tx => {
    if (!await currentConsent(tx)) return false;
    const active = await readAcceptedOwnTransferOfferFromTransaction(tx,
      { storage, approval, peerId: receiving.peerId, nowMs: clock(), allowExpiredCompletion: true });
    return active?.transferId === accepted.transferId && active.eventId === eventId &&
      (await source.readCompletedInteractiveInTransaction(tx))?.snapshotDigest === complete.snapshotDigest &&
      await authorizeFresh(tx);
  };
  const completion = createDMOwnDeviceSync({ api, storage, capability: sender, clock,
    interactiveCompletion: { ...complete, requireCurrent: current, authorizeInTransaction: authorize,
      check: checkFor(held), capture: async tx =>
        (await source.readCompletedInteractiveInTransaction(tx))?.snapshotDigest === complete.snapshotDigest
          ? { snapshotDigest: complete.snapshotDigest } : null } });
  const state = await completion.readCompletionProgress();
  if (state.status !== 'progress') return;
  const deadline = Math.min(accepted.job.expiresAtMs, context.expiresAtMs, recipient.context.expiresAtMs,
    clock() + Math.min(packetTTL, 20_000));
  if (deadline <= clock()) return;
  if ((state.revision === 0 || state.accepted && state.expiresAtMs <= clock()) && state.revision < 24) {
    await completion.stageCompletion({ operationId: operationFor(accepted.job, accepted.transferId,
      'completion', state.revision + 1), expectedRevision: state.revision, expiresAtMs: deadline });
  }
  if (current()) {
    const reverse = await openTransport(sender);
    if (reverse && current()) await completion.sendPending({ transport: reverse, signal });
  }
}

// Limited direct path: one explicitly reviewed dialogue or addressed JPEG per
// current category consent. The protected job is checked in every Signal transaction.
async function dispatchFriendsOwnTransfer({ api, storage, sender, recipient, choice, openTransport,
  requireCurrent, signal, progress, packetTTL, clock = Date.now, interactiveAuthor }) {
  const outbound = readOwnDeviceSyncAuthority(sender);
  const inbound = readOwnDeviceSyncAuthority(recipient);
  if (!outbound || !inbound || !['text-history', 'thumbnail', 'poll', 'checklist'].includes(choice?.category) ||
      outbound.category !== choice.category || inbound.category !== choice.category ||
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
  if (choice.category === 'poll' || choice.category === 'checklist') {
    return dispatchInteractive({ api, storage, sender, recipient, choice, openTransport, requireCurrent,
      requestCurrent: interactiveAuthor?.requestCurrent, requestSignal: interactiveAuthor?.requestSignal,
      signal, progress, packetTTL, clock, approval,
      authorizeEpisode: interactiveAuthor?.authorizeEpisode,
      requestFreshness: interactiveAuthor?.requestFreshness,
      readOriginal: interactiveAuthor?.readOriginal, limits: interactiveAuthor?.limits });
  }
  const jobs = () => storage.transaction(tx => listCurrentOwnTransferJobsFromTransaction(tx,
    { storage, approval, nowMs: clock() }));
  const selected = await jobs();
  if (!current()) return;
  const sending = selected.find(job => job.role === 'sender');
  const receiving = selected.find(job => job.role === 'recipient');

  if (sending) {
    // The consent/job may outlive one Relay packet. Keep the reviewed JPEG
    // handoff inside the temporary mailbox's ordinary short packet lifetime.
    const expiresAtMs = Math.min(sending.expiresAtMs, context.expiresAtMs, recipient.context.expiresAtMs,
      choice.category === 'thumbnail' ? clock() + Math.min(20_000,
        Number.isSafeInteger(packetTTL) && packetTTL > 0 ? packetTTL : 20_000) : Number.MAX_SAFE_INTEGER);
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
    if (!reuse && (offered.accepted || offered.expiresAtMs <= clock()) && plannedRevision <= 24) {
      await offer.stageOffer({ operationId: operationFor(sending,
        ownTransferOfferFromJob(sending, plannedRevision).transferId, 'offer', plannedRevision),
        expectedRevision: offered.revision, expiresAtMs });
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
      const transferId = ownTransferOfferFromJob(sending, plannedRevision).transferId;
      const transferScope = choice.category === 'thumbnail'
        ? { preview: { peerId: sending.peerId, episodeId: sending.episodeId, transferId,
          messageId: sending.messageId, requireCurrent: current, authorizeInTransaction: authorize } }
        : { history: { peerId: sending.peerId, episodeId: sending.episodeId, transferId,
          requireCurrent: current, authorizeInTransaction: authorize,
          reviewedText: { ...sending.reviewedText, expiresAtMs: settled.expiresAtMs } } };
      const history = createDMOwnDeviceSync({ api, storage, capability: sender, clock, ...transferScope });
      // The current room capability can expire before the reviewed job. A
      // shorter packet deadline preserves the exact reviewed rows and consent.
      // Addressed JPEG pages are small, but a normal supervisor turn can be
      // longer than a short mailbox packet lifetime. Advance accepted pages
      // together so a recipient can assemble them before that deadline.
      for (let attempt = 0; attempt < (choice.category === 'thumbnail' ? 32 : 1) && current(); attempt++) {
        const state = await history.readHistoryProgress();
        if (state.status !== 'progress' || state.complete) break;
        const request = { operationId: operationFor(sending, transferId, 'page', state.stagedThrough + 1),
          expectedRevision: state.stagedThrough,
          expiresAtMs: settled.expiresAtMs };
        if (state.stagedThrough === state.relayAcceptedThrough) {
          const staged = await (choice.category === 'thumbnail' ? history.stageThumbnail(request) : history.stageHistoryText(request));
          if (!['staged', 'already-staged'].includes(staged?.status)) break;
        }
        const transport = await openTransport(sender);
        if (!transport || !current()) break;
        const sent = await history.sendPending({ transport, signal });
        if (sent.status !== 'relay-accepted') break;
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
  for (const reference of items) {
    if (!current()) return;
    const offered = await offer.receive({ reference, transport, signal });
    if (offered.status === 'applied' || offered.status === 'duplicate') continue;
    const accepted = await storage.transaction(tx => readAcceptedOwnTransferOfferFromTransaction(tx,
      { storage, approval, peerId: receiving.peerId, nowMs: clock() }));
    if (!accepted || !current()) continue;
    const authorize = async tx => {
      const held = await readAcceptedOwnTransferOfferFromTransaction(tx,
        { storage, approval, peerId: receiving.peerId, nowMs: clock() });
      return held?.transferId === accepted.transferId && (choice.category === 'thumbnail'
        ? held.messageId === accepted.messageId
        : held.reviewedText.snapshotDigest === accepted.reviewedText.snapshotDigest &&
          held.reviewedText.expiresAtMs === accepted.reviewedText.expiresAtMs);
    };
    const transferScope = choice.category === 'thumbnail'
      ? { preview: { peerId: receiving.peerId, episodeId: receiving.episodeId, transferId: accepted.transferId,
        messageId: accepted.messageId, requireCurrent: current, authorizeInTransaction: authorize } }
      : { history: { peerId: receiving.peerId, episodeId: receiving.episodeId, transferId: accepted.transferId,
        requireCurrent: current, authorizeInTransaction: authorize, reviewedText: accepted.reviewedText } };
    const history = createDMOwnDeviceSync({ api, storage, capability: recipient, clock, ...transferScope });
    await history.receive({ reference, transport, signal });
  }
  progress.receiveTransport = transport;
  progress.receiveCursor = nextCursor !== cursor ? nextCursor : null;
}

module.exports = { dispatchFriendsOwnTransfer, dispatchFriendsOwnTextTransfer: dispatchFriendsOwnTransfer,
  ownTransferOperationId: operationFor, ownInteractiveFreshnessOperationId: interactiveFreshnessOperation,
  matchesOwnInteractiveOriginalSource: matchesOriginalSource,
  readOwnInteractiveCompletionFromTransaction: readCompletion,
  writeOwnInteractiveCompletionFromTransaction: writeCompletion };
