'use strict';

const { createHash } = require('node:crypto');
const { createDMOwnDeviceSync } = require('./dm-own-device-sync.cjs');
const { readOwnDeviceSyncAuthority } = require('./friends-own-device-sync-authority.cjs');
const { persistentOwnDeviceContentConsentDigest: digest } =
  require('./friends-persistent-own-device-content-consent.cjs');
const { listPersistentOwnDeviceContentVotesFromTransaction: listVotes,
  capturePersistentOwnDeviceContentVoteInTransaction: captureVote,
  applyPersistentOwnDeviceContentVoteInTransaction: applyVote } =
  require('./friends-persistent-own-device-content-votes.cjs');
const { readCurrentPersistentOwnDeviceContentTransportFromTransaction: readTransport } =
  require('./friends-persistent-own-device-content-transport.cjs');
const { createPersistentOwnPreviewInbox } = require('./friends-persistent-own-preview-inbox.cjs');
const { createPersistentOwnTextInbox } = require('./friends-persistent-own-text-inbox.cjs');
const { createPersistentOwnTextReceipt } = require('./friends-persistent-own-text-receipt.cjs');
const { createPersistentOwnPreviewReceipt } = require('./friends-persistent-own-preview-receipt.cjs');
const { dispatchPersistentOwnTransferReceiptSend } = require('./friends-persistent-own-transfer-receipt-send.cjs');
const { createPersistentOwnInteractiveInbox } = require('./friends-persistent-own-interactive-inbox.cjs');
const { createPersistentOwnInteractiveReceipt } = require('./friends-persistent-own-interactive-receipt.cjs');
const { dispatchPersistentOwnPreviewSend } = require('./friends-persistent-own-preview-send.cjs');
const { dispatchPersistentOwnTextSend } = require('./friends-persistent-own-text-send.cjs');
const { dispatchPersistentOwnInteractiveSend } = require('./friends-persistent-own-interactive-send.cjs');
const { dispatchPersistentOwnInteractiveReceipts } = require('./friends-persistent-own-interactive-receipt-send.cjs');
const { scanPersistentOwnInteractiveAuthors } = require('./friends-persistent-own-interactive-author.cjs');

const maxSendPerPass = 3;
const maxReceivePerPass = 8;
const operationId = approvalDigest => createHash('sha256')
  .update('pawtalk-content-vote-send-v1:').update(approvalDigest).digest('hex').slice(0, 32);

function exactDirection(terms, context) {
  const index = context.senderDeviceId === terms.deviceIds[0] ? 0 : 1;
  return context.profileId === terms.profileId && context.rosterHead === terms.rosterHead &&
    terms.deviceIds.includes(context.senderDeviceId) && terms.deviceIds.includes(context.recipientDeviceId) &&
    context.senderDeviceId !== context.recipientDeviceId &&
    context.route.relayId === terms.relayId && context.route.generationId === terms.generationId &&
    context.route.origin === terms.origin && context.route.tlsFingerprint === terms.tlsFingerprint &&
    context.routeRevision === terms.permissionRevisions[index];
}

// Current signed roster keys and exact pair/route fence come from the trusted
// owner. The Relay sees only a content-purpose envelope, never a category or
// friendship episode. All E2EE votes are applied inside the protected writer.
async function dispatchPersistentOwnDeviceContentControl({ api, storage, sender, recipient,
  profileId, localDeviceId, deviceKeys, requireCurrent, openTransport, signal, progress,
  interactiveAuthor, packetTTL, clock = Date.now }) {
  const outbound = readOwnDeviceSyncAuthority(sender);
  const inbound = readOwnDeviceSyncAuthority(recipient);
  if (outbound?.contentTransport !== true || inbound?.contentTransport !== true ||
      sender.role !== 'sender' || recipient.role !== 'recipient' ||
      sender.deviceId !== localDeviceId || recipient.deviceId !== localDeviceId ||
      sender.context.profileId !== profileId || recipient.context.profileId !== profileId ||
      !(signal instanceof AbortSignal) || !progress || typeof requireCurrent !== 'function' ||
      typeof openTransport !== 'function' || !Number.isSafeInteger(packetTTL) || packetTTL <= 0) return;
  const live = terms => !signal.aborted && requireCurrent(terms) === true &&
    outbound.current() && inbound.current() && clock() < terms.expiresAtMs;
  const pending = await storage.transaction(tx => listVotes(tx,
    { profileId, localDeviceId, deviceKeys, requireCurrent: live, nowMs: clock() }));
  const termsByDigest = new Map((pending ?? []).filter(terms =>
    exactDirection(terms, sender.context) && exactDirection(terms, recipient.context))
    .map(terms => [digest(terms), terms]));
  if (!termsByDigest.size) return;
  const previewInboxes = new Map([...termsByDigest].filter(([, terms]) => terms.category === 'thumbnail')
    .map(([approvalDigest, terms]) => [approvalDigest, createPersistentOwnPreviewInbox({
      storage, localDeviceId, terms, approvalDigest, requireCurrent: live, packetTTL, clock })]));
  const textInboxes = new Map([...termsByDigest].filter(([, terms]) => terms.category === 'text-history')
    .map(([approvalDigest, terms]) => [approvalDigest, createPersistentOwnTextInbox({
      storage, localDeviceId, terms, approvalDigest, requireCurrent: live, packetTTL, clock })]));
  const appliedReceipts = new Map([...termsByDigest].filter(([, terms]) =>
    ['text-history', 'thumbnail'].includes(terms.category)).map(([approvalDigest, terms]) =>
    [approvalDigest, (terms.category === 'text-history' ? createPersistentOwnTextReceipt :
      createPersistentOwnPreviewReceipt)({ storage, localDeviceId, terms, approvalDigest,
      requireCurrent: live, clock })]));
  const interactiveInboxes = new Map(typeof interactiveAuthor?.forStorage === 'function'
    ? [...termsByDigest].filter(([, terms]) => ['poll', 'checklist'].includes(terms.category))
      .map(([approvalDigest, terms]) => [approvalDigest, createPersistentOwnInteractiveInbox({
        storage, localDeviceId, terms, approvalDigest, requireCurrent: live,
        interactiveAuthor, packetTTL, clock })]) : []);
  const interactiveReceipts = new Map([...interactiveInboxes].map(([approvalDigest]) =>
    [approvalDigest, createPersistentOwnInteractiveReceipt({ storage, localDeviceId,
      terms: termsByDigest.get(approvalDigest), approvalDigest, requireCurrent: live, clock })]));
  const currentTransport = async (tx, terms) => {
    const row = await readTransport(tx, { profileId, deviceId: localDeviceId,
      peerDeviceId: terms.deviceIds.find(deviceId => deviceId !== localDeviceId),
      route: recipient.context.route, rosterHead: terms.rosterHead, nowMs: clock() });
    return row?.approvalDigest === terms.transportDigest &&
      row.permissionRevisions.join('.') === terms.permissionRevisions.join('.');
  };
  const scope = terms => ({ terms, localDeviceId, deviceKeys, requireCurrent: live, nowMs: clock() });
  let sendTransport;
  for (const [approvalDigest, terms] of [...termsByDigest].slice(0, maxSendPerPass)) {
    if (!live(terms)) break;
    const engine = createDMOwnDeviceSync({ api, storage, capability: sender, clock,
      contentOutbox: { kind: 'consent-vote', keyId: approvalDigest,
        requireCurrent: () => live(terms), authorizeData: () => false, check: () => live(terms),
        async capture(tx) {
          const vote = await captureVote(tx, scope(terms));
          return vote && { approvalDigest, ...vote };
        } } });
    const state = await engine.readContentProgress();
    if (state.status !== 'progress') continue;
    if (state.revision === 0) {
      const expiresAtMs = Math.min(terms.expiresAtMs, sender.context.expiresAtMs,
        recipient.context.expiresAtMs, clock() + packetTTL);
      if (expiresAtMs > clock()) await engine.stageContentPacket({ operationId: operationId(approvalDigest),
        expectedRevision: 0, expiresAtMs });
    }
    if (live(terms)) {
      sendTransport ??= await openTransport(sender);
      if (sendTransport) await engine.sendPending({ transport: sendTransport, signal });
    }
  }
  const refreshInteractive = async () => {
    if (typeof interactiveAuthor?.requestFreshness !== 'function') return;
    for (const [approvalDigest, inbox] of interactiveInboxes) {
      const terms = termsByDigest.get(approvalDigest);
      if (!live(terms)) continue;
      const pending = await storage.transaction(tx => inbox.pendingTransfers(tx));
      for (const t of pending.slice(0, 4)) {
        if (!live(terms)) return;
        await interactiveAuthor.requestFreshness({ storage, ...inbox.freshness(t),
          signal, requireCurrent: () => live(terms) });
      }
    }
  };
  await refreshInteractive();
  const transport = await openTransport(recipient);
  if (!transport || signal.aborted) return;
  const receive = createDMOwnDeviceSync({ api, storage, capability: recipient, clock,
    contentInbox: { requireCurrent: () => !signal.aborted && inbound.current(),
      async authorizeData(tx, body) {
        const terms = termsByDigest.get(body.payload?.d);
        const inbox = body.kind === 'transfer-receipt' && body.payload?.phase === 'applied'
          ? appliedReceipts.get(body.payload?.d)
          : body.kind === 'interactive-receipt' ? interactiveReceipts.get(body.payload?.d)
            : previewInboxes.get(body.payload?.d) ?? textInboxes.get(body.payload?.d) ??
              interactiveInboxes.get(body.payload?.d);
        return !!terms && !!inbox && live(terms) && await currentTransport(tx, terms) &&
          await inbox.authorized(tx, body);
      },
      async apply(tx, body) {
        if (body.kind !== 'consent-vote') {
          const inbox = body.kind === 'transfer-receipt' && body.payload?.phase === 'applied'
            ? appliedReceipts.get(body.payload?.d)
            : body.kind === 'interactive-receipt' ? interactiveReceipts.get(body.payload?.d)
              : previewInboxes.get(body.payload?.d) ?? textInboxes.get(body.payload?.d) ??
                interactiveInboxes.get(body.payload?.d);
          return inbox ? inbox.apply(tx, body) : null;
        }
        const { approvalDigest, deviceId, signature } = body.payload;
        const terms = termsByDigest.get(approvalDigest);
        if (!terms || !live(terms) || deviceId !== recipient.context.senderDeviceId) return null;
        return applyVote(tx, scope(terms), { deviceId, signature });
      } } });
  if (progress.transport !== transport) {
    progress.transport = transport;
    progress.cursor = null;
    progress.references = [];
    progress.unacknowledged = false;
  }
  if (!progress.references.length) {
    const { items, nextCursor } = await transport.pending(progress.cursor, { signal });
    progress.references = [...items];
    progress.nextCursor = nextCursor;
    progress.unacknowledged = false;
  }
  for (const reference of progress.references.splice(0, maxReceivePerPass)) {
    if (signal.aborted || !inbound.current()) return;
    const result = await receive.receive({ reference, transport, signal });
    if (result?.acknowledged !== true) progress.unacknowledged = true;
  }
  if (!progress.references.length) {
    progress.cursor = progress.unacknowledged ? null :
      progress.nextCursor !== progress.cursor ? progress.nextCursor : null;
    progress.unacknowledged = false;
  }
  await refreshInteractive();
  progress.transferReason = null;
  for (const [approvalDigest, terms] of termsByDigest) {
    if (live(terms) && ['poll', 'checklist'].includes(terms.category) &&
        typeof interactiveAuthor?.listOriginals === 'function') {
      try {
        await scanPersistentOwnInteractiveAuthors({ storage, terms, localDeviceId, approvalDigest,
          requireCurrent: live, readOriginals: interactiveAuthor.listOriginals, clock });
      } catch { progress.transferReason = 'transfer-failed'; }
    }
    if (live(terms) && interactiveInboxes.has(approvalDigest)) {
      try {
        await dispatchPersistentOwnTransferReceiptSend({ api, storage, sender, recipient,
          terms, approvalDigest, role: 'sender', openTransport,
          transportCurrent: currentTransport, requireCurrent: live, signal, packetTTL, clock });
        await dispatchPersistentOwnInteractiveReceipts({ api, storage, sender, recipient,
          terms, inbox: interactiveInboxes.get(approvalDigest), interactiveAuthor,
          transportCurrent: currentTransport, openTransport, signal, requireCurrent: live,
          packetTTL, clock });
        await dispatchPersistentOwnInteractiveSend({ api, storage, sender, recipient,
          terms, approvalDigest, openTransport, signal, requireCurrent: live,
          interactiveAuthor, packetTTL, clock });
      } catch { progress.transferReason = 'transfer-failed'; }
    }
    if (!live(terms) || !['thumbnail', 'text-history'].includes(terms.category)) continue;
    try {
      await dispatchPersistentOwnTransferReceiptSend({ api, storage, sender, recipient,
        terms, approvalDigest, role: 'recipient', openTransport,
        transportCurrent: currentTransport, requireCurrent: live, signal, packetTTL, clock });
      await dispatchPersistentOwnTransferReceiptSend({ api, storage, sender, recipient,
        terms, approvalDigest, role: 'sender', openTransport,
        transportCurrent: currentTransport, requireCurrent: live, signal, packetTTL, clock });
      await (terms.category === 'thumbnail' ? dispatchPersistentOwnPreviewSend : dispatchPersistentOwnTextSend)({ api, storage, sender, recipient,
        terms, approvalDigest, openTransport, signal, requireCurrent: live, packetTTL, clock });
    } catch {
      // Do not expose a preview, message ID, peer or consent digest through
      // runtime diagnostics. Ordinary control votes remain available.
      progress.transferReason = 'transfer-failed';
    }
  }
}

module.exports = { dispatchPersistentOwnDeviceContentControl };
