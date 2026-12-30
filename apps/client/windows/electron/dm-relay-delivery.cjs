'use strict';

const { createHash } = require('node:crypto');
const { readAuthenticatedDirectMailboxRoute, readAuthenticatedDirectMailboxStorage, requireDirectMailbox } = require('./dm-relay-mailbox.cjs');
const { copyDMAddress, receiveDMText, retryDMReceipt, acceptDMReceipt, acceptDiscoveredDMEnvelope } = require('./dm-message-delivery.cjs');
const { createDMReadReceiptReceiver } = require('./dm-read-receipt.cjs');
const { createDMTextMutationReceiver } = require('./dm-text-mutation-receive.cjs');
const { listStagedOutgoingDMText, readStagedOutgoingDMTextFromTransaction,
  readStagedOutgoingDMSharedCommunityFromTransaction } = require('./dm-outgoing-text.cjs');
const { markTextDispatch, recordOutgoingAcceptance } = require('./dm-outgoing-history.cjs');
const { createDMIncomingFileReceiver } = require('./dm-incoming-file.cjs');
const { createDMFileRecoveryReceiver } = require('./dm-file-recovery-control.cjs');
const { createDMSharedPinReceiver } = require('./dm-shared-pin-receive.cjs');
const { persistReceivedFriendsFile } = require('./friends-received-file-store.cjs');
const { readStandbyPacketDigest, validStandbyDigest } = require('./dm-standby-packet.cjs');

const activeInboxPages = new WeakSet();
const hexID = /^[a-f0-9]{64}$/;

class OutgoingAuthorityLost extends Error {}
class OutgoingAlreadyDelivered extends Error {}

// Observer state describes one live handoff. Its callbacks cannot affect delivery.
function observeRelayTransmit(onTransmit, { peerId, messageId, pairRevision }, requireCurrent) {
  let active = true;
  let finish;
  try {
    finish = onTransmit({ peerId, messageId, pairRevision, requireCurrent() {
      try { return active && requireCurrent() === true; } catch { return false; }
    } });
  } catch { /* The protected send has already started. */ }
  return () => {
    if (!active) return;
    active = false;
    try { if (typeof finish === 'function') finish(); } catch { /* Delivery is independent of the observer. */ }
  };
}

// Main obtains a current route lease first. The protected store owns the
// relationship check, including at the synchronous HTTPS handoff.
async function submitStagedRelayDMText({ storage, mailbox, address, withCurrent, requireCurrent, checkRouteBinding, routeRevision,
  standbyDigest, signal, onTransmit, onAttempt, sharedCommunityAuthorize, now = Date.now }) {
  const target = copyDMAddress(address);
  if (typeof withCurrent !== 'function' || typeof requireCurrent !== 'function' || typeof now !== 'function' ||
      (sharedCommunityAuthorize !== undefined && (typeof sharedCommunityAuthorize !== 'function' ||
        standbyDigest !== undefined || typeof onTransmit === 'function')) ||
      (standbyDigest !== undefined && (!validStandbyDigest(standbyDigest) || typeof checkRouteBinding !== 'function'))) {
    throw new TypeError('Trusted DM send authority is required');
  }
  let lastObserved = 0;
  function liveTime() {
    signal?.throwIfAborted();
    const at = now();
    if (!Number.isSafeInteger(at) || at <= 0 || at < lastObserved || requireCurrent() !== true) {
      throw new OutgoingAuthorityLost('local-time-or-authority');
    }
    lastObserved = at;
    return at;
  }
  async function readPrepared(tx) {
    if (await readStandbyPacketDigest(tx, target) !== (standbyDigest ?? null)) return null;
    const prepared = sharedCommunityAuthorize
      ? await readStagedOutgoingDMSharedCommunityFromTransaction(tx,
        { storage, address: target, nowMs: liveTime(), authorize: sharedCommunityAuthorize })
      : await readStagedOutgoingDMTextFromTransaction(tx, { storage, address: target, nowMs: liveTime(),
        includeLogicalText: typeof onTransmit === 'function' });
    if (prepared && checkRouteBinding && !await checkRouteBinding(tx, prepared.expiresAtMs)) return null;
    return prepared;
  }
  let finishTransmit;
  try {
    const storageClass = readAuthenticatedDirectMailboxStorage(mailbox, target.senderProfileId, target.senderDeviceId);
    const prepared = await withCurrent(() => storage.transaction(readPrepared));
    if (!prepared) return { status: 'unavailable' };
    if (liveTime() >= prepared.expiresAtMs) return { status: 'unavailable' };
    if (prepared.receiptDigest !== null) return { status: 'delivered' };
    const ciphertext = Buffer.from(prepared.ciphertext);
    function checkExact(current) {
      if (!current || current.expiresAtMs !== prepared.expiresAtMs ||
          !current.ciphertext.equals(ciphertext) || liveTime() >= current.expiresAtMs) return false;
      if (current.receiptDigest !== null) throw new OutgoingAlreadyDelivered();
      return true;
    }
    const sequence = await mailbox.submit({
      recipientId: target.recipientProfileId, recipientDeviceId: target.recipientDeviceId,
      envelopeId: target.envelopeId, expiresAtMs: prepared.expiresAtMs, ciphertext,
      ...(routeRevision !== undefined && { routeRevision }),
    }, { signal, async withSend(start) {
      // The write must commit before any bytes can leave the process. A lost
      // reply after this point must never look like a locally expired draft.
      const recorded = await withCurrent(() => storage.transaction(async tx => {
        return checkExact(await readPrepared(tx)) && await markTextDispatch(tx, target);
      }));
      if (recorded !== true) throw new OutgoingAuthorityLost('dispatch-record');
      const handedOff = await withCurrent(() => storage.transaction(async tx => {
        const current = await readPrepared(tx);
        if (!checkExact(current)) return false;
        start();
        if (typeof onTransmit === 'function' && current.logicalText) {
          finishTransmit ??= observeRelayTransmit(onTransmit, { peerId: target.recipientProfileId, ...current.logicalText }, () => {
            const at = now();
            return !signal?.aborted && Number.isSafeInteger(at) && at >= lastObserved && at < current.expiresAtMs && requireCurrent() === true;
          });
        }
        return true;
      }));
      if (handedOff !== true) throw new OutgoingAuthorityLost('handoff-record');
    } });
    await storage.transaction(tx => recordOutgoingAcceptance(tx, target, storageClass));
    return { status: 'relay-accepted', sequence, ...(storageClass && { storageClass }) };
  } catch (error) {
    if (error instanceof OutgoingAlreadyDelivered) return { status: 'delivered' };
    if (error instanceof OutgoingAuthorityLost || error?.code === 'DM_RELAY_MAILBOX_DENIED') {
      try { onAttempt?.('submit-denial', error instanceof OutgoingAuthorityLost ? error.message || 'local-authority' : 'relay-denied'); } catch {}
      return { status: 'authority-expired' };
    }
    if (['DM_RELAY_MAILBOX_CLOSED', 'DM_RELAY_MAILBOX_BUSY'].includes(error?.code) && !signal?.aborted) return { status: 'retry' };
    throw error;
  } finally {
    finishTransmit?.();
  }
}

async function processRelayOutboxPage({ storage, local, cursor = null, resolveRoute, signal, mayProceed,
  shouldAttempt = () => true, onAccepted, onTransmit, onAttempt, now = Date.now }) {
  if (typeof resolveRoute !== 'function' || typeof mayProceed !== 'function') {
    throw new TypeError('Trusted DM outbox route authority is required');
  }
  function checkCurrent() {
    signal?.throwIfAborted();
    if (mayProceed() !== true) throw new OutgoingAuthorityLost();
  }
  checkCurrent();
  let page;
  try {
    page = await listStagedOutgoingDMText({ storage, cursor, nowMs: now(),
      senderProfileId: local.profileId, senderDeviceId: local.deviceId });
  } catch (error) {
    const code = error?.message === 'Invalid outgoing DM text queue' ? 'queue-invalid' :
      error?.message === 'Invalid outgoing DM text marker' ? 'marker-invalid' :
      error?.message === 'Friends delivery lease ended' ? 'delivery-lease-ended' :
      typeof error?.code === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(error.code) ? error.code :
      /transaction|sqlite|database|busy|locked/iu.test(error?.message ?? '') ? 'storage-error' : 'unknown';
    try { onAttempt?.('list-error', code); } catch {}
    throw error;
  }
  const { items, nextCursor } = page;
  checkCurrent();
  const summary = { accepted: 0, delivered: 0, deferred: 0, failed: 0, nextCursor };
  for (const { address, expiresAtMs } of items) {
    let route;
    try {
      if (!shouldAttempt(address)) continue;
      route = await resolveRoute({ ...address }, signal);
      checkCurrent();
      if (!route) {
        try { onAttempt?.('route', 'unavailable'); } catch {}
        summary.deferred++;
        continue;
      }
      const result = await submitStagedRelayDMText({ storage, address, mailbox: route.mailbox,
        withCurrent: callback => route.withCurrent(callback),
        ...(route.checkRouteBinding && { checkRouteBinding: (tx, expiresAtMs) => route.checkRouteBinding(tx, expiresAtMs) }),
        routeRevision: route.routeRevision, standbyDigest: route.standbyDigest,
        requireCurrent: () => mayProceed() === true && route.requireCurrent() === true, signal, onTransmit, onAttempt, now });
      checkCurrent();
      try { onAttempt?.('submit', result?.status ?? 'unknown'); } catch {}
      if (result.status === 'relay-accepted') {
        summary.accepted++;
        onAccepted?.(address, expiresAtMs);
      } else if (result.status === 'delivered') summary.delivered++;
      else summary.deferred++;
    } catch (error) {
      try { onAttempt?.('error', error?.code ?? error?.name ?? 'unknown'); } catch {}
      checkCurrent();
      summary.failed++;
    } finally {
      await route?.release?.();
    }
  }
  return summary;
}

function fetchAddress(address, reverse = false) {
  return reverse
    ? { senderId: address.recipientProfileId, senderDeviceId: address.recipientDeviceId, envelopeId: address.envelopeId }
    : { senderId: address.senderProfileId, senderDeviceId: address.senderDeviceId, envelopeId: address.envelopeId };
}

function requireLiveExpiry(expiresAtMs) {
  if (!Number.isSafeInteger(expiresAtMs) || expiresAtMs <= Date.now()) {
    throw new Error('DM envelope expiry is missing or expired');
  }
}

async function fetchExact(mailbox, reference, expiresAtMs, guard) {
  requireLiveExpiry(expiresAtMs);
  const packet = await mailbox.fetch(reference, guard);
  if (packet.expiresAtMs !== expiresAtMs) throw new Error('DM envelope expiry differs from the addressed transfer');
  requireLiveExpiry(expiresAtMs);
  return packet.ciphertext;
}

function receiptPublisher(mailbox, target, expiresAtMs, guard, routeRevision) {
  if (mailbox != null) requireDirectMailbox(mailbox, target.recipientProfileId, target.recipientDeviceId, 'send');
  return async (_address, ciphertext) => {
    requireDirectMailbox(mailbox, target.recipientProfileId, target.recipientDeviceId, 'send');
    requireLiveExpiry(expiresAtMs);
    await mailbox.submit({
      recipientId: target.senderProfileId, recipientDeviceId: target.senderDeviceId,
      envelopeId: target.envelopeId, expiresAtMs, ciphertext,
      ...(routeRevision !== undefined && { routeRevision }),
    }, guard);
  };
}

// Trusted callers supply the exact transfer address, an immutable deadline,
// freshly authorized mailbox handles, and the pair-bound crypto store.
async function receiveRelayDMText({ address, expiresAtMs, storage, inbox, receiptRoute }) {
  const target = copyDMAddress(address);
  requireDirectMailbox(inbox, target.recipientProfileId, target.recipientDeviceId, 'receive');
  const publishReceipt = receiptPublisher(receiptRoute, target, expiresAtMs);
  const reference = fetchAddress(target);
  const ciphertext = await fetchExact(inbox, reference, expiresAtMs);
  return receiveDMText({
    address: target, ciphertext, storage, relay: {
      publishReceipt,
      acknowledge: (_address, digest) => inbox.acknowledge(reference, digest),
    },
  });
}

async function retryRelayDMReceipt({ address, expiresAtMs, storage, receiptRoute }) {
  const target = copyDMAddress(address);
  requireLiveExpiry(expiresAtMs);
  requireDirectMailbox(receiptRoute, target.recipientProfileId, target.recipientDeviceId, 'send');
  return retryDMReceipt({
    address: target, storage, relay: { publishReceipt: receiptPublisher(receiptRoute, target, expiresAtMs) },
  });
}

async function receiveRelayDMReceipt({ address, expiresAtMs, storage, inbox }) {
  const target = copyDMAddress(address);
  requireDirectMailbox(inbox, target.senderProfileId, target.senderDeviceId, 'receive');
  const reference = fetchAddress(target, true);
  const ciphertext = await fetchExact(inbox, reference, expiresAtMs);
  const digest = createHash('sha256').update(ciphertext).digest('hex');
  const result = await acceptDMReceipt({ address: target, ciphertext, storage });
  try {
    await inbox.acknowledge(reference, digest);
    return { ...result, relayAcknowledged: true };
  } catch (error) {
    if (typeof error?.code !== 'string' || !error.code.startsWith('DM_RELAY_MAILBOX_')) throw error;
    // Delivery is durable even when the Relay settlement response is lost.
    return { ...result, relayAcknowledged: false };
  }
}

// Main supplies a freshly authorized pair owner. Null means the sender is
// unknown or currently untrusted, so its ciphertext is never fetched.
async function processRelayInboxPage({ inbox, local, cursor = null, selected, resolvePeer, signal, mayProceed, onTextCommitted,
  onDeliveryCommitted, withHandoff, onSelectedAttempt }) {
  const { profileId, deviceId } = local;
  requireDirectMailbox(inbox, profileId, deviceId, 'receive');
  if (typeof resolvePeer !== 'function') throw new TypeError('Trusted DM peer resolver is required');
  const requireCurrent = () => {
    signal?.throwIfAborted();
    if (mayProceed && mayProceed() !== true) throw new Error('Relay inbox lease expired');
  };
  requireCurrent();
  if (activeInboxPages.has(inbox)) {
    throw Object.assign(new Error('Relay inbox page already active'), { code: 'DM_RELAY_MAILBOX_BUSY' });
  }
  activeInboxPages.add(inbox);
  try {
    return await readRelayInboxPage(inbox, profileId, deviceId, cursor, selected, resolvePeer, signal, requireCurrent, onTextCommitted,
      onDeliveryCommitted, withHandoff, onSelectedAttempt);
  } finally {
    activeInboxPages.delete(inbox);
  }
}

function selectInboxAttachment(input, route) {
  const { relayId, generationId, senderId, senderDeviceId, envelopeId, expiresAtMs, packetDigest } = input ?? {};
  if (relayId !== route.relayId || generationId !== route.generationId ||
      ![senderId, senderDeviceId, envelopeId, packetDigest].every(value => typeof value === 'string' && hexID.test(value)) ||
      !Number.isSafeInteger(expiresAtMs) || expiresAtMs <= Date.now()) return [];
  return [{ senderId, senderDeviceId, envelopeId, expiresAtMs, packetDigest }];
}

async function readRelayInboxPage(inbox, profileId, deviceId, cursor, selected, resolvePeer, signal, requireCurrent, onTextCommitted,
  onDeliveryCommitted, withHandoff, onSelectedAttempt) {
  const route = readAuthenticatedDirectMailboxRoute(inbox, profileId, deviceId, 'receive');
  // Main derives this selection from the authenticated protected file record.
  // The ordinary mailbox sweep remains available for unselected copies.
  const exact = selected !== undefined;
  const inboxGuard = withHandoff ? { signal, withSend: start => withHandoff(() => { requireCurrent(); start(); }) }
    : { signal, beforeSend: requireCurrent };
  const page = exact ? { items: selectInboxAttachment(selected, route), nextCursor: null }
    : await inbox.pending(cursor, inboxGuard);
  function guardDeadline(deadline, requirePeer, withPeer) {
    function check() {
      requireCurrent();
      requireLiveExpiry(deadline);
    }
    if (withPeer) return { signal, withSend: start => withPeer(() => { check(); start(); }) };
    return { signal, async beforeSend() {
      check();
      await requirePeer?.();
      check();
    } };
  }
  requireCurrent();

  const summary = { processed: 0, deferred: 0, skipped: 0, failed: 0, nextCursor: page.nextCursor };
  for (const reference of page.items) {
    let committed = false;
    let peer;
    try {
      requireCurrent();
      if (reference.expiresAtMs <= Date.now()) {
        summary.skipped++;
        continue;
      }
      const target = copyDMAddress({
        senderProfileId: reference.senderId, senderDeviceId: reference.senderDeviceId,
        envelopeId: reference.envelopeId, recipientProfileId: profileId, recipientDeviceId: deviceId,
      });
      const referenceAddress = fetchAddress(target);
      peer = await resolvePeer({
        senderProfileId: target.senderProfileId, senderDeviceId: target.senderDeviceId,
        recipientProfileId: target.recipientProfileId, recipientDeviceId: target.recipientDeviceId,
      }, signal, async (requirePeerCurrent, withPeerCurrent) => {
        requireCurrent();
        const proof = await inbox.fetchSignalIdentity(referenceAddress,
          guardDeadline(reference.expiresAtMs, requirePeerCurrent, withPeerCurrent));
        requireCurrent();
        return proof;
      }, route, target.envelopeId);
      requireCurrent();
      if (!peer || (exact && (!inbox.supportsAttachmentReferences || typeof peer.attachment?.shouldDownload !== 'function'))) {
        summary.skipped++;
        continue;
      }
      const { storage, receiptRoute, receiptRouteRevision, requireCurrent: requirePeerCurrent, withCurrent: withPeerCurrent } = peer;
      if (typeof storage?.transaction !== 'function') throw new Error('Protected DM peer storage unavailable');
      function verifyPacket() {
        requireCurrent();
        if ((peer.standby || peer.temporary) && requirePeerCurrent?.() !== true) throw new Error('DM transport authority expired');
        requireLiveExpiry(reference.expiresAtMs);
      }
      const guard = guardDeadline(reference.expiresAtMs, requirePeerCurrent, peer.withHandoff ?? withPeerCurrent);
      const ciphertext = await fetchExact(inbox, referenceAddress, reference.expiresAtMs, guard);
      requireCurrent();
      const packetDigest = createHash('sha256').update(ciphertext).digest('hex');
      if (exact && packetDigest !== reference.packetDigest) throw new Error('Selected Friends file ciphertext changed');
      let attachment;
      let attachmentGuard;
      // The trusted peer owner opts in only with current authorization for
      // both devices and an already protected local media directory.
      if (peer.attachment && inbox.supportsAttachmentReferences) {
        const { directory, originAuthorization, recipientAuthorization, routeRevision, mayReceive, shouldDownload,
          supportsPreview } = peer.attachment;
        const { relayId, generationId } = readAuthenticatedDirectMailboxRoute(inbox, profileId, deviceId, 'receive');
        attachmentGuard = guardDeadline(reference.expiresAtMs, async () => {
          if (mayReceive() !== true) throw new Error('Friends file authorization expired');
          await requirePeerCurrent?.();
          if (mayReceive() !== true) throw new Error('Friends file authorization expired');
        }, withPeerCurrent && (start => withPeerCurrent(() => {
          if (mayReceive() !== true) throw new Error('Friends file authorization expired');
          start();
        })));
        attachment = createDMIncomingFileReceiver({ storage, address: target, originAuthorization, recipientAuthorization,
          relayId, generationId, expiresAtMs: reference.expiresAtMs, routeRevision, shouldDownload, supportsPreview, signal,
          requireCurrent: () => { requireCurrent(); return mayReceive() === true; },
          resolveReference: objectId => inbox.fetchAttachmentReference({ ...referenceAddress, objectId }, attachmentGuard),
          persist: context => persistReceivedFriendsFile({ directory, ...context,
            download: ({ offset, ciphertextBytes, consume }) => inbox.downloadAttachment({ ...referenceAddress,
              objectId: context.reference.objectId, offset, ciphertextBytes, consume }, attachmentGuard) }),
        });
      }
      // The protected peer resolver can opt in with verified roster and
      // object authority. Relay discovery itself grants no interactive access.
      const recovery = !exact && typeof peer.fileRecovery?.apply === 'function' ? {
        ...createDMFileRecoveryReceiver({
          storage, address: target, expiresAtMs: reference.expiresAtMs, signal,
          requireCurrent() {
            verifyPacket();
            return true;
          },
          apply: request => peer.fileRecovery.apply(request, verifyPacket),
        }),
        ...(typeof peer.isEstablishedPacket === 'function' && { isEstablishedPacket: packet => peer.isEstablishedPacket(packet) }),
      } : undefined;
      const readReceipt = !exact && !peer.temporary && typeof peer.isEstablishedPacket === 'function' ? {
        isEstablishedPacket: packet => peer.isEstablishedPacket(packet) === true,
        receiver: createDMReadReceiptReceiver({ requireCurrent() { verifyPacket(); return true; } }),
      } : undefined;
      const textMutation = !exact && peer.textMutation && {
        isEstablishedPacket: peer.isEstablishedPacket,
        receiver: createDMTextMutationReceiver({ ...peer.textMutation, expiresAtMs: reference.expiresAtMs, requireCurrent() {
          verifyPacket();
          return true;
        } }),
      };
      const sharedPin = !exact && peer.sharedPin && {
        isEstablishedPacket: peer.isEstablishedPacket,
        receiver: createDMSharedPinReceiver({ ...peer.sharedPin, expiresAtMs: reference.expiresAtMs, requireCurrent() {
          verifyPacket();
          return true;
        } }),
      };
      const sharedCommunity = !exact && peer.sharedCommunity && {
        isEstablishedPacket: peer.isEstablishedPacket,
        stage: (tx, address, plaintext, digest) => peer.sharedCommunity.stage(tx, address, plaintext, digest),
        retry: (tx, address, receipt, digest) => peer.sharedCommunity.retry(tx, address, receipt, digest),
      };
      const routeProposal = !exact && peer.routeProposal && {
        isEstablishedPacket: peer.isEstablishedPacket,
        stage: (tx, address, plaintext, digest) => peer.routeProposal.stage(tx, address, plaintext, digest, reference.expiresAtMs),
        retry: (tx, address, receipt, digest) => peer.routeProposal.retry(tx, address, receipt, digest, reference.expiresAtMs),
      };
      const temporaryRendezvous = !exact && peer.temporaryRendezvous && {
        isEstablishedPacket: peer.temporaryRendezvous.isEstablishedPacket,
        stage: (tx, address, plaintext, digest) => peer.temporaryRendezvous.stage(tx, address, plaintext, digest, reference.expiresAtMs),
        retry: (tx, address, receipt, digest) => peer.temporaryRendezvous.retry(tx, address, receipt, digest, reference.expiresAtMs),
      };
      const lifecycleOrigin = !exact && peer.lifecycleOrigin;
      const lifecycleChallenge = !exact && peer.lifecycleChallenge;
      const lifecycleResponse = !exact && peer.lifecycleResponse;
      const lifecycleEvidence = !exact && peer.lifecycleEvidence;
      const typing = !exact && peer.typing && {
        isEstablishedPacket: peer.typing.isEstablishedPacket,
        stage: (tx, address, plaintext, packet, digest) => peer.typing.stage(tx, address, plaintext, packet, digest,
          reference.expiresAtMs),
        retry: (tx, address, digest, packet) => peer.typing.retry(tx, address, digest, packet),
      };
      const reportNotification = !exact && Boolean(peer.notificationPair) && typeof onTextCommitted === 'function';
      const notificationTarget = notification => reportNotification && notification ? {
        peerId: target.senderProfileId, ...notification, ...peer.notificationPair,
      } : undefined;
      const result = await acceptDiscoveredDMEnvelope({ address: target, ciphertext, storage, attachment, requireExistingAttachment: exact,
        authorizeRoute: peer.authorizeRoute,
        interactive: peer.interactive, recovery, readReceipt, profile: exact ? undefined : peer.profile,
        textMutation, sharedPin, sharedCommunity, routeProposal, temporaryRendezvous, lifecycleOrigin, lifecycleChallenge, lifecycleResponse, lifecycleEvidence,
        typing,
        standby: peer.standby, temporary: peer.temporary, signal, requireCurrent: verifyPacket, reportNewText: true,
        reportNewInteractive: reportNotification,
        ...(peer.readReceiptFriendSinceMs > 0 && peer.readReceiptFriendSinceMs < reference.expiresAtMs && {
          readReceiptContext: { friendSinceMs: peer.readReceiptFriendSinceMs, expiresAtMs: reference.expiresAtMs },
        }) });
      committed = true;
      requireCurrent();
      if (result.kind === 'receipt' && !result.duplicate) onDeliveryCommitted?.();
      if (result.kind === 'friends-typing-control' && !result.duplicate) {
        onTextCommitted?.(result.kind, { peerId: target.senderProfileId,
          peerDeviceId: target.senderDeviceId });
      }
      if ((result.kind === 'friends-lifecycle-challenge' || result.kind === 'friends-lifecycle-response') &&
          !result.duplicate) onTextCommitted?.(result.kind);

      if (result.kind === 'text') {
        if (!result.duplicate) onTextCommitted?.(undefined,
          notificationTarget(result.newTextMessageId && { messageId: result.newTextMessageId }));
        if (result.historyChanged === true) onTextCommitted?.('friends-text-mutation');
        const publish = receiptPublisher(receiptRoute, target, reference.expiresAtMs, guard, receiptRouteRevision);
        await publish(target, result.receipt);
      }
      if (result.kind === 'friends-text-mutation' || result.kind === 'friends-shared-pin') {
        if (result.historyChanged === true) onTextCommitted?.(result.kind);
        const publish = receiptPublisher(receiptRoute, target, reference.expiresAtMs, guard, receiptRouteRevision);
        await publish(target, result.receipt);
      }
      if (result.kind === 'attachment') {
        const { receipt, duplicate, pending, notification } = await attachment.finish(packetDigest, { reportNewMessage: reportNotification });
        if (pending) {
          if (!duplicate || !result.duplicate) onTextCommitted?.('friends-file-announced', notificationTarget(notification));
          summary.deferred++;
          continue;
        }
        if (!duplicate) {
          onTextCommitted?.(peer.attachment.shouldDownload ? 'friends-file-stored' : undefined, notificationTarget(notification));
        }
        const publish = receiptPublisher(receiptRoute, target, reference.expiresAtMs, attachmentGuard, receiptRouteRevision);
        await publish(target, receipt);
      }
      if (result.kind === 'friends-interactive') {
        if (result.historyChanged === true) onTextCommitted?.(result.kind, notificationTarget(result.notification));
        if (peer.interactive.receipts === true && result.receiptWithheld !== true) {
          if (!Buffer.isBuffer(result.receipt)) throw new Error('Committed interactive event requires a device receipt');
          const publish = receiptPublisher(receiptRoute, target, reference.expiresAtMs, guard, receiptRouteRevision);
          await publish(target, result.receipt);
        }
      }
      if (result.kind === 'friends-read-receipt' && !result.duplicate) onTextCommitted?.(result.kind);
      if (result.kind === 'friends-profile' && result.contactPresenceChanged === true) onTextCommitted?.('friends-contact-presence');
      if (result.kind === 'friends-relay-route-proposal' && !result.duplicate) {
        onTextCommitted?.(result.kind, { peerId: target.senderProfileId, peerDeviceId: target.senderDeviceId });
      }
      if (result.kind === 'friends-file-recovery') {
        const { receipt, pending } = await recovery.finish(packetDigest);
        if (pending) {
          summary.deferred++;
          continue;
        }
        if (!Buffer.isBuffer(receipt) || !receipt.length) throw new Error('Handled DM file recovery requires a device receipt');
        try {
          const publish = receiptPublisher(receiptRoute, target, reference.expiresAtMs, guard, receiptRouteRevision);
          await publish(target, receipt);
        } finally {
          receipt.fill(0);
        }
      }
      await inbox.acknowledge(referenceAddress, packetDigest, result.kind === 'attachment' ? attachmentGuard : guard);
      summary.processed++;
    } catch (error) {
      if (exact) try { onSelectedAttempt?.('item-error', error?.code ?? error?.name ?? 'unknown'); } catch { /* QA observer only. */ }
      requireCurrent();
      if (committed) summary.deferred++;
      else summary.failed++;
    } finally {
      peer?.release?.();
    }
  }
  requireCurrent();
  return summary;
}

module.exports = { observeRelayTransmit, submitStagedRelayDMText, processRelayOutboxPage, receiveRelayDMText, receiveRelayDMReceipt, retryRelayDMReceipt, processRelayInboxPage };
