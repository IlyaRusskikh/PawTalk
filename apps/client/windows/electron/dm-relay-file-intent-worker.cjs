'use strict';

const { deliverRelayDMFile } = require('./dm-relay-file-delivery.cjs');
const { outgoingAcceptanceKey, recordOutgoingAcceptance } = require('./dm-outgoing-history.cjs');
const { listFriendsFileIntents, reserveFriendsFileAttempt, reserveFriendsGalleryAttempts, retireFriendsFileIntent, hasActiveFriendsFileCycle,
  readFileIntentPairState, settledFriendsGalleryAudience } = require('./dm-outgoing-file-intent.cjs');

const isId = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const stale = () => new Error('Friends file outbox authorization expired');
const acceptedRetryDelayMs = 30_000;

// The trusted route resolver supplies the complete, currently verified target
// device set, or null when it cannot establish that set or its capabilities.
// Each target owns the proof, pinned Relay and exact crypto binding. The
// protected intent remains viable across process exits and offline periods.
async function processFriendsFileOutboxPage({ storage, local, directory, cursor = null, resolveTargets,
  observeGalleryDelivery, onTransmit, diagnose, signal, mayProceed, now = Date.now, deliver = deliverRelayDMFile }) {
  const { profileId, deviceId } = local;
  const active = () => mayProceed() === true && !signal?.aborted;
  function check() {
    signal?.throwIfAborted();
    if (mayProceed() !== true) throw stale();
  }
  check();
  const page = await listFriendsFileIntents({ storage, profileId, deviceId, cursor });
  const summary = { accepted: 0, delivered: 0, deferred: 0, failed: 0, nextCursor: page.nextCursor };
  for (const intent of page.items) {
    const report = (stage, code = 'none') => {
      try { diagnose?.(stage, code); } catch { /* QA observation cannot affect delivery. */ }
    };
    const { peerId, messageId, fileId, cycleId, pairRevision, originAuthorization, recoveryDeviceId, group } = intent;
    const showWaiting = () => group && observeGalleryDelivery?.(intent, 'waiting', active);
    const logical = { profileId, peerId, messageId };
    const deleted = tx => tx.isOutgoingFileHistoryDeleted(logical);
    const pairState = tx => readFileIntentPairState(tx, storage, profileId, peerId, pairRevision, now());
    async function checkPair(tx) {
      check();
      if (!await hasActiveFriendsFileCycle(tx, profileId, fileId, cycleId) || await deleted(tx) ||
          await pairState(tx) !== 'current') throw stale();
      check();
    }
    let targets;
    try {
      if (await storage.transaction(deleted)) {
        await retireFriendsFileIntent(storage, profileId, fileId, cycleId, async tx => {
          check();
          if (!await deleted(tx)) throw stale();
        });
        continue;
      }
      const current = await storage.transaction(pairState);
      if (current === 'unavailable') {
        report('pair', 'unavailable');
        await showWaiting();
        summary.deferred++;
        continue;
      }
      if (current === 'changed') {
        report('pair', 'changed');
        await retireFriendsFileIntent(storage, profileId, fileId, cycleId, async tx => {
          check();
          if (await pairState(tx) !== 'changed') throw stale();
          if (!await deleted(tx)) await tx.markOutgoingFileHistoryExpired(logical);
        });
        continue;
      }
      // A retry can still be satisfied by receipts from its previous cycle.
      if (group && (intent.attempts.length || cycleId !== fileId)) {
        let settled;
        await retireFriendsFileIntent(storage, profileId, fileId, cycleId, async (tx, latest) => {
          await checkPair(tx);
          settled = await settledFriendsGalleryAudience(tx, profileId, latest, now());
          if (!settled) return false;
          if (settled === 'expired') await tx.markOutgoingFileHistoryExpired(logical);
          check();
        });
        if (settled) {
          if (settled === 'delivered') summary.delivered++;
          continue;
        }
      }
      check();
      targets = await resolveTargets({ profileId, peerId, deviceId, messageId, originAuthorization, pairRevision, signal,
        diagnose: report,
        ...(group && { gallery: true, cycleId }),
        ...(recoveryDeviceId && { peerDeviceId: recoveryDeviceId }) });
      check();
      if (targets == null || (Array.isArray(targets) && targets.length === 0)) {
        report('targets', 'unavailable');
        await showWaiting();
        summary.deferred++;
        continue;
      }
      if (!Array.isArray(targets) || targets.length > 10 || targets.some(target => !isId(target?.deviceId) ||
          target.relay?.expected?.profileId !== profileId || target.relay.expected.deviceId !== deviceId ||
          (target.routeRevision !== undefined && (!Number.isSafeInteger(target.routeRevision) || target.routeRevision <= 0)) ||
          [target.bindCrypto, target.withCurrent, target.requireCurrent,
            target.supportsRecipient].some(fn => typeof fn !== 'function')) ||
          new Set(targets.map(target => target.deviceId)).size !== targets.length) throw stale();

      const deliveryTargets = recoveryDeviceId ? targets.filter(target => target.deviceId === recoveryDeviceId) : targets;
      if (!deliveryTargets.length) {
        await showWaiting();
        summary.deferred++;
        continue;
      }
      const gallerySupported = () => !group || targets.every(target =>
        target.requireCurrent() === true && target.supportsGallery?.() === true);
      const describeTarget = ({ deviceId, recipientAuthorization, relay, expiresAtMs }) => ({
        deviceId, recipientAuthorization, relayId: relay.expected.relayId, generationId: relay.expected.generationId, expiresAtMs,
      });
      let groupSelections;
      if (group) {
        const groupCurrent = () => active() && gallerySupported() && deliveryTargets.every(target => target.supportsRecipient() === true);
        groupSelections = await reserveFriendsGalleryAttempts({ storage, profileId, deviceId, fileId, cycleId,
          targets: deliveryTargets.map(describeTarget), now, requireCurrent: groupCurrent });
        check();
        if (!groupSelections) {
          await showWaiting();
          summary.deferred++;
          continue;
        }
        await observeGalleryDelivery?.(intent, 'pending', groupCurrent);
      }
      const deliveredAddresses = [];
      let expired = 0;
      for (const [index, target] of deliveryTargets.entries()) {
        const { relay } = target;
        const isCurrent = () => active() && target.requireCurrent() === true;
        const supportsRecipient = () => target.supportsRecipient() === true && gallerySupported();
        const selection = groupSelections ? groupSelections[index] :
          await reserveFriendsFileAttempt({ storage, profileId, deviceId, fileId, cycleId, target: describeTarget(target), now,
            requireCurrent: () => isCurrent() && supportsRecipient() });
        check();
        if (!selection) continue;
        if (selection.expired) {
          report('attempt', 'expired');
          expired++;
          continue;
        }
        const { address, attempt } = selection;
        if (selection.delivered) {
          deliveredAddresses.push(address);
          continue;
        }
        const marker = outgoingAcceptanceKey(address);
        const retryAt = await storage.transaction(async tx => {
          const record = await tx.getState('dm-outgoing-file-retry', marker);
          if (record === null) return 0;
          const value = record.length === 8 ? Number(record.readBigUInt64BE()) : NaN;
          if (!Number.isSafeInteger(value) || value <= 0) throw stale();
          return value;
        });
        if (now() < retryAt) continue;
        const raw = storage.delivery(tx => target.bindCrypto(tx, address));
        const protectedStorage = { transaction: work => raw.transaction(async tx => {
          await checkPair(tx);
          if (await tx.findOutgoingFileDeliveredAddress({ ...logical, recipientDeviceId: target.deviceId })) throw stale();
          const result = await work(tx);
          await checkPair(tx);
          return result;
        }) };
        const result = await deliver({ storage: protectedStorage, address, directory, fileId, originAuthorization,
          recipientAuthorization: attempt.recipientAuthorization, expiresAtMs: attempt.expiresAtMs, relay,
          ...(group && { group }), ...(target.preview && { preview: target.preview }),
          ...(target.routeRevision !== undefined && { routeRevision: target.routeRevision }),
          withCurrent: work => target.withCurrent(work), requireCurrent: isCurrent, supportsRecipient, trackHistory: true, signal, now,
          ...(onTransmit && { onTransmit, pairRevision }), diagnose: (stage, code) => report(stage, code) });
        report('delivery', result.status);
        check();
        if (result.status === 'delivered') deliveredAddresses.push(address);
        else if (result.status === 'relay-accepted') {
          await storage.transaction(async tx => {
            await checkPair(tx);
            await recordOutgoingAcceptance(tx, address, result.storageClass);
            const next = Math.min(attempt.expiresAtMs, now() + acceptedRetryDelayMs);
            const retry = Buffer.alloc(8);
            retry.writeBigUInt64BE(BigInt(next));
            await tx.putState('dm-outgoing-file-retry', marker, retry);
          });
          summary.accepted++;
        }
      }
      if (deliveredAddresses.length + expired === deliveryTargets.length) {
        await retireFriendsFileIntent(storage, profileId, fileId, cycleId, async tx => {
          await checkPair(tx);
          for (const address of deliveredAddresses) if (!(await tx.getOutgoing(address))?.receiptDigest) throw stale();
          if (expired) await tx.markOutgoingFileHistoryExpired(logical);
        });
        if (!expired) summary.delivered++;
      } else summary.deferred++;
    } catch (error) {
      check();
      report('worker', error?.code ?? error?.name ?? 'unknown');
      summary.failed++;
    } finally {
      if (Array.isArray(targets)) await Promise.allSettled(targets.map(async target => target?.release?.()));
    }
  }
  return summary;
}

module.exports = { processFriendsFileOutboxPage };
