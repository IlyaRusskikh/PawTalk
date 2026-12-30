'use strict';

const { createHash, randomBytes } = require('node:crypto');

const { createDMSignalBinding, readDMLocalSignalRegistration } = require('./dm-signal-binding.cjs');
const { readStagedOutgoingDMTextFromTransaction, stageOutgoingDMText, stageOutgoingDMFileRecovery,
  stageOutgoingDMTextMutation, stageOutgoingDMSharedPin } = require('./dm-outgoing-text.cjs');
const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { readTextChange } = require('./dm-text-mutation.cjs');
const { readSharedPinReference } = require('./dm-shared-pin.cjs');
const { stageOwnSharedPin } = require('./dm-shared-pin-state.cjs');
const { readCurrentOwnSharedUnpinApproval, enqueueOwnSharedUnpinJobFromTransaction } = require('./friends-own-shared-unpin-jobs.cjs');
const { nativeInteractiveScope } = require('./friends-native-interactive-scope.cjs');
const { readTemporaryIncomingRoom } = require('./friends-first-contact-inbox.cjs');
const { retainTextRetryOrigin, textRetryOriginKey } = require('./dm-outgoing-history.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { readFriendsRelaySelectionFromTransaction } = require('./friends-relay-selections.cjs');
const { enqueuePendingFriendsTextFromTransaction, listPendingFriendsTextFromTransaction,
  consumePendingFriendsTextFromTransaction } = require('./friends-pending-text.cjs');
const { siblingBootstrapEnvelopeId } = require('./friends-sibling-bootstrap-id.cjs');
const { readSiblingBootstrap, settleSiblingBootstrap, readSiblingBootstrapProgress } = require('./friends-sibling-bootstrap-state.cjs');
const { listFriendsDirectRoutesFromTransaction } = require('./friends-consent-revocations.cjs');
const { matchesSiblingConsent } = require('./friends-sibling-consent-intent-store.cjs');
const { readStandbyPacketDigest, bindStandbyPacket, validStandbyDigest } = require('./dm-standby-packet.cjs');
const { temporaryTextWireDigest, outgoingTextBindingNamespace: bindingNamespace, outgoingTextBindingKey: bindingKey,
  temporaryBindingType, directRouteBindingBytes: routeBindingBytes, decodeOutgoingTemporaryTextBinding } = require('./dm-temporary-text-packet.cjs');
const { temporarySiblingSignalState } = require('./friends-temporary-sibling-signal.cjs');
const { stageSharedCommunityFanout, sendSharedCommunityFanout } = require('./friends-common-community-fanout.cjs');

const isId = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const unavailable = Object.freeze({ status: 'unavailable' });
const pendingDevices = Object.freeze({ status: 'waiting-for-devices' });
const unsupportedRelayTTL = Object.freeze({ status: 'relay-ttl-unsupported' });
const temporaryDevicesUnavailable = Object.freeze({ status: 'temporary-devices-unavailable' });
const recoveryRequired = Object.freeze({ status: 'signal-recovery-required' });
const recipientSetNamespace = 'dm-native-text-recipients';
const maxRecipientDevices = 10;

class DirectOutboxAuthorityLost extends Error {}

function readPin(api, pin) {
  if (typeof pin !== 'string' || !/^[A-Za-z0-9_-]{44}$/.test(pin)) return null;
  const raw = Buffer.from(pin, 'base64url');
  if (raw.length !== 33 || raw[0] !== 5 || raw.toString('base64url') !== pin) return null;
  try {
    const key = api.PublicKey.deserialize(raw);
    return key instanceof api.PublicKey && Buffer.from(key.serialize()).equals(raw) ? key : null;
  } catch {
    return null;
  }
}

function readRouteBinding(input) {
  if (!input || typeof input !== 'object' || Reflect.ownKeys(input).length !== 3 ||
      !['digest', 'sendRevision', 'receiveRevision'].every(field => Object.hasOwn(input, field))) return null;
  const { digest, sendRevision, receiveRevision } = input;
  return isId(digest) && isTime(sendRevision) && isTime(receiveRevision)
    ? Object.freeze({ digest, sendRevision, receiveRevision }) : null;
}

function encodeRouteBinding({ senderDeviceId, recipientDeviceId }, { digest, sendRevision, receiveRevision }, type = 1) {
  const bytes = Buffer.alloc(routeBindingBytes);
  bytes[0] = type;
  bytes.write(senderDeviceId + recipientDeviceId + digest, 1, 96, 'hex');
  bytes.writeBigUInt64BE(BigInt(sendRevision), 97);
  bytes.writeBigUInt64BE(BigInt(receiveRevision), 105);
  return bytes;
}

function encodeTemporaryBinding(address, temporaryRoom, routeBinding) {
  const { serverId, authorityId, relayId, generationId } = temporaryRoom;
  return Buffer.concat([encodeRouteBinding(address, routeBinding, temporaryBindingType),
    Buffer.from(serverId + authorityId + relayId + generationId, 'hex')]);
}

function readTemporaryBinding(address, raw) {
  try { return decodeOutgoingTemporaryTextBinding(address, raw); }
  catch { throw new DirectOutboxAuthorityLost(); }
}

async function readTemporaryTextPacketBindingFromTransaction(tx, address) {
  const target = copyDMAddress(address);
  return readTemporaryBinding(target, await tx.getState(bindingNamespace, bindingKey(target)));
}

function sameTemporaryScope(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

async function stageBoundPacket(tx, { address, routeBinding, temporaryRoom, recovery, mutation, sharedPin, binding, ...input }) {
  const key = bindingKey(address);
  const expected = temporaryRoom ? encodeTemporaryBinding(address, temporaryRoom, routeBinding)
    : encodeRouteBinding(address, routeBinding, sharedPin ? 4 : mutation ? 3 : recovery ? 2 : 1);
  const previous = await tx.getState(bindingNamespace, key);
  const packet = await tx.getOutgoing(address);
  if ((previous !== null || packet) && (!Buffer.isBuffer(previous) || !previous.equals(expected) || !packet)) {
    throw new DirectOutboxAuthorityLost();
  }
  if (input.standbyDigest !== undefined && (input.standbyDigest !== routeBinding.digest ||
      await readStandbyPacketDigest(tx, address) !== (previous === null ? null : input.standbyDigest))) {
    throw new DirectOutboxAuthorityLost();
  }
  const storage = { transaction: work => work(tx) };
  const result = sharedPin ? await stageOutgoingDMSharedPin({ ...input, address, storage, sharedPin, binding })
    : mutation ? await stageOutgoingDMTextMutation({ ...input, address, storage, mutation, binding })
    : recovery ? await stageOutgoingDMFileRecovery({ ...input, address, storage, recovery })
      : await stageOutgoingDMText({ ...input, address, storage,
        ...(temporaryRoom && { temporaryWireDigest: temporaryTextWireDigest({ temporaryRoom, routeBinding }) }) });
  if (result.status === 'unavailable') throw new DirectOutboxAuthorityLost();
  if (result.status === 'staged' && previous === null) await tx.insertState(bindingNamespace, key, expected);
  if (result.status === 'staged' && input.standbyDigest !== undefined) await bindStandbyPacket(tx, address, input.standbyDigest);
  return result;
}

function createNativeFriendsDirectOutbox({ api, devices, acquireRoute, resolveTextRecipients, withTextRecipients,
  preflightTextRecipients, textTTL, supportsFileRecovery,
  textMutations, sharedPins, sharedCommunity, ownSharedUnpins,
  requireCompleteTextRoster = false, withPendingTextRoster, withAlternateSendTarget, enableStandbyText = false, temporaryRoute = false,
  prepareTemporarySiblingBootstrap, enableTemporaryPendingText = false, clock = Date.now }) {
  if (typeof api?.PublicKey?.deserialize !== 'function' || typeof devices?.get !== 'function' ||
      typeof acquireRoute !== 'function' || !isTime(textTTL) || typeof clock !== 'function' ||
      typeof requireCompleteTextRoster !== 'boolean' || (supportsFileRecovery !== undefined && typeof supportsFileRecovery !== 'function') ||
      (withAlternateSendTarget !== undefined && typeof withAlternateSendTarget !== 'function') ||
      (withTextRecipients !== undefined && typeof withTextRecipients !== 'function') ||
      (preflightTextRecipients !== undefined && typeof preflightTextRecipients !== 'function') ||
      (textMutations !== undefined && (typeof textMutations?.supportsPeer !== 'function' || !requireCompleteTextRoster || !withTextRecipients)) ||
      (sharedPins !== undefined && (typeof sharedPins?.supportsPeer !== 'function' || !requireCompleteTextRoster || !withTextRecipients)) ||
      (sharedCommunity !== undefined && (typeof sharedCommunity?.supportsPeer !== 'function' ||
        !requireCompleteTextRoster || !withTextRecipients || temporaryRoute)) ||
      (ownSharedUnpins !== undefined && (!sharedPins || typeof ownSharedUnpins?.readApproval !== 'function')) ||
      (withPendingTextRoster !== undefined && (!requireCompleteTextRoster ||
        typeof withPendingTextRoster !== 'function' || typeof withTextRecipients !== 'function')) ||
      (prepareTemporarySiblingBootstrap !== undefined && (!temporaryRoute || typeof prepareTemporarySiblingBootstrap !== 'function')) ||
      typeof enableTemporaryPendingText !== 'boolean' ||
      (enableTemporaryPendingText && (!temporaryRoute || !withTextRecipients || !prepareTemporarySiblingBootstrap)) ||
      typeof temporaryRoute !== 'boolean' || (temporaryRoute && ((requireCompleteTextRoster && !withTextRecipients) || resolveTextRecipients ||
        enableStandbyText || withAlternateSendTarget || supportsFileRecovery || withPendingTextRoster || textMutations || sharedPins)) ||
      (!temporaryRoute && (requireCompleteTextRoster || resolveTextRecipients !== undefined) && typeof resolveTextRecipients !== 'function')) {
    throw new TypeError('Invalid native Friends direct outbox provider');
  }

  function recoverySupported({ context, routeBinding }) {
    if (!supportsFileRecovery || !context.route) return false;
    const { localProfileId, localDeviceId, peerProfileId, peerDeviceId, route } = context;
    return supportsFileRecovery(Object.freeze({ localProfileId, localDeviceId, peerProfileId, peerDeviceId, route,
      consentDigest: routeBinding.digest })) === true;
  }

  async function acquire({ storage, profileId, peerId, localDeviceId, peerDeviceId, expectedPairRevision, friendSinceMs, signal,
    requireCurrent, localOnly = false, expected, temporaryRoom: requestedRoom = expected?.temporaryRoom }) {
    const live = () => !signal?.aborted && requireCurrent() === true;
    if (!live()) return null;
    const lease = await acquireRoute({ storage, profileId, peerId, ...(peerDeviceId !== undefined && { peerDeviceId }), signal,
      ...(requestedRoom && { temporaryRoom: requestedRoom }), ...(expected && { expectedRouteBinding: expected.routeBinding }),
      requireCurrent: live, localOnly });
    if (!lease) return null;
    let transferred = false;
    try {
      const { context, expiresAtMs, mailbox, pin } = lease;
      const routeBinding = readRouteBinding(lease.routeBinding);
      const temporaryRoom = temporaryRoute ? readTemporaryIncomingRoom(lease.temporaryRoom) : undefined;
      const nowMs = clock();
      if (!live() || (!localOnly && !mailbox) || !routeBinding || !context ||
          (temporaryRoute ? !temporaryRoom || (requestedRoom && !sameTemporaryScope(requestedRoom, temporaryRoom)) ||
            (expected && !sameTemporaryScope(expected, { temporaryRoom, routeBinding })) : lease.temporaryRoom !== undefined) ||
          context.localProfileId !== profileId || context.peerProfileId !== peerId ||
          !isId(context.localDeviceId) || !isId(context.peerDeviceId) ||
          (localDeviceId !== undefined && context.localDeviceId !== localDeviceId) ||
          (peerDeviceId !== undefined && context.peerDeviceId !== peerDeviceId) ||
          !isTime(context.pairRevision) || !isTime(context.friendSinceMs) ||
          (expectedPairRevision !== undefined && context.pairRevision !== expectedPairRevision) ||
          (friendSinceMs !== undefined && context.friendSinceMs !== friendSinceMs) ||
          !isTime(expiresAtMs) || !isTime(nowMs) || nowMs >= expiresAtMs ||
          typeof lease.requireCurrent !== 'function' || typeof lease.withCurrent !== 'function' || lease.requireCurrent() !== true) return null;
      let lastObserved = nowMs;
      const current = () => {
        const at = clock();
        if (!isTime(at) || at < lastObserved) return false;
        lastObserved = at;
        return at < expiresAtMs && live() && lease.requireCurrent() === true;
      };
      transferred = true;
      return { context, mailbox, pin, routeBinding, temporaryRoom, expiresAtMs,
        messageDeadlineMs: lease.messageDeadlineMs, attachmentDeadlineMs: lease.attachmentDeadlineMs,
        peerDeviceCount: lease.peerDeviceCount, requireCurrent: current,
        verifyPair: lease.verifyPair,
        continueExistingSession: !temporaryRoute && lease.continueExistingSession === true && context.kind === undefined && context.direction === 'incoming',
        withCurrent: work => lease.withCurrent(guard => {
          const held = () => current() && (!temporaryRoute || (typeof guard === 'function' && guard() === true));
          return held() ? work(held) : null;
        }), release: () => lease.release?.() };
    } finally {
      if (!transferred) await lease.release?.();
    }
  }

  async function stageRecipientSet({ store, profileId, peerId, messageId, text, pending, friendSinceMs, expectedPairRevision, onAlternateAnchor,
    mutation, sharedPin, addressed = false, retryExpired = false, standbyDigest, requireMessageTTL = false,
    temporaryRoom: requestedRoom,
    verifyTemporaryRoom, markAuthorizationRequired = false, onStandbyStaged }, scope, onMissingBootstrap) {
    const { localDeviceId, rosterHead, requireCurrent: rosterCurrent, verifyTargets } = scope;
    if (!isId(localDeviceId) || !isId(rosterHead) || !Array.isArray(scope.targets) || !scope.targets.length ||
        scope.targets.length > maxRecipientDevices || typeof rosterCurrent !== 'function' ||
        typeof verifyTargets !== 'function' || !rosterCurrent()) return unavailable;

    const local = { profileId, deviceId: localDeviceId };
    const targets = scope.targets.map(({ peerDeviceId, pin, routeBinding, expiresAtMs, messageDeadlineMs,
      bootstrapRole, bootstrapOriginDigest, temporaryRoom,
      continueExistingSession, siblingRole }) => ({
      peerDeviceId, pin, publicKey: readPin(api, pin), routeBinding: readRouteBinding(routeBinding),
      expiresAtMs: requireMessageTTL ? Math.min(expiresAtMs, messageDeadlineMs ?? 0) : expiresAtMs,
      bootstrapRole, bootstrapOriginDigest,
      siblingRole,
      temporaryRoom: temporaryRoute ? readTemporaryIncomingRoom(temporaryRoom) : undefined,
      continueExistingSession: !temporaryRoute && continueExistingSession === true && !addressed && !standbyDigest && !mutation && !sharedPin &&
        bootstrapRole === undefined && bootstrapOriginDigest === undefined,
    }));
    if (targets.some(({ peerDeviceId, publicKey, routeBinding, expiresAtMs }) =>
      !isId(peerDeviceId) || !publicKey || !routeBinding || !isTime(expiresAtMs)) ||
        new Set(targets.map(target => target.peerDeviceId)).size !== targets.length) return unavailable;
    const room = targets[0].temporaryRoom;
    if (temporaryRoute) {
      const { peerDeviceIds } = scope;
      if (!room || (requestedRoom && !sameTemporaryScope(requestedRoom, room)) || !Array.isArray(peerDeviceIds) ||
          peerDeviceIds.length !== targets.length || new Set(peerDeviceIds).size !== targets.length ||
          targets.some(target => !peerDeviceIds.includes(target.peerDeviceId) || !sameTemporaryScope(target.temporaryRoom, room) ||
            target.bootstrapRole !== undefined || target.bootstrapOriginDigest !== undefined ||
            (target.siblingRole !== undefined && !['initiator', 'receiver'].includes(target.siblingRole)))) return unavailable;
    } else if (scope.targets.some(target => target.temporaryRoom !== undefined || target.siblingRole !== undefined)) return unavailable;
    targets.sort((left, right) => left.peerDeviceId < right.peerDeviceId ? -1 : 1);

    const key = [profileId, peerId, messageId].join('.');
    const setHash = createHash('sha256');
    if (temporaryRoute) setHash.update('pawtalk-friends-temporary-text-recipient-set-v1\0').update(JSON.stringify(room));
    else if (standbyDigest !== undefined) setHash.update('pawtalk-friends-standby-text-v1\0');
    else if (addressed) setHash.update('pawtalk-friends-alternate-text-v1\0');
    const setDigest = setHash.update(JSON.stringify([localDeviceId, rosterHead,
      targets.map(({ peerDeviceId, pin, routeBinding, siblingRole }) => [
        peerDeviceId, pin, routeBinding.digest,
        routeBinding.sendRevision, routeBinding.receiveRevision, ...(siblingRole ? [siblingRole] : []),
      ])])).digest();
    const packets = targets.map(target => {
      // The logical message ID remains unchanged inside each authenticated
      // packet. The relay and receipt address identifies an individual copy.
      const envelopeId = retryExpired || mutation || sharedPin ? randomBytes(32).toString('hex') : targets.length === 1 ? messageId : createHash('sha256')
        .update('pawtalk-friends-text-recipient-v1\0')
        .update(profileId + localDeviceId + peerId + target.peerDeviceId + messageId, 'hex').digest('hex');
      const mutationScope = (textMutations || sharedPins) && nativeInteractiveScope({ routeBinding: target.routeBinding, context: {
        localProfileId: profileId, localDeviceId, peerProfileId: peerId, peerDeviceId: target.peerDeviceId, route: scope.route,
      } }, true);
      return { ...target, mutationScope, address: { senderProfileId: profileId, senderDeviceId: localDeviceId,
        recipientProfileId: peerId, recipientDeviceId: target.peerDeviceId, envelopeId } };
    });
    const peersSupportMutation = () => textMutations && packets.every(packet =>
      packet.mutationScope && textMutations.supportsPeer(packet.mutationScope.permission) === true);
    const peersSupportPin = () => sharedPins && packets.every(packet =>
      packet.mutationScope && sharedPins.supportsPeer(packet.mutationScope.permission) === true);
    const requireCurrent = () => rosterCurrent() && (!mutation || peersSupportMutation()) && (!sharedPin || peersSupportPin());
    if (!requireCurrent()) return unavailable;
    const delivery = store.delivery(tx => {
      let registration;
      const byDevice = new Map(packets.map(packet => [packet.peerDeviceId, packet]));
      return {
        async encryptMessage(address, plaintext, options) {
          const packet = byDevice.get(address.recipientDeviceId);
          if (!packet || address.envelopeId !== packet.address.envelopeId) throw new DirectOutboxAuthorityLost();
          registration ??= readDMLocalSignalRegistration(tx, local);
          const bind = createDMSignalBinding({ api, local: { ...local, registrationId: await registration },
            peer: { profileId: peerId, deviceId: packet.peerDeviceId, publicKey: packet.publicKey },
            continueExistingSession: packet.continueExistingSession && !packet.bootstrap });
          const signal = bind(packet.siblingRole ? temporarySiblingSignalState(tx, packet.temporaryRoom, packet.routeBinding.digest) : tx);
          if (packet.bootstrap?.bundle) {
            await signal.prepareSession(packet.bootstrap.bundle);
            const wire = await signal.encryptMessage(address, plaintext, options);
            if (wire[0] !== api.CiphertextMessageType.PreKey) throw new DirectOutboxAuthorityLost();
            return wire;
          }
          return signal.encryptMessage(address, plaintext, options);
        },
      };
    });

    let lastClock = 0;
    let commitBefore = 0;
    function readClock() {
      const next = clock();
      if (!isTime(next) || next < lastClock) throw new DirectOutboxAuthorityLost();
      lastClock = next;
      return next;
    }

    const temporaryPairs = temporaryRoute ? new FriendsPairStore({ storage: store, localProfileId: profileId }) : null;
    return delivery.transaction(async tx => {
      if (!await verifyTargets(tx) || !requireCurrent()) throw new DirectOutboxAuthorityLost();
      if (temporaryPairs) {
        const { pair } = await temporaryPairs.readPairFromTransaction(tx, profileId, peerId) ?? {};
        if (!pair || pair.blocked || pair.revision !== expectedPairRevision || pair.friendSinceMs !== friendSinceMs) {
          throw new DirectOutboxAuthorityLost();
        }
      }
      const now = readClock();
      let temporaryIntent;
      if (temporaryRoute && enableTemporaryPendingText) {
        const selection = await readFriendsRelaySelectionFromTransaction(tx, {
          localProfileId: profileId, localDeviceId, peerProfileId: peerId,
        });
        if (selection.route || !isId(scope.localRosterHead) ||
            (verifyTemporaryRoom && !await verifyTemporaryRoom(tx, room, localDeviceId, now))) {
          throw new DirectOutboxAuthorityLost();
        }
        temporaryIntent = { localDeviceId, peerProfileId: peerId, peerRosterHead: rosterHead, localRosterHead: scope.localRosterHead,
          temporaryRoom: room, cohortDigest: setDigest.toString('hex'), selectionRevision: selection.revision,
          pairRevision: expectedPairRevision, friendSinceMs, messageId, text };
        const existing = (await listPendingFriendsTextFromTransaction(tx, { localProfileId: profileId }))
          .find(intent => intent.messageId === messageId);
        if (pending && JSON.stringify(existing) !== JSON.stringify(pending)) throw new DirectOutboxAuthorityLost();
        if (existing) {
          if (!Object.entries(temporaryIntent).every(([field, value]) => field === 'temporaryRoom'
            ? existing.temporaryRoom && sameTemporaryScope(existing.temporaryRoom, value) : existing[field] === value) ||
            now < existing.createdAtMs || now >= existing.expiresAtMs) throw new DirectOutboxAuthorityLost();
          pending = existing;
        }
      }
      if (markAuthorizationRequired) {
        if (!temporaryIntent || !pending) throw new DirectOutboxAuthorityLost();
        commitBefore = Math.min(pending.expiresAtMs, ...packets.map(packet => packet.expiresAtMs));
        if (commitBefore <= now) throw new DirectOutboxAuthorityLost();
        const authorizationChanged = await tx.savePendingOutgoingText({ profileId, peerId, messageId, text: pending.text,
          sentAtMs: pending.createdAtMs, authorizationRequired: true });
        return { status: 'authorization-required', authorizationChanged };
      }
      if (sharedPin) {
        const room = { profileId, peerId, deviceId: localDeviceId, friendSinceMs };
        const { pinned, reference } = sharedPin;
        const expiresAtMs = Math.min(now + textTTL, ...packets.map(packet => packet.expiresAtMs));
        if (!isTime(expiresAtMs) || expiresAtMs <= now) throw new DirectOutboxAuthorityLost();
        commitBefore = expiresAtMs;
        if (await tx.readSharedPinTextReference?.({ ...room, ...reference }) !== 'ready') return unavailable;
        const event = await stageOwnSharedPin(tx, room, reference, pinned);
        if (!event) return { status: 'unchanged' };
        for (const { address, routeBinding, mutationScope } of packets) {
          const staged = await stageBoundPacket(tx, { address, routeBinding, binding: mutationScope,
            sharedPin: { ...event, expiresAtMs }, requireCurrent, now: readClock });
          if (staged.status !== 'staged') throw new DirectOutboxAuthorityLost();
        }
        if (!pinned && ownSharedUnpins) {
          const observedAt = readClock();
          const source = { profileId, senderDeviceId: localDeviceId, rosterHead: scope.localRosterHead, nowMs: observedAt };
          const approval = readCurrentOwnSharedUnpinApproval(await ownSharedUnpins.readApproval(tx, source), source);
          if (approval) {
            const pairs = new FriendsPairStore({ storage: store, localProfileId: profileId });
            const pair = (await pairs.readPairFromTransaction(tx, profileId, peerId))?.pair;
            if (pair?.revision !== expectedPairRevision || pair.friendSinceMs !== friendSinceMs || pair.changedAtMs > observedAt) {
              throw new DirectOutboxAuthorityLost();
            }
            try {
              const job = await enqueueOwnSharedUnpinJobFromTransaction(tx, { ...source, approval, peerId, pair, event,
                deadline: now + textTTL });
              commitBefore = Math.min(commitBefore, job.expiresAtMs);
            } catch (error) {
              throw new DirectOutboxAuthorityLost('Cannot commit the own-device shared-unpin job', { cause: error });
            }
          }
        }
        return { status: 'staged' };
      }
      if (mutation) {
        const origin = { profileId, peerId, messageId, localDeviceId, friendSinceMs };
        const selected = await tx.prepareOutgoingTextMutation?.({ ...origin, nowMs: now,
          peerDeviceIds: packets.map(packet => packet.peerDeviceId) });
        if (!selected) return unavailable;
        const expiresAtMs = Math.min(now + textTTL, ...packets.map(packet => packet.expiresAtMs));
        const change = readTextChange({ ...mutation, revision: selected.revision });
        if (!isTime(expiresAtMs) || expiresAtMs <= now) throw new DirectOutboxAuthorityLost();
        commitBefore = expiresAtMs;
        for (const { address, routeBinding, mutationScope } of packets) {
          const copy = selected.copies.find(item => item.peerDeviceId === address.recipientDeviceId);
          if (!copy) throw new DirectOutboxAuthorityLost();
          const staged = await stageBoundPacket(tx, { address, routeBinding, binding: mutationScope,
            mutation: { ...change, ...copy, messageId, expiresAtMs }, requireCurrent, now: readClock });
          if (staged.status !== 'staged') throw new DirectOutboxAuthorityLost();
        }
        if (!await tx.applyOutgoingTextMutation({ ...origin, ...change })) throw new DirectOutboxAuthorityLost();
        return { status: 'staged' };
      }
      if (pending && now < pending.createdAtMs) throw new DirectOutboxAuthorityLost();
      if (!retryExpired && await tx.hasRetiredUnstagedText?.({ profileId, peerId, messageId })) throw new DirectOutboxAuthorityLost();
      if (!temporaryRoute && !retryExpired && (addressed || !pending) &&
          (await listPendingFriendsTextFromTransaction(tx, { localProfileId: profileId }))
            .some(intent => intent.messageId === messageId && (addressed || intent.temporaryRoom))) {
        throw new DirectOutboxAuthorityLost();
      }
      const origin = { profileId, peerId, messageId, localDeviceId, friendSinceMs };
      const content = retryExpired ? await tx.prepareExpiredOutgoingTextRetry?.({ ...origin, nowMs: now }) : text;
      if (retryExpired && typeof content !== 'string') {
        throw new DirectOutboxAuthorityLost();
      }
      const missing = [];
      let blockedBootstrap = false;
      let registration;
      for (const packet of packets) {
        if (packet.siblingRole === 'receiver') {
          registration ??= await readDMLocalSignalRegistration(tx, local);
          const bind = createDMSignalBinding({ api, local: { ...local, registrationId: registration },
            peer: { profileId: peerId, deviceId: packet.peerDeviceId, publicKey: packet.publicKey } });
          if (!await bind(temporarySiblingSignalState(tx, packet.temporaryRoom, packet.routeBinding.digest)).hasCurrentSession()) blockedBootstrap = true;
        }
        const temporaryBootstrap = packet.siblingRole === 'initiator';
        const route = temporaryBootstrap ? packet.temporaryRoom : scope.route;
        if ((!temporaryBootstrap && !packet.bootstrapOriginDigest && packet.bootstrapRole !== 'initiator') || !route) continue;
        const digest = packet.bootstrapOriginDigest ?? packet.routeBinding.digest;
        const progress = await readSiblingBootstrapProgress(tx, { profileId, deviceId: localDeviceId, peerProfileId: peerId,
          peerDeviceId: packet.peerDeviceId, digest, generationId: route.generationId, nowMs: now });
        if (retryExpired) {
          if (progress !== 'confirmed') throw new DirectOutboxAuthorityLost();
          continue;
        }
        if (progress === recoveryRequired.status || (packet.bootstrapOriginDigest && progress !== 'confirmed')) {
          commitBefore = packet.expiresAtMs;
          if (temporaryBootstrap) return temporaryDevicesUnavailable;
          onAlternateAnchor?.(packet.routeBinding.digest);
          return recoveryRequired;
        }
        if (packet.bootstrapOriginDigest) continue;
        const bootstrap = await readSiblingBootstrap(tx, { api, profileId, digest, route, peerProfileId: peerId,
          peerDeviceId: packet.peerDeviceId, peerRosterHead: rosterHead, pin: packet.pin, nowMs: now });
        if (temporaryBootstrap && progress !== 'confirmed') {
          if (!bootstrap) {
            missing.push(Object.freeze({ peerDeviceId: packet.peerDeviceId, pin: packet.pin, routeBinding: packet.routeBinding,
              temporaryRoom: packet.temporaryRoom, expiresAtMs: packet.expiresAtMs }));
            continue;
          }
          if (!bootstrap.bundle && bootstrap.messageId !== messageId) blockedBootstrap = true;
        }
        if (addressed && progress !== 'confirmed' && !bootstrap?.bundle && bootstrap?.messageId !== messageId) {
          throw new DirectOutboxAuthorityLost();
        }
        if (!bootstrap || (!bootstrap.bundle && bootstrap.messageId !== messageId)) continue;
        packet.bootstrap = bootstrap;
        packet.address.envelopeId = siblingBootstrapEnvelopeId({ digest, generationId: route.generationId, ...packet.address });
      }
      if (blockedBootstrap || missing.length) {
        commitBefore = Math.min(...packets.map(packet => packet.expiresAtMs));
        if (!blockedBootstrap && onMissingBootstrap) {
          if (temporaryIntent) {
            if (!pending) {
              const expiresAtMs = Math.min(now + textTTL, commitBefore);
              if (!isTime(expiresAtMs) || expiresAtMs <= now) throw new DirectOutboxAuthorityLost();
              const saved = await enqueuePendingFriendsTextFromTransaction(tx, { localProfileId: profileId, nowMs: now,
                intent: { ...temporaryIntent, createdAtMs: now, expiresAtMs } });
              if (saved.status !== 'queued') return temporaryDevicesUnavailable;
              pending = saved.intent;
            }
            await tx.savePendingOutgoingText({ ...origin, text: pending.text, sentAtMs: pending.createdAtMs });
            commitBefore = Math.min(commitBefore, pending.expiresAtMs);
            onMissingBootstrap(missing, pending);
            return pendingDevices;
          }
          onMissingBootstrap(missing);
        }
        return temporaryDevicesUnavailable;
      }
      const upperExpiry = Math.min(now + textTTL, pending?.expiresAtMs ?? Infinity,
        ...packets.map(packet => Math.min(packet.expiresAtMs, packet.bootstrap?.expiresAtMs ?? Infinity)));
      if (!isTime(upperExpiry) || upperExpiry <= now) throw new DirectOutboxAuthorityLost();
      const savedSet = retryExpired ? null : await tx.getState(recipientSetNamespace, key);
      let expiresAtMs = upperExpiry;
      let expectedStatus = 'staged';
      if (savedSet !== null) {
        if (!Buffer.isBuffer(savedSet) || savedSet.length !== 40 || !savedSet.subarray(0, 32).equals(setDigest)) {
          throw new DirectOutboxAuthorityLost();
        }
        expiresAtMs = Number(savedSet.readBigUInt64BE(32));
        expectedStatus = 'already-staged';
      } else if (!retryExpired && await tx.hasCommittedOutgoingIntent({ profileId, peerId, messageId,
        textDigest: createHash('sha256').update(JSON.stringify(text)).digest() })) {
        // A legacy single copy can be recognized, but never extended as if
        // it were a previously committed multi-device send.
        if (addressed || packets.length !== 1) throw new DirectOutboxAuthorityLost();
        const prior = await readStagedOutgoingDMTextFromTransaction(tx, { storage: store, address: packets[0].address, nowMs: now });
        if (!prior) throw new DirectOutboxAuthorityLost();
        expiresAtMs = prior.expiresAtMs;
        expectedStatus = 'already-staged';
      }
      if (!isTime(expiresAtMs) || expiresAtMs <= now || (pending && expiresAtMs > pending.expiresAtMs) ||
          packets.some(packet => expiresAtMs > packet.expiresAtMs)) {
        throw new DirectOutboxAuthorityLost();
      }
      commitBefore = expiresAtMs;
      for (const { address, routeBinding, bootstrap, temporaryRoom } of packets) {
        const staged = await stageBoundPacket(tx, { address, routeBinding, temporaryRoom, messageId, text: content, expiresAtMs, requireCurrent,
          allowInitialPreKey: Boolean(bootstrap?.bundle), standbyDigest, now: readClock });
        if (staged.status !== expectedStatus) throw new DirectOutboxAuthorityLost();
        if (bootstrap?.bundle) await settleSiblingBootstrap(tx, profileId, routeBinding.digest, messageId, expiresAtMs);
      }
      if (!temporaryRoute && !addressed && !retryExpired && expectedStatus === 'staged' && tx.prepareExpiredOutgoingTextRetry) {
        await retainTextRetryOrigin(tx, origin);
        if (peersSupportMutation()) await tx.allowOutgoingTextMutationOrigin(origin);
      }
      if (!addressed && !retryExpired && expectedStatus === 'staged' && peersSupportPin()) {
        await tx.allowSharedPinTextReference({ profileId, peerId, messageId, friendSinceMs, authorProfileId: profileId });
      }
      if (!retryExpired && savedSet === null) {
        const record = Buffer.alloc(40);
        setDigest.copy(record);
        record.writeBigUInt64BE(BigInt(expiresAtMs), 32);
        await tx.insertState(recipientSetNamespace, key, record);
      }
      if (pending && !await consumePendingFriendsTextFromTransaction(tx, { localProfileId: profileId, intent: pending })) {
        throw new DirectOutboxAuthorityLost();
      }
      if (expectedStatus === 'staged' && onStandbyStaged &&
          (!standbyDigest || !addressed || await onStandbyStaged(tx) !== true)) throw new DirectOutboxAuthorityLost();
      return { status: expectedStatus };
    }, () => {
      if (!requireCurrent() || readClock() >= commitBefore) throw new DirectOutboxAuthorityLost();
    });
  }

  function pendingScope(roster, peerProfileId) {
    const { localDeviceId, selectionRevision, pairRevision, friendSinceMs, route, authority } = roster;
    const { localRosterHead, peerRosterHead, grantId, grantRevision } = authority;
    return { localDeviceId, peerProfileId, localRosterHead, peerRosterHead, selectionRevision, pairRevision,
      friendSinceMs, route, grantId, grantRevision };
  }

  function matchesPendingRoster(intent, roster) {
    const expected = pendingScope(roster, intent.peerProfileId);
    return Object.entries(expected).every(([key, value]) => key === 'route'
      ? ['origin', 'relayId', 'generationId', 'tlsFingerprint'].every(field => value[field] === intent.route[field])
      : value === intent[key]);
  }

  async function showPendingText(tx, profileId, intent) {
    const { messageId, peerProfileId: peerId, text, createdAtMs: sentAtMs } = intent;
    const scope = { profileId, peerId, messageId };
    // A user can remove a local row while its queued copy still has an active
    // intent. Never replace that tombstone or a previously committed packet.
    const textDigest = createHash('sha256').update(JSON.stringify(text)).digest();
    if (await tx.hasCommittedOutgoingIntent({ ...scope, textDigest })) return false;
    return tx.savePendingOutgoingText({ ...scope, text, sentAtMs });
  }

  async function strictStage(request, pending) {
    const { store, profileId, peerId, expectedPairRevision, friendSinceMs, signal, requireCurrent, temporaryRoom } = request;
    if (!temporaryRoute) {
      // Resolve the authenticated Relay retention ceiling before the first
      // Signal encryption. The pending intent is already durable in SQLCipher;
      // an offline or older Relay leaves it waiting without advancing ratchet.
      const preflight = preflightTextRecipients && await preflightTextRecipients({ storage: store, profileId, peerId,
        expectedPairRevision, friendSinceMs, signal, requireCurrent });
      if (preflight !== true) return pending
        ? preflight === 'ttl-unsupported' ? unsupportedRelayTTL : pendingDevices : unavailable;
    }
    const input = { storage: store, profileId, peerId, expectedPairRevision, friendSinceMs, signal, requireCurrent,
      requireMessageTTL: !temporaryRoute,
      ...(temporaryRoom && { temporaryRoom }),
      ...(pending && !pending.temporaryRoom && { acceptRoster: roster => matchesPendingRoster(pending, roster) }) };
    let missing;
    let durable;
    let result;
    try {
      result = await withTextRecipients(input, async scope => {
        let savedIntent;
        const staged = await stageRecipientSet({ ...request, pending }, scope, (targets, saved) => {
          missing = targets;
          savedIntent = saved;
        });
        durable = savedIntent;
        return staged;
      });
    } catch (error) {
      if (durable) return pendingDevices;
      throw error;
    }
    if (!result && durable) return pendingDevices;
    if (!result || !missing || !prepareTemporarySiblingBootstrap) return result;
    // Both the network and the independent bootstrap record writer run only
    // after the exact cohort's current roster and room gates have released.
    const waiting = durable ? pendingDevices : temporaryDevicesUnavailable;
    const canClaim = () => {
      if (requireCurrent() !== true || signal?.aborted) return false;
      if (!durable) return true;
      const at = clock();
      return isTime(at) && at >= durable.createdAtMs && at < durable.expiresAtMs;
    };
    try {
      for (const target of missing) {
        if (!canClaim() || (durable && !await store.transaction(async tx => {
          const selection = await readFriendsRelaySelectionFromTransaction(tx, {
            localProfileId: profileId, localDeviceId: durable.localDeviceId, peerProfileId: peerId,
          });
          return !selection.route && selection.revision === durable.selectionRevision &&
            (!request.verifyTemporaryRoom || await request.verifyTemporaryRoom(tx, durable.temporaryRoom, durable.localDeviceId, clock()));
        }))) return waiting;
        const bootstrap = await prepareTemporarySiblingBootstrap({
          storage: store, profileId, peerId, target, signal, requireCurrent: canClaim,
        });
        if (bootstrap === 'claim-expired' && durable) {
          if (!canClaim()) return waiting;
          const marked = await withTextRecipients(input, scope =>
            stageRecipientSet({ ...request, pending: durable, markAuthorizationRequired: true }, scope));
          return marked?.status === 'authorization-required' ? marked : waiting;
        }
        if (bootstrap !== true) return waiting;
      }
      const staged = await withTextRecipients(input, scope => stageRecipientSet({ ...request, pending: durable ?? pending }, scope));
      return durable && !['staged', 'already-staged'].includes(staged?.status) ? waiting : staged;
    } catch (error) {
      if (durable) return waiting;
      throw error;
    }
  }

  async function savePending({ store, profileId, peerId, expectedPairRevision, friendSinceMs, signal, requireCurrent, messageId, text, onAlternateAnchor }) {
    return withPendingTextRoster({ storage: store, profileId, peerId, expectedPairRevision, friendSinceMs, signal, requireCurrent },
      roster => store.transaction(async tx => {
        if (!roster.requireCurrent() || !await roster.verifyPair(tx)) return null;
        if (await tx.hasRetiredUnstagedText?.({ profileId, peerId, messageId })) return null;
        const nowMs = clock();
        if (!isTime(nowMs) || nowMs >= roster.expiresAtMs) return null;
        const scope = { ...roster, localProfileId: profileId, peerProfileId: peerId };
        const routes = await listFriendsDirectRoutesFromTransaction(tx, { localProfileId: profileId, nowMs });
        for (const active of routes) {
          if (!active.active || active.direct.bootstrapRole !== 'initiator' || !matchesSiblingConsent(scope, active)) continue;
          const progress = await readSiblingBootstrapProgress(tx, { profileId, deviceId: roster.localDeviceId, peerProfileId: peerId,
            peerDeviceId: active.peerDeviceId, digest: active.receiptOriginDigest ?? active.digest, generationId: roster.route.generationId, nowMs });
          if (progress === recoveryRequired.status || (active.refreshOf && progress !== 'confirmed')) {
            onAlternateAnchor?.(active.digest);
            return recoveryRequired;
          }
        }
        const saved = await enqueuePendingFriendsTextFromTransaction(tx, { localProfileId: profileId, nowMs,
          intent: { ...pendingScope(roster, peerId), messageId, text, createdAtMs: nowMs, expiresAtMs: roster.expiresAtMs } });
        if (saved.intent) await showPendingText(tx, profileId, saved.intent);
        return saved;
      }, () => {
        if (!roster.requireCurrent()) throw new DirectOutboxAuthorityLost();
      }));
  }

  async function processPendingText({ storage, profileId, signal, requireCurrent, after, verifyTemporaryRoom }) {
    const local = await devices.get(profileId);
    if (!requireCurrent() || local?.profileId !== profileId || !isId(local.deviceId)) return { committed: 0 };
    const entries = (await storage.transaction(tx => listPendingFriendsTextFromTransaction(tx, {
      localProfileId: profileId, localDeviceId: local.deviceId,
    }))).filter(intent => Boolean(intent.temporaryRoom) === temporaryRoute);
    const start = entries.findIndex(({ messageId }) => messageId === after) + 1;
    const page = entries.slice(start).concat(entries.slice(0, start)).slice(0, 4);
    const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
    let committed = 0;
    let expired = 0;
    let updated = 0;
    for (const pending of page) {
      if (!requireCurrent()) break;
      try {
        const current = await storage.transaction(async tx => {
          const at = clock();
          if (!requireCurrent() || !isTime(at) || at < pending.createdAtMs) return false;
          const pair = (await pairs.readPairFromTransaction(tx, profileId, pending.peerProfileId))?.pair;
          if (!requireCurrent()) throw new DirectOutboxAuthorityLost();
          if (at < pending.expiresAtMs) {
            if (!pair || pair.blocked || pair.revision !== pending.pairRevision || pair.friendSinceMs !== pending.friendSinceMs) return false;
            if (temporaryRoute) return true;
            // Older clients saved permanent intents without a timeline row.
            // Re-read the exact protected intent before adding its projection.
            const saved = (await listPendingFriendsTextFromTransaction(tx, { localProfileId: profileId, localDeviceId: local.deviceId }))
              .find(intent => intent.messageId === pending.messageId);
            if (JSON.stringify(saved) !== JSON.stringify(pending)) return false;
            return await showPendingText(tx, profileId, saved) ? 'visible' : true;
          }
          if (!await consumePendingFriendsTextFromTransaction(tx, { localProfileId: profileId, intent: pending })) return false;
          if (tx.saveExpiredOutgoingText) {
            const origin = { profileId, peerId: pending.peerProfileId, messageId: pending.messageId,
              localDeviceId: local.deviceId, friendSinceMs: pending.friendSinceMs };
            // Staging publishes the exact cohort and consumes the pending intent
            // in the same writer. Preserve draft recovery only for the matching
            // pending history row when there is no committed cohort.
            const recipientSet = textRetryOriginKey(origin);
            const expiredDraftOrigin = temporaryRoute && pair && !pair.blocked &&
              pair.revision === pending.pairRevision && pair.friendSinceMs === pending.friendSinceMs &&
              await tx.getState(recipientSetNamespace, recipientSet) === null
              ? { localDeviceId: local.deviceId, friendSinceMs: pending.friendSinceMs, pairRevision: pending.pairRevision }
              : undefined;
            await tx.saveExpiredOutgoingText({ ...origin, text: pending.text, sentAtMs: pending.createdAtMs, expiredDraftOrigin });
            if (!temporaryRoute) await retainTextRetryOrigin(tx, origin);
          }
          return 'expired';
        }, () => {
          if (!requireCurrent()) throw new DirectOutboxAuthorityLost();
        });
        if (current === 'expired') expired++;
        if (current === 'visible') updated++;
        if (current !== true && current !== 'visible') continue;
        const result = await strictStage({ store: storage, profileId, peerId: pending.peerProfileId,
          expectedPairRevision: pending.pairRevision, friendSinceMs: pending.friendSinceMs,
          messageId: pending.messageId, text: pending.text, signal, requireCurrent, temporaryRoom: pending.temporaryRoom,
          ...(verifyTemporaryRoom && {
            verifyTemporaryRoom: (tx, room, deviceId, nowMs) => verifyTemporaryRoom(tx, room, deviceId, pending.peerProfileId, nowMs),
          }) }, pending);
        if (result?.status === 'staged' || result?.status === 'already-staged') committed++;
        if (result?.authorizationChanged) updated++;
      } catch {
        // A missing or unconfirmed Signal session leaves the durable intent intact.
      }
    }
    return { committed, ...(expired > 0 && { expired }), ...(updated > 0 && { updated }), after: page.at(-1)?.messageId };
  }

  async function retryExpiredText({ store, profileId, peerId, expectedPairRevision, friendSinceMs, messageId, signal, requireCurrent }) {
    if (!requireCompleteTextRoster || !withTextRecipients || ![profileId, peerId, messageId].every(isId) || profileId === peerId ||
        !isTime(expectedPairRevision) || !isTime(friendSinceMs) || !signal || typeof requireCurrent !== 'function' ||
        typeof store?.delivery !== 'function' || typeof store?.transaction !== 'function') return unavailable;
    try {
      if (!await preflightTextRecipients?.({ storage: store, profileId, peerId, expectedPairRevision,
        friendSinceMs, signal, requireCurrent })) return unavailable;
      return await withTextRecipients({ storage: store, profileId, peerId, expectedPairRevision, friendSinceMs, signal, requireCurrent,
        reconcileMissing: false, requireMessageTTL: true }, scope => stageRecipientSet({ store, profileId, peerId, messageId, friendSinceMs,
        retryExpired: true }, scope)) ?? unavailable;
    } catch (error) {
      if (error instanceof DirectOutboxAuthorityLost) return unavailable;
      throw error;
    }
  }

  async function stageTextMutation({ store, profileId, peerId, expectedPairRevision, friendSinceMs, messageId, action, text,
    signal, requireCurrent }) {
    if (!textMutations || ![profileId, peerId, messageId].every(isId) || profileId === peerId ||
        !isTime(expectedPairRevision) || !isTime(friendSinceMs) || !signal || typeof requireCurrent !== 'function' ||
        typeof store?.delivery !== 'function' || typeof store?.transaction !== 'function') return unavailable;
    try {
      const mutation = readTextChange({ action, text, revision: 1 });
      if (!await preflightTextRecipients?.({ storage: store, profileId, peerId, expectedPairRevision,
        friendSinceMs, signal, requireCurrent })) return unavailable;
      return await withTextRecipients({ storage: store, profileId, peerId, expectedPairRevision, friendSinceMs, signal, requireCurrent,
        reconcileMissing: false, requireMessageTTL: true }, scope => stageRecipientSet({ store, profileId, peerId, messageId, friendSinceMs, mutation }, scope)) ?? unavailable;
    } catch (error) {
      if (error instanceof DirectOutboxAuthorityLost || error?.code === 'DM_TEXT_MUTATION_INVALID') return unavailable;
      throw error;
    }
  }

  async function stageSharedPin({ store, profileId, peerId, expectedPairRevision, friendSinceMs, messageId, direction, pinned,
    signal, requireCurrent }) {
    if (!sharedPins || ![profileId, peerId, messageId].every(isId) || profileId === peerId ||
        !['incoming', 'outgoing'].includes(direction) || typeof pinned !== 'boolean' ||
        !isTime(expectedPairRevision) || !isTime(friendSinceMs) || !signal || typeof requireCurrent !== 'function' ||
        typeof store?.delivery !== 'function' || typeof store?.transaction !== 'function') return unavailable;
    try {
      const reference = readSharedPinReference({ messageId, authorProfileId: direction === 'outgoing' ? profileId : peerId }, [profileId, peerId]);
      if (!await preflightTextRecipients?.({ storage: store, profileId, peerId, expectedPairRevision,
        friendSinceMs, signal, requireCurrent })) return unavailable;
      return await withTextRecipients({ storage: store, profileId, peerId, expectedPairRevision, friendSinceMs, signal, requireCurrent,
        reconcileMissing: false, requireMessageTTL: true }, scope => stageRecipientSet({ store, profileId, peerId, messageId, friendSinceMs, expectedPairRevision,
        sharedPin: { reference, pinned } }, scope)) ?? unavailable;
    } catch (error) {
      if (error instanceof DirectOutboxAuthorityLost || ['DM_SHARED_PIN_INVALID', 'DM_SHARED_PIN_CAPACITY'].includes(error?.code)) return unavailable;
      throw error;
    }
  }

  function withSharedCommunityRecipients(input, work) {
    return withTextRecipients(input, scope => {
      if (!Array.isArray(scope?.targets) || !scope.targets.length ||
          !scope.targets.every(target => {
            const permission = nativeInteractiveScope({ routeBinding: target.routeBinding,
              context: { localProfileId: input.profileId, localDeviceId: scope.localDeviceId,
                peerProfileId: input.peerId, peerDeviceId: target.peerDeviceId, route: scope.route } }, true)?.permission;
            return permission && sharedCommunity.supportsPeer(permission) === true;
          })) return null;
      return work(scope);
    });
  }

  async function stageSharedCommunity({ store, ...input }) {
    if (!sharedCommunity || !store) return unavailable;
    return stageSharedCommunityFanout({ ...input, storage: store, api,
      packetTTL: textTTL, clock, withTextRecipients: withSharedCommunityRecipients });
  }

  async function submitSharedCommunity({ store, ...input }) {
    if (!sharedCommunity || !store) return unavailable;
    return sendSharedCommunityFanout({ ...input, storage: store, api, clock,
      withTextRecipients: withSharedCommunityRecipients, acquireRoute });
  }

  async function stage({ store, profileId, peerId, friendSinceMs, expectedPairRevision, messageId, text, replyTo, signal,
    requireCurrent, onAlternateAnchor, temporaryRoom: requestedRoom, verifyTemporaryRoom } = {}) {
    const temporaryRoom = temporaryRoute && requestedRoom !== undefined ? readTemporaryIncomingRoom(requestedRoom) : undefined;
    if (![profileId, peerId, messageId].every(isId) || profileId === peerId || !isTime(expectedPairRevision) ||
        !isTime(friendSinceMs) || typeof text !== 'string' || !text.length || replyTo !== undefined || typeof requireCurrent !== 'function' ||
        (requestedRoom !== undefined && !temporaryRoom) ||
        typeof store?.transaction !== 'function' || typeof store.delivery !== 'function') return unavailable;
    if ((requireCompleteTextRoster || temporaryRoute) && withTextRecipients) {
      const request = { store, profileId, peerId, expectedPairRevision, friendSinceMs, messageId, text, signal, requireCurrent,
        onAlternateAnchor, temporaryRoom, verifyTemporaryRoom };
      if (withPendingTextRoster) {
        const saved = await savePending(request);
        if (saved?.status === recoveryRequired.status) return recoveryRequired;
        if (!['queued', 'already-queued'].includes(saved?.status)) return unavailable;
        try {
          const result = await strictStage(request, saved.intent);
          // The text is already durable. A concurrently discovered expired
          // first packet must not turn its queue acknowledgement into a retry.
          return result?.status === recoveryRequired.status ? pendingDevices : result ?? pendingDevices;
        } catch {
          // The queue writer committed before any ratchet was attempted.
          return pendingDevices;
        }
      }
      try {
        const result = await strictStage(request);
        if (!temporaryRoute) return result ?? unavailable;
        if (result?.status === temporaryDevicesUnavailable.status || result?.status === pendingDevices.status) return result;
        return ['staged', 'already-staged'].includes(result?.status) ? result : unavailable;
      } catch (error) {
        if (error instanceof DirectOutboxAuthorityLost) return unavailable;
        throw error;
      }
    }
    const resolution = requireCompleteTextRoster
      ? await resolveTextRecipients({ storage: store, profileId, peerId, signal, requireCurrent }) : null;
    // The single-packet writer cannot represent a successful send to an
    // incomplete roster or an atomic write to several independent ratchets.
    if (requireCompleteTextRoster && (resolution?.status !== 'ready' || resolution.targets.length !== 1)) return unavailable;
    const target = resolution?.targets[0];
    const route = await acquire({ storage: store, profileId, peerId, peerDeviceId: target?.peerDeviceId,
      expectedPairRevision, friendSinceMs, signal, requireCurrent, temporaryRoom,
      localOnly: true });
    if (!route) return unavailable;
    try {
      if (temporaryRoute && route.context.kind === 'temporary-sibling') return temporaryDevicesUnavailable;
      if (target && route.routeBinding.digest !== target.digest) return unavailable;
      const publicKey = readPin(api, route.pin);
      if (!publicKey) return unavailable;
      return await route.withCurrent(async current => {
        const { localDeviceId, peerDeviceId } = route.context;
        const local = { profileId, deviceId: localDeviceId };
        const address = { senderProfileId: profileId, senderDeviceId: localDeviceId,
          recipientProfileId: peerId, recipientDeviceId: peerDeviceId, envelopeId: messageId };

        const pairs = new FriendsPairStore({ storage: store, localProfileId: profileId });
        const { registrationId, stagedExpiry } = await store.transaction(async tx => {
          const at = clock();
          const prior = await readStagedOutgoingDMTextFromTransaction(tx, { storage: store, address, nowMs: at });
          return { registrationId: await readDMLocalSignalRegistration(tx, local), stagedExpiry: prior?.expiresAtMs };
        });
        if (!current() || (temporaryRoute && stagedExpiry === undefined && route.peerDeviceCount !== 1)) return unavailable;
        const expiresAtMs = stagedExpiry ?? Math.min(route.expiresAtMs, route.messageDeadlineMs ?? 0, clock() + textTTL);
        const bind = createDMSignalBinding({ api, local: { ...local, registrationId },
          peer: { profileId: peerId, deviceId: peerDeviceId, publicKey }, continueExistingSession: route.continueExistingSession });
        const delivery = store.delivery(bind);
        return delivery.transaction(async tx => {
          if (temporaryRoute && typeof route.verifyPair === 'function' &&
              await route.verifyPair(tx) !== true) throw new DirectOutboxAuthorityLost();
          const snapshot = await pairs.readPairFromTransaction(tx, profileId, peerId);
          if (!snapshot || snapshot.pair.blocked || snapshot.pair.revision !== expectedPairRevision ||
              snapshot.pair.friendSinceMs !== friendSinceMs) throw new DirectOutboxAuthorityLost();
          if (await tx.hasRetiredUnstagedText?.({ profileId, peerId, messageId })) throw new DirectOutboxAuthorityLost();
          const savedSet = await tx.getState(recipientSetNamespace, [profileId, peerId, messageId].join('.'));
          if (savedSet !== null && (!Buffer.isBuffer(savedSet) || savedSet.length !== 40 || !await tx.getOutgoing(address))) {
            throw new DirectOutboxAuthorityLost();
          }
          const result = await stageBoundPacket(tx, { address, messageId, text, expiresAtMs, routeBinding: route.routeBinding,
            temporaryRoom: route.temporaryRoom, requireCurrent: current, now: clock });
          if (temporaryRoute && result.status === 'staged' && tx.prepareExpiredOutgoingTextRetry) {
            // The common retry writer will still require conclusive evidence
            // that every original packet expired without a network handoff.
            await retainTextRetryOrigin(tx, { profileId, peerId, messageId, localDeviceId, friendSinceMs });
          }
          return result;
        }, () => {
          if (!current()) throw new DirectOutboxAuthorityLost();
        });
      }) ?? unavailable;
    } catch (error) {
      if (error instanceof DirectOutboxAuthorityLost) return unavailable;
      throw error;
    } finally {
      await route.release();
    }
  }

  async function stageAlternate({ store, profileId, peerId, friendSinceMs, expectedPairRevision, messageId, text,
    replyTo, signal, requireCurrent, target } = {}) {
    if (!withAlternateSendTarget || ![profileId, peerId, messageId, target?.deviceId, target?.digest].every(isId) ||
        profileId === peerId || !isTime(expectedPairRevision) || !isTime(friendSinceMs) || !isTime(target.expiresAtMs) ||
        typeof text !== 'string' || !text.length || replyTo !== undefined || !signal || typeof requireCurrent !== 'function' ||
        typeof store?.transaction !== 'function' || typeof store.delivery !== 'function') return unavailable;
    try {
      return await withAlternateSendTarget({ storage: store, profileId, peerId, friendSinceMs,
        pairRevision: expectedPairRevision, signal, requireCurrent, target }, scope =>
        stageRecipientSet({ store, profileId, peerId, messageId, text, addressed: true,
          requireMessageTTL: true }, scope)) ?? unavailable;
    } catch (error) {
      if (error instanceof DirectOutboxAuthorityLost) return unavailable;
      throw error;
    }
  }

  async function stageStandby({ store, profileId, peerId, friendSinceMs, messageId, text, onStandbyStaged }, scope) {
    const standbyDigest = scope?.targets?.[0]?.routeBinding?.digest;
    if (!enableStandbyText || ![profileId, peerId, messageId].every(isId) || profileId === peerId || !isTime(friendSinceMs) ||
        typeof text !== 'string' || !text.length || scope?.targets?.length !== 1 || !validStandbyDigest(standbyDigest) ||
        typeof store?.transaction !== 'function' || typeof store.delivery !== 'function') return unavailable;
    try {
      return await stageRecipientSet({ store, profileId, peerId, messageId, text, friendSinceMs, addressed: true,
        standbyDigest, onStandbyStaged, requireMessageTTL: true }, scope);
    } catch (error) {
      if (error instanceof DirectOutboxAuthorityLost) return unavailable;
      throw error;
    }
  }

  async function stageFileRecovery({ store, profileId, peerId, expectedPairRevision, friendSinceMs, source, signal, requireCurrent }) {
    if (![profileId, peerId, source?.messageId, source?.manifestDigest].every(isId) || profileId === peerId ||
        !isTime(expectedPairRevision) || !isTime(friendSinceMs) || typeof store?.delivery !== 'function' ||
        typeof store?.transaction !== 'function' || typeof requireCurrent !== 'function' || !signal || signal.aborted) return unavailable;
    let original;
    try { original = copyDMAddress(source.address); } catch { return unavailable; }
    if (original.senderProfileId !== peerId || original.recipientProfileId !== profileId) return unavailable;
    const { messageId, manifestDigest } = source;
    const local = { profileId, deviceId: original.recipientDeviceId };
    const peerDeviceId = original.senderDeviceId;
    // A recovery request is a new Signal packet. Verify the exact Relay TTL
    // before reserving the request or changing its session state.
    let preflight;
    try {
      preflight = await acquireRoute({ storage: store, profileId, peerId, peerDeviceId,
        expectedPairRevision, friendSinceMs, signal, requireCurrent, localOnly: false });
      if (!preflight?.messageDeadlineMs || preflight.messageDeadlineMs <= clock()) return unavailable;
    } catch {
      return unavailable;
    } finally {
      await preflight?.release?.();
    }
    const route = await acquire({ storage: store, profileId, peerId, localDeviceId: local.deviceId, peerDeviceId,
      expectedPairRevision, friendSinceMs, signal, requireCurrent, localOnly: true });
    if (!route) return unavailable;
    try {
      const current = () => route.requireCurrent() && recoverySupported(route);
      const publicKey = readPin(api, route.pin);
      if (!publicKey || !current()) return unavailable;
      return await route.withCurrent(async () => {
        const registrationId = await store.transaction(tx => readDMLocalSignalRegistration(tx, local));
        const delivery = store.delivery(createDMSignalBinding({ api, local: { ...local, registrationId },
          peer: { profileId: peerId, deviceId: peerDeviceId, publicKey } }));
        const pairs = new FriendsPairStore({ storage: store, localProfileId: profileId });
        let commitBefore = 0;
        return delivery.transaction(async tx => {
          const nowMs = clock();
          const expiresAtMs = Math.min(route.expiresAtMs, route.messageDeadlineMs ?? 0, nowMs + textTTL);
          const pair = (await pairs.readPairFromTransaction(tx, profileId, peerId))?.pair;
          if (!pair || pair.blocked || pair.revision !== expectedPairRevision || pair.friendSinceMs !== friendSinceMs ||
              pair.changedAtMs > nowMs || !isTime(expiresAtMs) || expiresAtMs <= nowMs || !current()) throw new DirectOutboxAuthorityLost();
          const address = { senderProfileId: profileId, senderDeviceId: local.deviceId,
            recipientProfileId: peerId, recipientDeviceId: peerDeviceId, envelopeId: randomBytes(32).toString('hex') };
          const reservation = await tx.reserveIncomingFileRecovery?.({ profileId, peerId, messageId, manifestDigest,
            sourceDeviceId: peerDeviceId, originalEnvelopeId: original.envelopeId, requestEnvelopeId: address.envelopeId,
            pairRevision: expectedPairRevision, friendSinceMs, nowMs, expiresAtMs });
          if (reservation?.status === 'none' || !reservation) return unavailable;
          if (!isTime(reservation.expiresAtMs) || reservation.expiresAtMs <= nowMs) throw new DirectOutboxAuthorityLost();
          commitBefore = reservation.expiresAtMs;
          if (reservation.status === 'recovering') return { status: 'recovering', expiresAtMs: commitBefore };
          if (reservation.status !== 'reserved' || commitBefore !== expiresAtMs) throw new DirectOutboxAuthorityLost();
          await stageBoundPacket(tx, { address, routeBinding: route.routeBinding, requireCurrent: current, now: clock,
            recovery: { originalEnvelopeId: original.envelopeId, messageId, manifestDigest, expiresAtMs } });
          return { status: 'recovering', expiresAtMs };
        }, () => {
          if (!current() || (commitBefore && clock() >= commitBefore)) throw new DirectOutboxAuthorityLost();
        });
      }) ?? unavailable;
    } catch (error) {
      if (error instanceof DirectOutboxAuthorityLost) return unavailable;
      throw error;
    } finally {
      await route.release();
    }
  }

  const outbox = Object.freeze({
    ...(resolveTextRecipients && { resolveRecipients: resolveTextRecipients }),
    async getDeviceId({ profileId, signal }) {
      if (!isId(profileId) || signal?.aborted) return null;
      const device = await devices.get(profileId);
      return !signal?.aborted && device?.profileId === profileId && isId(device.deviceId) ? device.deviceId : null;
    },
    async resolveRoute(address, signal, { storage, requireCurrent } = {}) {
      const { senderProfileId: profileId, senderDeviceId: localDeviceId, recipientProfileId: peerId,
        recipientDeviceId: peerDeviceId, envelopeId } = address ?? {};
      if (![profileId, localDeviceId, peerId, peerDeviceId, envelopeId].every(isId) || profileId === peerId ||
          typeof storage?.transaction !== 'function' || typeof requireCurrent !== 'function') return null;
      if (signal?.aborted || requireCurrent() !== true) return null;
      const saved = await storage.transaction(async tx => {
        const marker = await readTemporaryTextPacketBindingFromTransaction(tx, address);
        if (!temporaryRoute || !marker) return marker;
        const packet = await readStagedOutgoingDMTextFromTransaction(tx, { storage, address, nowMs: clock() });
        return packet ? marker : null;
      });
      if (Boolean(saved) !== temporaryRoute) return null;
      const route = await acquire({ storage, profileId, peerId, localDeviceId, peerDeviceId, signal, requireCurrent, expected: saved });
      if (!route) return null;
      const { mailbox, requireCurrent: current, withCurrent, release } = route;
      const expected = encodeRouteBinding(address, route.routeBinding);
      const expectedRecovery = encodeRouteBinding(address, route.routeBinding, 2);
      const expectedMutation = encodeRouteBinding(address, route.routeBinding, 3);
      const expectedPin = encodeRouteBinding(address, route.routeBinding, 4);
      const scope = (textMutations || sharedPins) && nativeInteractiveScope(route, true);
      const key = bindingKey(address);
      return Object.freeze({ mailbox, requireCurrent: current, withCurrent, release, routeRevision: route.routeBinding.sendRevision,
        async checkRouteBinding(tx) {
          const marker = await tx.getState(bindingNamespace, key);
          if (temporaryRoute) return sameTemporaryScope(saved, readTemporaryBinding(address, marker)) && current() &&
            (typeof route.verifyPair !== 'function' || await route.verifyPair(tx) === true);
          return Buffer.isBuffer(marker) && current() &&
            (marker.equals(expected) || (marker.equals(expectedRecovery) && recoverySupported(route)) ||
              (Boolean(scope) && marker.equals(expectedMutation) && textMutations?.supportsPeer(scope.permission) === true) ||
              (Boolean(scope) && marker.equals(expectedPin) && sharedPins?.supportsPeer(scope.permission) === true));
        },
      });
    },
  });
  return Object.freeze({ stage, outbox, ...(withAlternateSendTarget && { stageAlternate }),
    ...(enableStandbyText && { stageStandby }),
    ...(!temporaryRoute && requireCompleteTextRoster && withTextRecipients && { retryExpiredText }),
    ...(textMutations && { stageTextMutation }),
    ...(sharedPins && { stageSharedPin }),
    ...(sharedCommunity && { stageSharedCommunity, submitSharedCommunity }),
    ...(supportsFileRecovery && { stageFileRecovery }), ...((withPendingTextRoster || enableTemporaryPendingText) && { processPendingText }) });
}

module.exports = { createNativeFriendsDirectOutbox, readTemporaryTextPacketBindingFromTransaction };
