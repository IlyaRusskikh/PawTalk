'use strict';

const { createContactPresenceState } = require('./presence/dm-contact-presence-state.cjs');

const { createHash } = require('node:crypto');
const { readAuthenticatedDirectMailboxRoute, readAuthenticatedDirectMailboxStorage } = require('./dm-relay-mailbox.cjs');
const { DMSignalPacketRejected, createDMSignalBinding } = require('./dm-signal-binding.cjs');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { readTemporaryIncomingRoom } = require('./friends-first-contact-inbox.cjs');
const { readFriendsSignalIdentity } = require('./friends-signal-local-setup.cjs');
const { createDMInteractiveReceiver } = require('./dm-interactive-receive.cjs');
const { createDMProfileReceiver } = require('./dm-profile-receive.cjs');
const { createFriendsRelayProposalReceiver } = require('./friends-relay-route-proposals.cjs');
const { createTemporaryRouteRendezvousReceiver } = require('./friends-temporary-route-rendezvous-receive.cjs');
const { createLifecycleOriginReceiver } = require('./friends-lifecycle-origin-receive.cjs');
const { createLifecycleChallengeReceiver, createLifecycleResponseReceiver } = require('./friends-lifecycle-challenge-receive.cjs');
const { createLifecycleEvidenceReceiver } = require('./friends-lifecycle-evidence-receive.cjs');
const { rosterPublicationWire, readSignedRosterDevice } = require('./dm-roster-reader.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { nativeInteractiveScope } = require('./friends-native-interactive-scope.cjs');
const { validateFriendsInteractiveJournalLimits } = require('./friends-interactive-journal.cjs');
const { siblingBootstrapEnvelopeId } = require('./friends-sibling-bootstrap-id.cjs');
const { temporarySiblingSignalState } = require('./friends-temporary-sibling-signal.cjs');
const { createStockTypingReceiver } = require('./dm-typing-stock-receiver.cjs');
const { createSharedCommunityPeerReceiver } = require('./friends-common-community-peer-receive.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');

const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const stale = () => new Error('Friends direct inbox authority is no longer current');
const siblingIngressNamespace = 'friends-sibling-signal-ingress';

async function readCurrentTypingEpisodeFromTransaction(tx, { pairs, profileId, peerProfileId,
  context, verifyPair, requireCurrent }) {
  if (typeof verifyPair !== 'function' || requireCurrent() !== true ||
      await verifyPair(tx) !== true) return null;
  const pair = (await pairs.readPairFromTransaction(tx, profileId, peerProfileId))?.pair;
  const episode = pair && acceptedFriendsEpisode(pair, profileId, peerProfileId);
  return pair?.friendSinceMs === context.friendSinceMs && pair.revision === context.pairRevision &&
    (context.episodeId === undefined || context.episodeId === episode) &&
    isId(episode) && requireCurrent() === true ? episode : null;
}

function bindDirectCrypto(tx, binding, { types, bootstrap, current, continueExistingSession, temporary }) {
  if (!bootstrap) return Object.freeze({ ...binding, decryptMessage(target, packet) {
    if (Buffer.isBuffer(packet)) {
      if (packet[0] === types.Whisper) return binding.decryptMessage(target, packet);
      if (continueExistingSession && packet[0] === types.PreKey && current()) {
        return binding.decryptMessage(target, packet, { requireExistingSession: true });
      }
    }
    throw new DMSignalPacketRejected('Friends direct inbox requires an established Signal session');
  }, ...(temporary && { async encryptReceipt(target, plaintext) {
    const receipt = await binding.encryptReceipt(target, plaintext);
    if (!current() || !Buffer.isBuffer(receipt) || receipt[0] !== types.Whisper) {
      if (Buffer.isBuffer(receipt)) receipt.fill(0);
      throw new DMSignalPacketRejected('Temporary Friends receipt requires an established Signal session');
    }
    return receipt;
  } }) });
  return Object.freeze({ ...binding, async decryptMessage(target, packet) {
    if (!current() || !Buffer.isBuffer(packet) || packet[0] !== types.PreKey ||
        !Object.keys(bootstrap.address).every(field => target[field] === bootstrap.address[field])) {
      throw new DMSignalPacketRejected('Invalid Friends sibling bootstrap packet');
    }
    const previous = await tx.getState(siblingIngressNamespace, bootstrap.consentDigest);
    if (previous !== null) {
      previous.fill(0);
      // The normal delivery transaction has already returned exact duplicates
      // with their saved receipt. Never decrypt a second packet for this consent.
      throw new DMSignalPacketRejected('Friends sibling Signal bootstrap was already saved');
    }
    const plaintext = await binding.decryptMessage(target, packet, { requireFreshSession: temporary });
    let accepted = false;
    try {
      if (!current() || !Buffer.isBuffer(plaintext) || plaintext.length > 64 * 1024 ||
          JSON.parse(plaintext.toString('utf8'))?.kind !== 'text') {
        throw new DMSignalPacketRejected('Friends sibling bootstrap requires a text message');
      }
      const marker = Buffer.concat([Buffer.from(target.envelopeId, 'hex'), createHash('sha256').update(packet).digest()]);
      try {
        await tx.putState(siblingIngressNamespace, bootstrap.consentDigest, marker);
      } finally {
        marker.fill(0);
      }
      accepted = true;
      return plaintext;
    } finally {
      if (!accepted && Buffer.isBuffer(plaintext)) plaintext.fill(0);
    }
  }, async encryptReceipt(target, plaintext) {
    const receipt = await binding.encryptReceipt(target, plaintext);
    if (!current() || receipt[0] !== types.Whisper) {
      receipt.fill(0);
      throw new DMSignalPacketRejected('Friends sibling bootstrap receipt requires the new Signal session');
    }
    return receipt;
  } });
}

function sameRoute(left, right) {
  return left?.origin === right.origin && left.relayId === right.relayId &&
    left.generationId === right.generationId && left.tlsFingerprint === right.tlsFingerprint;
}

function sameRoom(left, right) {
  const room = readTemporaryIncomingRoom(left);
  return room && Object.entries(right).every(([field, value]) => room[field] === value);
}

function sameBinding(left, right) {
  return left?.digest === right.digest && left.sendRevision === right.sendRevision && left.receiveRevision === right.receiveRevision;
}

function readPinnedSignalKey(api, pin) {
  if (typeof pin !== 'string' || pin.length !== 44) return null;
  const bytes = Buffer.from(pin, 'base64url');
  if (bytes.length !== 33 || bytes[0] !== 0x05 || bytes.toString('base64url') !== pin) return null;
  try {
    const key = api.PublicKey.deserialize(bytes);
    return Buffer.from(key.serialize()).equals(bytes) ? key : null;
  } catch {
    return null;
  }
}

function readInteractivePolicy(input) {
  if (input === undefined) return null;
  const { limits, supportsPeer } = input ?? {};
  const { maxPayloadBytes, maxEnvelopeRecords, maxAdmissionBytes, journal } = limits ?? {};
  if (typeof supportsPeer !== 'function' || !isTime(maxPayloadBytes) || maxPayloadBytes > 64 * 1024 ||
      !isTime(maxEnvelopeRecords) || !isTime(maxAdmissionBytes) || maxAdmissionBytes > 1024 * 1024) {
    throw new TypeError('Trusted Friends interactive inbox policy is required');
  }
  return Object.freeze({ supportsPeer, limits: Object.freeze({ maxPayloadBytes, maxEnvelopeRecords, maxAdmissionBytes,
    journal: Object.freeze(validateFriendsInteractiveJournalLimits(journal)) }) });
}

function bindInteractive(policy, lease, address, storage, current) {
  if (!policy || !isId(address.envelopeId)) return null;
  const scope = nativeInteractiveScope(lease, false);
  if (!scope) return null;
  const { originAuthorization, recipientAuthorization, permission } = scope;
  const supported = () => current() && policy.supportsPeer(permission) === true;
  if (!supported()) return null;

  const { recipientProfileId: profileId, recipientDeviceId, senderProfileId: peerId, senderDeviceId, envelopeId } = address;
  const receiver = createDMInteractiveReceiver({ profileId, storage, limits: policy.limits,
    requireCurrent: query => query.profileId === profileId && query.peerId === peerId && supported(),
    authorizePeer({ address: target }) {
      if (!supported() || target.recipientProfileId !== profileId || target.recipientDeviceId !== recipientDeviceId ||
          target.senderProfileId !== peerId || target.senderDeviceId !== senderDeviceId || target.envelopeId !== envelopeId) return null;
      return { originAuthorization, recipientAuthorization };
    },
    // V2 definitions are admitted inside the protected journal transaction.
    // The native path has no independently authorized legacy definition feed.
    resolveObject: () => null,
  });
  let used = false;
  return { requireCurrent: () => !used || supported(), interactive: Object.freeze({
    receipts: true,
    stage(...args) { used = true; return receiver.stage(...args); },
    retry(...args) { used = true; return receiver.retry(...args); },
  }) };
}

// Main provides the previously authenticated exact peer pin and current route
// gates. Mailbox data alone never grants a device access to protected delivery.
function createNativeFriendsDirectInbox({ api, devices, acquireRoute, subscribeRoutes, attachments, interactive, profileExchange, textMutations, sharedPins, sharedCommunity, routeDisclosure,
  lifecycleControl,
  temporary = false, typingControlEnabled = false, clock = Date.now }) {
  if (typeof api?.PublicKey?.deserialize !== 'function' || !Number.isSafeInteger(api.CiphertextMessageType?.Whisper) ||
      typeof devices?.get !== 'function' || typeof acquireRoute !== 'function' ||
      typeof subscribeRoutes !== 'function' || (attachments !== undefined && typeof attachments !== 'function') ||
      (profileExchange !== undefined && typeof profileExchange?.supportsPeer !== 'function') ||
      (textMutations !== undefined && typeof textMutations?.supportsPeer !== 'function') ||
      (sharedPins !== undefined && typeof sharedPins?.supportsPeer !== 'function') ||
      (sharedCommunity !== undefined && typeof sharedCommunity?.supportsPeer !== 'function') ||
      (lifecycleControl !== undefined && (typeof lifecycleControl?.forStorage !== 'function' ||
        typeof lifecycleControl?.signResponse !== 'function' ||
        typeof lifecycleControl?.readLocalRosterProof !== 'function')) ||
      typeof temporary !== 'boolean' || typeof typingControlEnabled !== 'boolean' || typeof clock !== 'function') {
    throw new TypeError('Trusted Friends direct inbox configuration is required');
  }
  const interactivePolicy = readInteractivePolicy(interactive);

  async function getDeviceId({ profileId, signal }) {
    if (!isId(profileId)) return null;
    signal?.throwIfAborted();
    const local = await devices.get(profileId);
    signal?.throwIfAborted();
    return local?.profileId === profileId && isId(local.deviceId) ? local.deviceId : null;
  }

  async function resolvePeer({ address, envelopeId = address?.envelopeId, route: input, temporaryRoom, expectedRouteBinding, routeCarrier,
    store, storageIdentity, signal, requireCurrent }) {
    const { recipientProfileId: profileId, recipientDeviceId: deviceId,
      senderProfileId: peerProfileId, senderDeviceId: peerDeviceId } = address ?? {};
    const room = temporary ? readTemporaryIncomingRoom(temporaryRoom) : null;
    const route = temporary && room && input?.relayId === room.relayId && input.generationId === room.generationId
      ? input : !temporary && temporaryRoom === undefined ? readPrivateContactCardRoutes([input])?.[0] : null;
    if (!route || ![profileId, deviceId, peerProfileId, peerDeviceId].every(isId) || profileId === peerProfileId ||
        typeof requireCurrent !== 'function' || typeof store?.transaction !== 'function' ||
        typeof store.delivery !== 'function') return null;

    const mayRead = () => !signal?.aborted && requireCurrent() === true;
    if (!mayRead() || await getDeviceId({ profileId, signal }) !== deviceId || !mayRead()) return null;
    const lease = await acquireRoute({ profileId, peerId: peerProfileId, peerDeviceId, route, storage: store, signal, requireCurrent: mayRead,
      ...(room && { temporaryRoom: room, expectedRouteBinding, routeCarrier }) });
    if (!lease) return null;
    let released = false;
    let transferred = false;
    let lastTime = 0;
    let heldAuthority;
    function release() {
      if (released) return;
      released = true;
      lease.release?.();
    }
    function current() {
      if (released || !mayRead() || (heldAuthority && heldAuthority() !== true) || lease.requireCurrent() !== true) return false;
      const now = clock();
      if (!isTime(now) || now < lastTime) return false;
      lastTime = now;
      return now < lease.expiresAtMs;
    }
    async function withCurrent(work) {
      if (!current()) throw stale();
      let entered = false;
      const result = await lease.withCurrent(temporary ? async authority => {
        if (typeof authority !== 'function' || authority() !== true || !current() || heldAuthority) throw stale();
        heldAuthority = authority;
        try {
          entered = true;
          return await work();
        } finally {
          heldAuthority = undefined;
        }
      } : () => {
        if (!current()) throw stale();
        entered = true;
        return work();
      });
      if (!entered) throw stale();
      return result;
    }

    try {
      const { context, mailbox, pin, expiresAtMs, routeBinding } = lease;
      if (context?.localProfileId !== profileId || context.localDeviceId !== deviceId ||
          context.peerProfileId !== peerProfileId || context.peerDeviceId !== peerDeviceId ||
          !sameRoute(context.route, route) || !isTime(expiresAtMs) ||
          (temporary && (!sameRoom(context.temporaryRoom, room) || lease.standby || !isId(routeBinding?.digest) ||
            !isTime(routeBinding.sendRevision) || !isTime(routeBinding.receiveRevision) ||
            (expectedRouteBinding && !sameBinding(routeBinding, expectedRouteBinding)))) ||
          typeof lease.requireCurrent !== 'function' || typeof lease.withCurrent !== 'function' || !current()) return null;
      const temporarySibling = temporary && context.kind === 'temporary-sibling';
      if (temporarySibling && !['initiator', 'receiver'].includes(context.siblingRole)) return null;
      let receiptRoute;
      try {
        receiptRoute = readAuthenticatedDirectMailboxRoute(mailbox, profileId, deviceId, 'send');
        if (temporary && (!sameRoute(readAuthenticatedDirectMailboxRoute(mailbox, profileId, deviceId, 'receive'), route) ||
            readAuthenticatedDirectMailboxStorage(mailbox, profileId, deviceId) !== 'volatile')) return null;
      } catch {
        return null;
      }
      const publicKey = readPinnedSignalKey(api, pin);
      if (!sameRoute(receiptRoute, route) || !publicKey) return null;
      const local = await withCurrent(() => store.transaction(tx => readFriendsSignalIdentity(api, tx, { profileId, deviceId })));
      if (!local || !current()) return null;
      const bind = createDMSignalBinding({ api, local: { profileId, deviceId, registrationId: local.registrationId },
        peer: { profileId: peerProfileId, deviceId: peerDeviceId, publicKey } });
      const types = api.CiphertextMessageType;
      let bootstrap;
      if (((!temporary && context.kind === 'sibling' && lease.bootstrapRole === 'receiver') ||
          (temporarySibling && context.siblingRole === 'receiver')) && isId(route.generationId) &&
          isId(lease.routeBinding?.digest)) {
        const exactAddress = { senderProfileId: peerProfileId, senderDeviceId: peerDeviceId,
          recipientProfileId: profileId, recipientDeviceId: deviceId };
        const consentDigest = lease.routeBinding.digest;
        const expectedId = siblingBootstrapEnvelopeId({ ...exactAddress, digest: consentDigest, generationId: route.generationId });
        if (envelopeId === expectedId) {
          if (mailbox.supportsConsentPreKey !== true || !Number.isSafeInteger(types.PreKey)) return null;
          bootstrap = { consentDigest, address: { ...exactAddress, envelopeId } };
        }
      }
      const continueExistingSession = !temporary && !bootstrap && !lease.standby && context.kind === undefined && context.direction === 'outgoing' &&
        lease.continueExistingSession === true && isId(context.episodeId) && Number.isSafeInteger(types.PreKey);
      const storage = store.delivery(tx => bindDirectCrypto(tx,
        bind(temporarySibling ? temporarySiblingSignalState(tx, room, routeBinding.digest) : tx),
        { types, bootstrap, current, continueExistingSession, temporary }));
      const attachment = !temporary && !bootstrap && attachments?.({ lease, profileId, peerId: peerProfileId, deviceId, peerDeviceId, signal,
        requireCurrent: current });
      const events = temporary || bootstrap ? null : bindInteractive(interactivePolicy, lease, { ...address, envelopeId }, storage, current);
      const metadataScope = !temporary && !bootstrap && profileExchange && nativeInteractiveScope(lease, false);
      let usedProfile = false;
      let usedContactPresence = false;
      const profileAllowed = () => current() && profileExchange.supportsPeer(metadataScope.permission) === true;
      const contactPresenceAllowed = () => profileAllowed() && profileExchange.contactPresence?.supportsPeer(metadataScope.permission) === true;
      const contactPresence = metadataScope && contactPresenceAllowed() && typeof lease.peerDevice?.verifyContactPresencePublisher === 'function'
        ? createContactPresenceState({ verifyPublisher: lease.peerDevice.verifyContactPresencePublisher, clock }) : null;
      const receiver = metadataScope && isTime(context.friendSinceMs) && typeof lease.verifyPair === 'function'
        ? createDMProfileReceiver({ profileId, deviceId, storage, maxPayloadBytes: profileExchange.maxPayloadBytes,
          requireCurrent: scope => profileAllowed() && scope.peerId === peerProfileId && scope.peerDeviceId === peerDeviceId,
          ...(contactPresence && { contactPresence: {
            apply(...args) {
              if (!contactPresenceAllowed()) throw stale();
              usedContactPresence = true;
              return contactPresence.apply(...args);
            },
            read: contactPresence.read,
          } }),
          async authorizePeer({ tx, address: claimed }) {
            if (!claimed || claimed.envelopeId !== envelopeId || !profileAllowed() || await lease.verifyPair(tx) !== true) return null;
            return { originAuthorization: metadataScope.originAuthorization, recipientAuthorization: metadataScope.recipientAuthorization,
              friendshipEpoch: context.friendSinceMs };
          },
        }) : null;
      const profile = receiver && Object.freeze({
        isEstablishedPacket: packet => Buffer.isBuffer(packet) && packet[0] === types.Whisper,
        stage(...args) { usedProfile = true; return receiver.stage(...args); },
        retry(...args) { usedProfile = true; return receiver.retry(...args); },
      });
      const proposalScope = !temporary && !bootstrap && routeDisclosure && nativeInteractiveScope(lease, false);
      let usedProposal = false;
      const proposalAllowed = () => current() && routeDisclosure.supportsPeer(proposalScope.permission) === true;
      const proposalReceiver = proposalScope && isId(envelopeId) && typeof lease.verifyPair === 'function' && proposalAllowed()
        ? createFriendsRelayProposalReceiver({ storage, address: { ...address, envelopeId }, carrier: proposalScope.recipientAuthorization,
          carrierRoute: route, requireCurrent: proposalAllowed, verifyPair: lease.verifyPair,
          supportsRendezvous: () => routeDisclosure.candidateConsent?.supportsPeer(proposalScope.permission) === true, clock })
        : null;
      const routeProposal = proposalReceiver && Object.freeze({
        stage(...args) { usedProposal = true; return proposalReceiver.stage(...args); },
        retry(...args) { usedProposal = true; return proposalReceiver.retry(...args); },
      });
      const originScope = !temporary && !bootstrap && nativeInteractiveScope(lease, false);
      let usedTemporaryRendezvous = false;
      const temporaryRendezvousAllowed = () => current() && Boolean(originScope);
      const temporaryRendezvousReceiver = originScope && isId(envelopeId) && typeof lease.verifyPair === 'function'
        ? createTemporaryRouteRendezvousReceiver({ storage, address: { ...address, envelopeId },
          carrier: originScope.recipientAuthorization, requireCurrent: temporaryRendezvousAllowed,
          verifyPair: lease.verifyPair, clock, whisperType: types.Whisper }) : null;
      const temporaryRendezvous = temporaryRendezvousReceiver && Object.freeze({
        isEstablishedPacket: temporaryRendezvousReceiver.isEstablishedPacket,
        stage(...args) { usedTemporaryRendezvous = true; return temporaryRendezvousReceiver.stage(...args); },
        retry(...args) { usedTemporaryRendezvous = true; return temporaryRendezvousReceiver.retry(...args); },
      });
      let usedOrigin = false;
      const originAllowed = () => current() && Boolean(originScope);
      const originReceiver = originScope && isId(envelopeId) && typeof lease.verifyPair === 'function' && originAllowed()
        ? createLifecycleOriginReceiver({ storage, address: { ...address, envelopeId },
          verifyPair: lease.verifyPair, requireCurrent: originAllowed, clock }) : null;
      const lifecycleOrigin = originReceiver && Object.freeze({
        isEstablishedPacket: packet => Buffer.isBuffer(packet) && packet[0] === types.Whisper,
        stage(...args) { usedOrigin = true; return originReceiver.stage(...args); },
        retry(...args) { usedOrigin = true; return originReceiver.retry(...args); },
      });
      // History wraps each delivery in a fresh scoped facade. Live challenge
      // state belongs to the underlying open SQLCipher store, also used by
      // the requester; all delivery operations still use the scoped facade.
      const freshness = originScope && storageIdentity && lifecycleControl?.forStorage(storageIdentity);
      const controlAllowed = () => originAllowed() && Boolean(freshness);
      const controlAddress = { ...address, envelopeId };
      let localProofInput;
      if (controlAllowed()) {
        try { localProofInput = await lifecycleControl.readLocalRosterProof({
          profileId, deviceId, nowMs: clock(), requireCurrent: controlAllowed }); }
        catch { localProofInput = null; }
      }
      let localRosterProof;
      let localAuthor;
      try {
        localRosterProof = localProofInput && rosterPublicationWire(localProofInput);
        localAuthor = localRosterProof && friendsProfileIdForRoot(localRosterProof.root) === profileId &&
          readSignedRosterDevice({ pinnedRoot: localRosterProof.root, proof: localRosterProof,
            deviceId, nowMs: clock() });
      } catch { localRosterProof = null; localAuthor = null; }
      const canSignControl = () => controlAllowed() && localAuthor?.rosterHead === lease.localRosterHead;
      const challengeReceiver = canSignControl() && typeof freshness?.recordResponse === 'function'
        ? createLifecycleChallengeReceiver({ storage, address: controlAddress, verifyPair: lease.verifyPair,
          requireCurrent: canSignControl, clock,
          encryptResponse: (tx, replyAddress, answer) => bind(tx).encryptMessage(replyAddress, answer, { requireWhisper: true }),
          signResponse: (input, options) => lifecycleControl.signResponse(input, {
            profileId, deviceId, peerId: peerProfileId, peerDeviceId, rosterProof: localRosterProof, ...options }) }) : null;
      const responseReceiver = controlAllowed() && typeof freshness?.recordResponse === 'function'
        ? createLifecycleResponseReceiver({ freshness, address: controlAddress,
          verifyPair: lease.verifyPair, requireCurrent: controlAllowed, clock }) : null;
      const evidenceReceiver = originScope && isId(envelopeId) && typeof lease.verifyPair === 'function'
        ? createLifecycleEvidenceReceiver({ address: controlAddress, verifyPair: lease.verifyPair,
          requireCurrent: originAllowed, clock }) : null;
      const lifecyclePacket = receiver => receiver && Object.freeze({
        isEstablishedPacket: packet => Buffer.isBuffer(packet) && packet[0] === types.Whisper,
        stage(...args) { usedControl = true; return receiver.stage(...args); },
        retry(...args) { usedControl = true; return receiver.retry(...args); },
      });
      let usedControl = false;
      const lifecycleChallenge = lifecyclePacket(challengeReceiver);
      const lifecycleResponse = lifecyclePacket(responseReceiver);
      const lifecycleEvidence = evidenceReceiver && Object.freeze({
        isEstablishedPacket: packet => Buffer.isBuffer(packet) && packet[0] === types.Whisper,
        stage(...args) { usedOrigin = true; return evidenceReceiver.stage(...args); },
        retry(...args) { usedOrigin = true; return evidenceReceiver.retry(...args); },
      });
      const mutationScope = !temporary && textMutations && nativeInteractiveScope(lease, false);
      let usedMutation = false;
      const mutationAllowed = () => current() && textMutations.supportsPeer(mutationScope.permission) === true;
      const textMutation = mutationScope && typeof lease.verifyPair === 'function' &&
        mutationAllowed() ? Object.freeze({
          binding: mutationScope,
          clock,
          async authorize(tx) {
            if (!mutationAllowed() || await lease.verifyPair(tx) !== true || !mutationAllowed()) return false;
            usedMutation = true;
            return true;
          },
        }) : null;
      const pinScope = !temporary && sharedPins && nativeInteractiveScope(lease, false);
      let usedPin = false;
      const pinAllowed = () => current() && sharedPins.supportsPeer(pinScope.permission) === true;
      const sharedPin = pinScope && isTime(context.friendSinceMs) && typeof lease.verifyPair === 'function' &&
        pinAllowed() ? Object.freeze({ binding: pinScope, clock, friendSinceMs: context.friendSinceMs,
          async authorize(tx) {
            if (!pinAllowed() || await lease.verifyPair(tx) !== true || !pinAllowed()) return false;
            usedPin = true;
            return true;
          },
        }) : null;
      const communityAllowed = () => current() && sharedCommunity?.supportsPeer(lease) === true;
      const communityPairs = !temporary && !bootstrap && sharedCommunity &&
        isId(route.relayId) && isId(route.generationId) && typeof lease.verifyPair === 'function'
        ? new FriendsPairStore({ storage: store, localProfileId: profileId }) : null;
      const sharedCommunityReceiver = communityPairs && communityAllowed()
        ? createSharedCommunityPeerReceiver({ relayId: route.relayId, generationId: route.generationId,
          verifyPair: tx => lease.verifyPair(tx),
          acceptedEpisode: (tx) => readCurrentTypingEpisodeFromTransaction(tx,
            { pairs: communityPairs, profileId, peerProfileId, context,
              verifyPair: lease.verifyPair, requireCurrent: communityAllowed }),
          requireCurrent: communityAllowed, clock }) : null;
      const sharedCommunityControl = sharedCommunityReceiver && Object.freeze({
        stage(...args) { usedCommunity = true; return sharedCommunityReceiver.stage(...args); },
        retry(...args) { usedCommunity = true; return sharedCommunityReceiver.retry(...args); },
      });
      let usedCommunity = false;
      // Older ordinary accepted offers need not carry an episode in their
      // route context. The current signed pair supplies it under the same
      // protected route authority, and each typing commit checks it again.
      let usedTyping = false;
      const typingAllowed = () => current() && context.kind === undefined && !lease.standby &&
        isId(route.relayId) && isId(route.generationId);
      const typingPairs = typingControlEnabled && typingAllowed() && !temporary && !bootstrap &&
        typeof lease.verifyPair === 'function'
        ? new FriendsPairStore({ storage: store, localProfileId: profileId }) : null;
      async function exactTypingEpisode(tx) {
        if (!typingPairs) return null;
        return readCurrentTypingEpisodeFromTransaction(tx, { pairs: typingPairs, profileId, peerProfileId,
          context, verifyPair: lease.verifyPair, requireCurrent: typingAllowed });
      }
      let typingEpisode = null;
      if (typingPairs) {
        try { typingEpisode = await withCurrent(() => store.transaction(exactTypingEpisode)); }
        catch { /* Typing stays unavailable; ordinary delivery keeps its own authority. */ }
      }
      const typingReceiver = isId(typingEpisode)
        ? createStockTypingReceiver({ api, storage, local: { profileId, deviceId, registrationId: local.registrationId },
          peer: { profileId: peerProfileId, deviceId: peerDeviceId }, pinnedIdentity: publicKey,
          episodeId: typingEpisode, route, expiresAtMs: lease.expiresAtMs,
          verifyPair: async tx => await exactTypingEpisode(tx) === typingEpisode,
          requireCurrent: typingAllowed, clock }) : null;
      const typing = typingReceiver && Object.freeze({
        isEstablishedPacket: typingReceiver.isEstablishedPacket,
        stage(...args) { usedTyping = true; return typingReceiver.stage(...args); },
        retry(...args) { usedTyping = true; return typingReceiver.retry(...args); },
      });
      const peerCurrent = () => current() && (events?.requireCurrent() ?? true) && (!usedProfile || profileAllowed()) &&
        (!usedContactPresence || contactPresenceAllowed()) &&
        (!usedMutation || mutationAllowed()) && (!usedPin || pinAllowed()) && (!usedProposal || proposalAllowed()) &&
        (!usedOrigin || originAllowed()) && (!usedControl || controlAllowed()) &&
        (!usedCommunity || communityAllowed()) &&
        (!usedTemporaryRendezvous || temporaryRendezvousAllowed()) && (!usedTyping || typingAllowed());
      transferred = true;
      return Object.freeze({ storage, receiptRoute: mailbox, receiptRouteRevision: routeBinding?.sendRevision,
        ...(temporary && { temporary: Object.freeze({ temporaryRoom: room, routeBinding }) }),
        ...(temporary && typeof lease.verifyPair === 'function' && { authorizeRoute: tx => lease.verifyPair(tx) }),
        ...(lease.standby && { standby: lease.standby, withHandoff: lease.withHandoff }),
        tracksIncomingTextRead: !temporary,
        ...(!temporary && !bootstrap && { isEstablishedPacket: packet => Buffer.isBuffer(packet) && packet[0] === types.Whisper }),
        ...(attachment && { attachment }),
        ...(events && { interactive: events.interactive }),
        ...(profile && { profile }),
        ...(routeProposal && { routeProposal }),
        ...(temporaryRendezvous && { temporaryRendezvous }),
        ...(lifecycleOrigin && { lifecycleOrigin }),
        ...(lifecycleChallenge && { lifecycleChallenge }),
        ...(lifecycleResponse && { lifecycleResponse }),
        ...(lifecycleEvidence && { lifecycleEvidence }),
        ...(textMutation && { textMutation }),
        ...(sharedPin && { sharedPin }),
        ...(sharedCommunityControl && { sharedCommunity: sharedCommunityControl }),
        ...(typing && { typing }),
        requireCurrent: peerCurrent, withCurrent, release,
        beforeCommit() { if (!peerCurrent()) throw stale(); } });
    } finally {
      if (!transferred) release();
    }
  }

  return Object.freeze({ getDeviceId, resolvePeer, subscribeRoutes });
}

module.exports = { createNativeFriendsDirectInbox, readPinnedSignalKey,
  readCurrentTypingEpisodeFromTransaction };
