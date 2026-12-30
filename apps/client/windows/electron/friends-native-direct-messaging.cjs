'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { maxFriendsDirectRoutes, captureFriendsReauthPredecessorFromTransaction, listFriendsConsentRefreshAnchorsFromTransaction, readFriendsConsentReceiptOriginFromTransaction, listFriendsDirectRoutes, noteFriendsDirectRouteFromTransaction, readFriendsDirectRouteFromTransaction,
  retireFriendsDirectRouteFromTransaction, siblingConsentBinding, trackFriendsConsentFromTransaction } = require('./friends-consent-revocations.cjs');
const { createNativeFriendsDirectInbox } = require('./friends-native-direct-inbox.cjs');
const { createLifecycleOriginSender } = require('./friends-lifecycle-origin-send.cjs');
const { createLifecycleReplySender } = require('./friends-lifecycle-reply-send.cjs');
const { createLifecycleChallengeSender } = require('./friends-lifecycle-challenge-send.cjs');
const { createLifecycleEvidenceSender } = require('./friends-lifecycle-evidence-send.cjs');
const { readLifecycleAuthorsFromTransaction, confirmLifecycleRosterArchiveFromTransaction } = require('./friends-lifecycle-freshness.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { createNativeFriendsDirectOutbox } = require('./friends-native-direct-outbox.cjs');
const { createNativeFriendsDirectFiles } = require('./friends-native-direct-files.cjs');
const { publishFriendsFilePreview } = require('./friends-file-preview-publication.cjs');
const { createNativeFriendsInteractiveOutbox } = require('./friends-native-interactive-outbox.cjs');
const { createNativeFriendsProfileOutbox } = require('./friends-native-profile-outbox.cjs');
const { createContactPresenceState } = require('./presence/dm-contact-presence-state.cjs');
const { createNativeFriendsRouteProposal } = require('./friends-native-route-proposal.cjs');
const { createFriendsRelayCandidates } = require('./friends-relay-candidates.cjs');
const { createFriendsRelayCandidateConsent } = require('./friends-relay-candidate-consent.cjs');
const { createFriendsRelayStandbyText } = require('./friends-relay-standby-text.cjs');
const { bindFriendsStandbyDelivery } = require('./friends-native-delivery-workers.cjs');
const { acquireFriendsRelayStandby } = require('./friends-relay-standby-scope.cjs');
const { createDMProfileReceiver } = require('./dm-profile-receive.cjs');
const { nativeInteractiveScope } = require('./friends-native-interactive-scope.cjs');
const { reconcileSiblingConsentIntentsFromTransaction, readPendingSiblingConsentIntentsFromTransaction } = require('./friends-accepted-consent.cjs');
const { matchesSiblingConsent, readSiblingJobs } = require('./friends-sibling-consent-intent-store.cjs');
const { createFriendsSiblingConsentRequestWorker } = require('./friends-sibling-consent-request.cjs');
const { createFriendsSiblingSignalClaim } = require('./friends-sibling-signal-claim.cjs');
const { saveSiblingBootstrap } = require('./friends-sibling-bootstrap-state.cjs');
const { publishSavedSiblingReceipt } = require('./friends-sibling-receipt-publication.cjs');
const { recoverSavedSiblingReceipt } = require('./friends-sibling-receipt-recovery.cjs');
const { discoverFriendsConsentRoster, recoverHistoricalFriendsConsentRefresh, refreshFriendsConsent } = require('./friends-consent-refresh-worker.cjs');

const { createFriendsAlternateDeviceRequests } = require('./friends-alternate-device-requests.cjs');
const { createLifecyclePeerClosureSender } = require('./friends-lifecycle-peer-closure-send.cjs');
const { createLifecyclePeerClosureReceiver } = require('./friends-lifecycle-peer-closure-receive.cjs');
const { processNativeReadReceiptRoute } = require('./friends-native-read-receipt-route.cjs');
const { readDMLocalSignalPublicKey } = require('./dm-signal-binding.cjs');
const { friendsFileGalleryCapability } = require('./friends-read-receipt-capability.cjs');

const rosterDiscoveryIntervalMs = 60_000;
const galleryPublicationBatch = 4;
const galleryPublicationRetryMs = 5_000;
const galleryPublicationLeadMs = 30_000;
const peerKey = (profileId, peerId) => profileId + '.' + peerId;
const entryKey = ({ localProfileId, peerProfileId, peerDeviceId }) => peerKey(localProfileId, peerProfileId) + '.' + peerDeviceId;
const noTextRecipients = Object.freeze({ status: 'unavailable', targets: Object.freeze([]) });
const isId = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const routeKey = ({ origin, relayId, generationId, tlsFingerprint }) =>
  createHash('sha256').update(JSON.stringify([origin, relayId, generationId, tlsFingerprint])).digest('hex');

function matchesTextAuthority({ grantId, grantRevision, localRosterHead, peerRosterHead }, roster) {
  return peerRosterHead === roster.rosterHead && grantId === roster.authority.grantId &&
    grantRevision === roster.authority.grantRevision && localRosterHead === roster.authority.localRosterHead;
}

function crossedContinuation(context) {
  return context.kind === undefined && typeof context.episodeId === 'string' && context.episodeId.length === 64 &&
    /^[a-f0-9]{64}$/.test(context.episodeId);
}

class SiblingIntentAuthorityLost extends Error {}

// A protected observation can stage text without a Relay connection. An
// online operation independently reauthorizes the exact offer and device pair.
function createNativeFriendsDirectMessaging({ api, devices, consent, textTTL, attachments, interactive, profileExchange, textMutations, sharedPins, sharedCommunity, ownSharedUnpins,
  routeDisclosure, probeRelayCandidate, standbyText, lifecycleControl,
  requireCompleteTextRoster = false, enablePendingText = false, enableSiblingBootstrap = false,
  enableTypingControl = false,
  enableReauthPredecessorCapture = false, enablePeerClosureControl = false,
  enableTemporaryPostAcceptCarrier = false,
  enableSiblingReceiptRecovery = false, enableReadReceipts = false, clock = Date.now,
  monotonicClock = () => performance.now() }) {
  const tick = () => Math.floor(monotonicClock());
  const entries = new Map();
  const preferred = new Map();
  const subscribers = new Set();
  const boundSignals = new WeakSet();
  const recovery = new WeakMap();
  const { contactPresence, ...profileOptions } = profileExchange ?? {};
  const contactActivitySubscribers = new Set();
  const profileOutbox = profileExchange && createNativeFriendsProfileOutbox({ api, devices, acquireRoute, clock,
    ...profileOptions, withRecipients: (input, work) => withTextRecipients({ ...input, reconcileMissing: false }, work) });
  const supportsContactPresence = permission => profileExchange.supportsPeer(permission) === true &&
    contactPresence.supportsPeer(permission) === true;
  const contactPresenceOutbox = contactPresence && createNativeFriendsProfileOutbox({ api, devices, acquireRoute, clock,
    ...contactPresence, maxPayloadBytes: profileExchange.maxPayloadBytes, contactPresence,
    supportsPeer: supportsContactPresence, withRecipients: (input, work) => withTextRecipients({ ...input, reconcileMissing: false }, work) });

  function noteContactActivity(profileId) {
    if (typeof profileId !== 'string' || !/^[a-f0-9]{64}$/u.test(profileId)) return;
    for (const subscription of contactActivitySubscribers) {
      if (subscription.profileId === profileId && !subscription.signal.aborted && subscription.requireCurrent()) {
        const state = recoveryState(subscription.signal);
        state.contactActivity = (state.contactActivity ?? 0) + 1;
        subscription.wake();
      }
    }
  }

  async function subscribeContactActivity(input) {
    const unsubscribe = await consent.subscribeChanges?.(input);
    if (input.signal.aborted || !input.requireCurrent()) {
      unsubscribe?.();
      return;
    }
    contactActivitySubscribers.add(input);
    function stop() {
      if (!contactActivitySubscribers.delete(input)) return;
      input.signal.removeEventListener('abort', stop);
      unsubscribe?.();
    }
    input.signal.addEventListener('abort', stop, { once: true });
    return stop;
  }
  const routeProposals = routeDisclosure && createNativeFriendsRouteProposal({ api, devices, acquireRoute, clock, policy: routeDisclosure });
  const lifecycleOrigins = createLifecycleOriginSender({ api, clock });
  const lifecycleReplies = createLifecycleReplySender({ clock });
  const lifecycleChallenges = lifecycleControl && createLifecycleChallengeSender({ api, clock });
  const lifecycleEvidence = createLifecycleEvidenceSender({ api, clock });
  const peerClosure = enablePeerClosureControl === true && lifecycleControl &&
    typeof consent.openClosureControlMailbox === 'function'
    ? createLifecyclePeerClosureSender({ api, consent, lifecycleControl, clock }) : null;
  const peerClosureInbox = peerClosure && createLifecyclePeerClosureReceiver({ api, consent, clock });

  async function publishLifecycleEvidence({ storage, profileId, peerId, episodeId, evidence, signal, requireCurrent }) {
    if (!storage?.transaction || typeof requireCurrent !== 'function' ||
        ![profileId, peerId, episodeId].every(value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value)))
      return { status: 'pending' };
    const live = () => !signal?.aborted && requireCurrent() === true;
    if (!live()) return { status: 'pending' };
    const routes = await listFriendsDirectRoutes({ storage, localProfileId: profileId, nowMs: clock() });
    const targets = routes.filter(item => item.active && item.direct?.context?.peerProfileId === peerId);
    if (!targets.length) return { status: 'pending' };
    let submitted = 0;
    for (const record of targets) {
      if (!live()) break;
      const { peerDeviceId, route } = record.direct.context;
      let lease;
      try {
        lease = await acquireRoute({ profileId, peerId, peerDeviceId, route,
          storage, signal, requireCurrent: live });
        if (lease?.routeBinding?.digest !== record.digest || !live()) continue;
        const result = await lifecycleEvidence.send({ storage, lease, episodeId, evidence,
          signal, requireCurrent: live });
        if (result.status === 'submitted') submitted++;
      } catch {
        // A missing author route leaves the evidence pending for an explicit retry.
      } finally { lease?.release?.(); }
    }
    return { status: submitted === targets.length ? 'submitted' : 'pending' };
  }

  async function requestLifecycleFreshness({ storage, profileId, peerId, signal, requireCurrent, ...operation }) {
    if (!lifecycleChallenges || typeof requireCurrent !== 'function' || !storage?.transaction ||
        ![profileId, peerId].every(value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value))) return { status: 'pending' };
    const live = () => !signal?.aborted && requireCurrent() === true;
    if (!live()) return { status: 'pending' };
    const freshness = lifecycleControl.forStorage(storage);
    const scope = { profileId, peerId, ...operation };
    const routes = await listFriendsDirectRoutes({ storage, localProfileId: profileId, nowMs: clock() });
    for (const record of routes.filter(item => item.active && item.direct?.context?.peerProfileId === peerId)) {
      if (!live()) break;
      const { peerDeviceId, route } = record.direct.context;
      let lease;
      try {
        lease = await acquireRoute({ profileId, peerId, peerDeviceId, route,
          storage, signal, requireCurrent: live });
        if (lease?.routeBinding?.digest !== record.digest || !lease.peerDevice?.rosterHead || !live()) continue;
        await lease.withCurrent(() => storage.transaction(async tx => {
          if (!live() || await lease.verifyPair(tx) !== true) return false;
          return confirmLifecycleRosterArchiveFromTransaction(tx,
            { scope, currentRosterHead: lease.peerDevice.rosterHead,
              requireCurrent: () => live() && lease.requireCurrent() === true });
        }));
      } catch {
        // A missing current roster head keeps the episode pending.
      } finally { lease?.release?.(); }
    }
    const challenge = freshness?.start({ ...scope, requireCurrent: live });
    if (!challenge) return { status: 'pending' };
    const selected = await storage.transaction(async tx => {
      const bound = await freshness.bindRoster(tx, challenge, { profileId, peerId, episodeId: scope.episodeId });
      const ledger = bound && await readLifecycleAuthorsFromTransaction(tx, scope);
      return bound && ledger ? { challenge: bound,
        authors: ledger.authors.filter(author => !author.retired).map(author => author.deviceId) } : null;
    });
    if (!selected || !live()) return { status: 'pending' };
    for (const authorId of selected.authors) {
      if (!live()) break;
      const record = routes.find(item => item.active && item.direct?.context?.peerProfileId === peerId &&
        item.direct.context.peerDeviceId === authorId);
      if (!record) continue;
      let lease;
      try {
        lease = await acquireRoute({ profileId, peerId, peerDeviceId: authorId,
          route: record.direct.context.route, storage, signal, requireCurrent: live });
        if (lease?.routeBinding?.digest === record.digest && live()) {
          await lifecycleChallenges.send({ storage, lease, freshness, challenge: selected.challenge,
            scope, signal, requireCurrent: live });
        }
      } catch {
        // Missing author delivery leaves the episode pending.
      } finally { lease?.release?.(); }
    }
    return { status: 'pending' };
  }
  const candidates = probeRelayCandidate && createFriendsRelayCandidates({ acquireCarrier: acquireRoute,
    probe: probeRelayCandidate, readSubmitted: routeProposals?.readSubmitted,
    supportsRendezvous: permission => routeDisclosure?.candidateConsent?.supportsPeer(permission) === true, clock });
  const candidateConsent = candidates && routeDisclosure?.candidateConsent && typeof consent.openCandidateMailbox === 'function'
    ? createFriendsRelayCandidateConsent({ acquireCandidate: candidates.acquireConsent, openMailbox: consent.openCandidateMailbox, clock,
      ...(typeof consent.acquireStandbyIdentity === 'function' && { acquireDurable: input =>
        acquireFriendsRelayStandby(input, { acquireIdentity: consent.acquireStandbyIdentity, clock }) }) })
    : null;
  const standby = candidateConsent && standbyText && createFriendsRelayStandbyText({ candidateConsent, api, devices, textTTL,
    supportsPeer: standbyText.supportsPeer, prepareCapability: standbyText.prepareCapability,
    ...(requireCompleteTextRoster && typeof consent.withTextRoster === 'function' &&
      { withSignedAudience: consent.withTextRoster }), clock });
  const requestSiblingConsent = requireCompleteTextRoster && typeof consent.withTextRoster === 'function'
    ? createFriendsSiblingConsentRequestWorker({ consent, clock, confirmTransport: consent.trackRevocations === true }) : null;
  const withSiblingBundle = enableSiblingBootstrap && requestSiblingConsent && consent.trackRevocations === true
    ? createFriendsSiblingSignalClaim({ api, consent, clock }) : null;

  function isCurrent(entry) {
    const now = clock();
    return !entry.leaseSignal.aborted && entry.requireCurrent() === true &&
      now >= entry.snapshot.observedAtMs && now < entry.snapshot.expiresAtMs && tick() < entry.expiresAtTick &&
      entries.get(entryKey(entry.snapshot.context)) === entry;
  }

  function forget(key, entry) {
    entries.delete(key);
    const { localProfileId, peerProfileId } = entry.snapshot.context;
    const scope = peerKey(localProfileId, peerProfileId);
    if (preferred.get(scope) === key) preferred.delete(scope);
  }

  function readExact(tx, record) {
    return readFriendsDirectRouteFromTransaction(tx, { localProfileId: record.localProfileId, digest: record.digest, nowMs: clock() })
      .then(current => current?.direct.binding === record.direct.binding ? current : null);
  }

  function openAuthority(record, storage, signal, requireCurrent, localOnly = false) {
    const { context, binding, authority: expectedAuthority } = record.direct;
    const expiresAtMs = record.active?.expiresAtMs ?? record.routeExpiresAtMs;
    return consent.authorize({ operation: 'lookup', context: { ...context, expiresAtMs }, binding, storage,
      signal, requireCurrent, expectedAuthority, localOnly,
      ...(!localOnly && (attachments?.relayGalleryCapability === true || attachments?.previewQualification) && { fileGalleryCapability: true }) });
  }

  async function lookupRoute(record, authority, storage, signal, requireCurrent) {
    const { localProfileId, digest, direct: { binding } } = record;
    let retired = false;
    const supportsTTL = authority.mailbox.supportsDirectConsentTTL === true;
    // Legacy lookup still permits retry of exact persisted packets. It does
    // not authorize preparation of a new packet with an unknown retention TTL.
    const reply = await (supportsTTL ? authority.mailbox.lookupDirectConsentV2 : authority.mailbox.lookupDirectConsent).call(
      authority.mailbox, { digest }, { signal,
      withSend: start => authority.withCurrent(() => storage.transaction(async tx => {
        if (!requireCurrent() || !await readExact(tx, record) || !requireCurrent()) return;
        start();
      })) });
    const result = await authority.withCurrent(() => storage.transaction(async tx => {
      if (!requireCurrent() || !await readExact(tx, record)) return null;
      if (!reply.active) {
        retired = await retireFriendsDirectRouteFromTransaction(tx, {
          localProfileId, digest, binding, nowMs: clock(),
        });
        return null;
      }
      const { sendRevision, receiveRevision, expiresAtMs } = reply;
      if (record.active && (sendRevision !== record.active.sendRevision || receiveRevision !== record.active.receiveRevision)) return null;
      const observedAtMs = clock();
      const messageDeadlineMs = supportsTTL
        ? Math.min(expiresAtMs, reply.observedAtMs + reply.maxMessageTTLms - 1000) : undefined;
      const attachmentDeadlineMs = supportsTTL && reply.maxAttachmentTTLms > 0
        ? Math.min(expiresAtMs, reply.observedAtMs + reply.maxAttachmentTTLms - 1000) : 0;
      const saved = await noteFriendsDirectRouteFromTransaction(tx, {
        localProfileId, digest, binding, sendRevision, receiveRevision, expiresAtMs, observedAtMs,
        ...(supportsTTL && { messageDeadlineMs, attachmentDeadlineMs }),
      });
      return saved ? readExact(tx, record) : null;
    }));
    if (retired) {
      const key = entryKey(record.direct.context);
      const entry = entries.get(key);
      if (entry?.record.digest === digest) forget(key, entry);
      for (const subscriber of subscribers) refresh(subscriber);
    }
    return result;
  }

  async function acquireRoute({ profileId, peerId, peerDeviceId, route, signal, requireCurrent = () => true,
    isolatedInbox = false, localOnly = false }) {
    signal.throwIfAborted();
    // Addressless compatibility callers keep a single preferred offer.
    // Removing it cannot implicitly move a pending action to a sibling.
    const key = peerDeviceId === undefined ? preferred.get(peerKey(profileId, peerId))
      : entryKey({ localProfileId: profileId, peerProfileId: peerId, peerDeviceId });
    const entry = entries.get(key);
    if (!entry) return null;
    const { snapshot, storage, leaseSignal, record } = entry;
    const { context, binding } = snapshot;
    const live = () => !signal.aborted && requireCurrent() === true && isCurrent(entry);
    if (!live() || (peerDeviceId !== undefined && peerDeviceId !== context.peerDeviceId) ||
        (route !== undefined && routeKey(route) !== routeKey(context.route))) return null;
    const authority = await openAuthority(record, storage, isolatedInbox ? signal : leaseSignal, live, localOnly);
    if (!authority) return null;

    let transferred = false;
    try {
      if (authority.binding !== binding || !live() || !authority.requireCurrent()) return null;
      const observed = localOnly ? await authority.withCurrent(() => storage.transaction(tx => readExact(tx, record)))
        : await lookupRoute(record, authority, storage, signal, live);
      if (!observed?.active || !live() || !authority.requireCurrent()) return null;
      const { sendRevision, receiveRevision } = observed.active;
      const routeBinding = Object.freeze({ digest: record.digest, sendRevision, receiveRevision });
      const expiresAtMs = Math.min(snapshot.expiresAtMs, observed.active.expiresAtMs, authority.expiresAtMs);
      const messageDeadlineMs = observed.active.messageDeadlineMs;
      const attachmentDeadlineMs = observed.active.attachmentDeadlineMs;
      const current = () => live() && clock() < expiresAtMs && authority.requireCurrent() === true;
      transferred = true;
      return { context, mailbox: authority.mailbox, transferOptions: authority.transferOptions,
        pin: record.direct.pin, bootstrapRole: record.refreshOf ? undefined : record.direct.bootstrapRole, routeBinding, expiresAtMs, requireCurrent: current,
        messageDeadlineMs, attachmentDeadlineMs,
        ...(crossedContinuation(context) && { continueExistingSession: true }),
        localRosterHead: authority.authority?.localRosterHead,
        peerDevice: authority.peerDevice, peerDeviceCount: authority.peerDeviceCount, verifyPair: authority.verifyPair,
        issueReadReceiptCapability: authority.issueReadReceiptCapability,
        issueFileGalleryCapability: authority.issueFileGalleryCapability,
        ...((attachments?.relayGalleryCapability === true || attachments?.previewQualification) && {
          issueSignalIdentityProof: authority.issueSignalIdentityProof,
        }),
        ...(attachments?.previewQualification && { localPreviewDevice: authority.localPreviewDevice,
          issueFilePreviewCapability: authority.issueFilePreviewCapability }),
        withCurrent: work => authority.withCurrent(async () => {
          if (!current()) return null;
          const stored = await storage.transaction(tx => readExact(tx, record));
          if (stored?.active?.sendRevision !== sendRevision || stored.active.receiveRevision !== receiveRevision ||
              clock() >= stored.active.expiresAtMs || !current()) return null;
          return work();
        }) };
    } finally {
      if (isolatedInbox && !transferred) authority.mailbox?.close();
    }
  }

  function eligible(subscriber, entry) {
    const { localProfileId, localDeviceId } = entry.snapshot.context;
    return subscriber.profileId === localProfileId && subscriber.deviceId === localDeviceId && isCurrent(entry);
  }

  function refresh(subscriber) {
    if (subscriber.signal.aborted) return;
    const groups = new Map();
    for (const entry of entries.values()) {
      if (!eligible(subscriber, entry)) continue;
      const route = entry.snapshot.context.route;
      const key = routeKey(route);
      const existing = groups.get(key);
      groups.set(key, { relayId: route.relayId, generationId: route.generationId,
        expiresAtMs: Math.max(existing?.expiresAtMs ?? 0, entry.expiresAtTick) });
      if (groups.size > maxFriendsDirectRoutes) {
        subscriber.routes.clear();
        subscriber.replaceRoutes([]);
        return;
      }
    }
    const routes = new Map();
    // Keep eligible Relays in one bounded worker queue so a slow early route
    // cannot cause a late route to be dropped on every polling cycle.
    for (const [id, scope] of groups) {
      const open = subscriber.routes.get(id)?.open ?? (async signal => {
        for (const entry of entries.values()) {
          if (!eligible(subscriber, entry) || routeKey(entry.snapshot.context.route) !== id) continue;
          const { localProfileId, peerProfileId, peerDeviceId, route } = entry.snapshot.context;
          try {
            const lease = await acquireRoute({ profileId: localProfileId, peerId: peerProfileId, peerDeviceId, route,
              signal, requireCurrent: () => !subscriber.signal.aborted, isolatedInbox: true });
            if (lease?.requireCurrent()) return lease.mailbox;
            lease?.mailbox.close();
          } catch {
            signal.throwIfAborted();
            // Another verified peer can share the mailbox on this Relay.
          }
        }
        throw new Error('Friends inbox route unavailable');
      });
      routes.set(id, { id, ...scope, open });
    }
    subscriber.routes = routes;
    subscriber.replaceRoutes([...routes.values()]);
  }

  function subscribeRoutes({ profileId, deviceId, signal, replaceRoutes }) {
    const subscriber = { profileId, deviceId, signal, replaceRoutes, routes: new Map() };
    function unsubscribe() {
      subscribers.delete(subscriber);
      signal.removeEventListener('abort', unsubscribe);
    }
    if (signal.aborted) return unsubscribe;
    subscribers.add(subscriber);
    signal.addEventListener('abort', unsubscribe, { once: true });
    refresh(subscriber);
    return unsubscribe;
  }

  function install(record, { storage, leaseSignal, requireCurrent }) {
    const now = clock();
    if (!record?.active || !leaseSignal || leaseSignal.aborted || requireCurrent() !== true || !storage ||
        now < record.active.observedAtMs || now >= record.active.expiresAtMs) return;
    const snapshot = { status: 'active-snapshot', context: record.direct.context, binding: record.direct.binding,
      digest: record.digest, ...record.active };
    const key = entryKey(snapshot.context);
    preferred.set(peerKey(snapshot.context.localProfileId, snapshot.context.peerProfileId), key);
    const previous = entries.get(key);
    if (previous?.leaseSignal === leaseSignal && isCurrent(previous) &&
        previous.snapshot.digest === snapshot.digest && previous.snapshot.binding === snapshot.binding &&
        previous.snapshot.sendRevision === snapshot.sendRevision && previous.snapshot.receiveRevision === snapshot.receiveRevision &&
        previous.snapshot.expiresAtMs === snapshot.expiresAtMs) return previous.snapshot;
    if (!boundSignals.has(leaseSignal)) {
      boundSignals.add(leaseSignal);
      leaseSignal.addEventListener('abort', () => {
        for (const [key, entry] of entries) if (entry.leaseSignal === leaseSignal) forget(key, entry);
        for (const subscriber of subscribers) refresh(subscriber);
      }, { once: true });
    }
    entries.delete(key);
    entries.set(key, { snapshot, record, storage, leaseSignal, requireCurrent, expiresAtTick: tick() + snapshot.expiresAtMs - now });
    for (const subscriber of subscribers) refresh(subscriber);
    return snapshot;
  }

  function matchingTextEntries(roster, profileId, peerId) {
    const eligible = new Set(roster.deviceIds);
    const candidates = [...entries.values()].filter(entry => {
      const { context } = entry.snapshot;
      return context.localProfileId === profileId && context.peerProfileId === peerId &&
        context.localDeviceId === roster.localDeviceId && context.pairRevision === roster.pairRevision &&
        context.friendSinceMs === roster.friendSinceMs && context.selectionRevision === roster.selectionRevision &&
        routeKey(context.route) === routeKey(roster.route) && eligible.has(context.peerDeviceId) &&
        matchesTextAuthority(entry.record.direct.authority, roster) && isCurrent(entry);
    });
    const byId = new Map(candidates.map(entry => [entry.snapshot.context.peerDeviceId, entry]));
    return roster.deviceIds.map(deviceId => byId.get(deviceId)).filter(Boolean);
  }

  function candidateEntryMatches(entry, { profileId, peerId }) {
    const { localProfileId, peerProfileId } = entry.snapshot.context;
    return localProfileId === profileId && peerProfileId === peerId && isCurrent(entry);
  }

  async function candidateStatus(observed, request) {
    if (!candidateConsent || observed?.candidateConsent !== true) return observed;
    const { candidate, proof } = observed;
    const { route, revision } = candidate;
    const scope = { ...request, route, revision, expected: { route, revision, proof } };
    let status = await candidateConsent.read(scope);
    if (status.status === 'awaiting-peer-confirmation' || status.status === 'confirmed-standby') {
      status = await candidateConsent.advance(scope);
    }
    if (status.status === 'unavailable') return { candidate: { ...candidate, status: 'pending-compatibility' }, proof };
    return { ...observed, candidate: { ...status, ...(status.status === 'ready-to-confirm' && { canConfirm: true }) } };
  }

  async function prepareCandidateApproval(input) {
    const matches = [];
    for (const entry of entries.values()) {
      if (!candidateEntryMatches(entry, input) || entry.snapshot.context.localDeviceId !== input.deviceId ||
          entry.snapshot.context.peerDeviceId !== input.peerDeviceId) continue;
      const { peerDeviceId } = entry.snapshot.context;
      const scope = { ...input, peerDeviceId };
      const candidate = await candidates.acquireConsent(scope);
      if (!candidate) continue;
      const { signature: proof, route, revision } = candidate.proof;
      const expected = { proof, route, revision };
      const status = await candidateConsent.read({ ...scope, expected });
      if (status.status === 'ready-to-confirm') matches.push({ ...expected, peerDeviceId });
    }
    return matches.length === 1 ? matches[0] : null;
  }

  async function listRelayCandidates(input) {
    const active = [...entries.values()].filter(entry => candidateEntryMatches(entry, input))
      .sort((left, right) => left.snapshot.context.peerDeviceId.localeCompare(right.snapshot.context.peerDeviceId));
    const knownRoutes = new Set();
    const results = [];
    for (const entry of active) {
      if (input.signal.aborted || input.requireCurrent() !== true) return [];
      const { localDeviceId: deviceId, peerDeviceId } = entry.snapshot.context;
      const request = { ...input, deviceId, peerDeviceId };
      const observed = await candidates.automatic(request) ?? await candidates.readBound(request);
      if (!observed) continue;
      const key = routeKey(observed.candidate.route);
      if (knownRoutes.has(key)) continue;
      knownRoutes.add(key);
      results.push({ deviceId, peerDeviceId, ...await candidateStatus(observed, request) });
    }
    return results;
  }

  async function resolveTextRecipients({ storage, profileId, peerId, signal, requireCurrent }) {
    const live = () => !signal?.aborted && requireCurrent() === true;
    const roster = await consent.resolveTextRoster({ storage, profileId, peerId, signal, requireCurrent: live });
    if (!roster?.authority || !live()) return noTextRecipients;
    const candidates = matchingTextEntries(roster, profileId, peerId);
    const targets = await storage.transaction(async tx => {
      const current = [];
      for (const entry of candidates) {
        const record = await readExact(tx, entry.record);
        if (record?.active && isCurrent(entry)) current.push(Object.freeze({
          peerDeviceId: record.peerDeviceId, digest: record.digest,
        }));
      }
      return current;
    });
    if (!targets.length || !live() || clock() >= roster.expiresAtMs) return noTextRecipients;
    return Object.freeze({ status: targets.length === roster.deviceIds.length ? 'ready' : 'partial',
      targets: Object.freeze(targets), rosterHead: roster.rosterHead });
  }

  async function preflightTextRecipients({ storage, profileId, peerId, expectedPairRevision,
    friendSinceMs, signal, requireCurrent }) {
    // A successful lookup can refresh an active snapshot while this read-only
    // preflight is walking the cohort. Re-observe the entire set once if that
    // exact entry was replaced. No Signal state or outgoing intent is touched.
    for (let pass = 0; pass < 2; pass++) {
      const candidates = [...entries.values()].filter(entry => {
        const context = entry.snapshot.context;
        return context.localProfileId === profileId && context.peerProfileId === peerId &&
          context.pairRevision === expectedPairRevision && context.friendSinceMs === friendSinceMs && isCurrent(entry);
      });
      if (!candidates.length) return false;
      let replaced = false;
      for (const entry of candidates) {
        let lease;
        try {
          lease = await acquireRoute({ profileId, peerId, peerDeviceId: entry.snapshot.context.peerDeviceId,
            storage, signal, requireCurrent, localOnly: false });
          if (!lease && pass === 0 && entries.get(entryKey(entry.snapshot.context)) !== entry) {
            replaced = true;
            break;
          }
          if (lease && !lease.messageDeadlineMs) return 'ttl-unsupported';
          if (!lease?.messageDeadlineMs || lease.messageDeadlineMs <= clock()) return false;
        } catch {
          return false;
        } finally {
          await lease?.release?.();
        }
      }
      if (!replaced) return true;
    }
    return false;
  }

  // The caller owns the one protected writer. All exact consent observations
  // and the relationship must be checked again in that same transaction.
  async function withTextRecipients(input, work) {
    return consent.withTextRoster(input, async roster => {
      if (input.acceptRoster && !input.acceptRoster(roster)) return null;
      const candidates = matchingTextEntries(roster, input.profileId, input.peerId);
      if (!candidates.length || candidates.length !== roster.deviceIds.length) {
        if (roster.deviceIds.length > 1 && input.reconcileMissing !== false) {
          // A strict send can discover missing exact device consent. Record
          // only the pending work, with no encryption or delivery handoff.
          try {
            await input.storage.transaction(tx => reconcileSiblingConsentIntentsFromTransaction(tx, {
              localProfileId: input.profileId, peerProfileId: input.peerId, roster, nowMs: clock(),
            }), () => {
              if (!roster.requireCurrent()) throw new SiblingIntentAuthorityLost();
            });
          } catch (error) {
            if (!(error instanceof SiblingIntentAuthorityLost)) throw error;
          }
        }
        return null;
      }
      const activeRecords = await input.storage.transaction(async tx => Promise.all(candidates.map(entry => readExact(tx, entry.record))));
      if (activeRecords.some(record => !record?.active || (input.requireMessageTTL &&
          (!record.active.messageDeadlineMs || record.active.messageDeadlineMs <= clock())))) return null;
      const targets = Object.freeze(candidates.map(({ snapshot, record }, index) => Object.freeze({
        peerDeviceId: snapshot.context.peerDeviceId, pin: record.direct.pin,
        ...(crossedContinuation(snapshot.context) && snapshot.context.direction === 'incoming' && { continueExistingSession: true }),
        ...(record.direct.bootstrapRole && !record.refreshOf && { bootstrapRole: record.direct.bootstrapRole }),
        ...(record.refreshOf && record.direct.bootstrapRole === 'initiator' && { bootstrapOriginDigest: record.receiptOriginDigest }),
        routeBinding: Object.freeze({ digest: record.digest,
          sendRevision: snapshot.sendRevision, receiveRevision: snapshot.receiveRevision }),
        expiresAtMs: Math.min(snapshot.expiresAtMs, roster.expiresAtMs,
          input.requireMessageTTL ? activeRecords[index].active.messageDeadlineMs : Infinity),
      })));
      let open = true;
      const requireCurrent = () => open && roster.requireCurrent() && candidates.every(isCurrent);
      if (!requireCurrent()) return null;
      try {
        return await work(Object.freeze({ localDeviceId: roster.localDeviceId, rosterHead: roster.rosterHead, route: roster.route,
          localRosterHead: roster.authority.localRosterHead,
          selectionRevision: roster.selectionRevision, friendSinceMs: roster.friendSinceMs,
          pairRevision: roster.pairRevision, targets, requireCurrent,
          verifyContactPresencePublisher: roster.verifyContactPresencePublisher,
          async verifyTargets(tx) {
            if (!requireCurrent() || !await roster.verifyPair(tx)) return false;
            for (const [index, entry] of candidates.entries()) {
              const target = targets[index];
              const record = await readExact(tx, entry.record);
              if (!record?.active || record.active.sendRevision !== target.routeBinding.sendRevision ||
                  record.active.receiveRevision !== target.routeBinding.receiveRevision ||
                  record.active.expiresAtMs < target.expiresAtMs ||
                  (input.requireMessageTTL && record.active.messageDeadlineMs < target.expiresAtMs) ||
                  record.direct.pin !== target.pin ||
                  !matchesTextAuthority(record.direct.authority, roster) || !requireCurrent()) return false;
            }
            return requireCurrent();
          },
        }));
      } finally {
        open = false;
      }
    });
  }

  function recoveryState(leaseSignal) {
    let state = recovery.get(leaseSignal);
    if (!state) {
      state = { verified: new Set(), after: null, siblingJobAfter: new Map(), receiptsSettled: new Set(), receiptAfter: null,
        readRoutes: new Map(), readPublications: new Map(), readAfter: null };
      recovery.set(leaseSignal, state);
    }
    return state;
  }

  async function readDirectRouteSnapshot({ storage, profileId, leaseSignal, requireCurrent }) {
    // Keep entries installed while this read was in flight. They came from a
    // separate authorized read that may have seen a later durable revision.
    const previous = [...entries].filter(([, entry]) => entry.storage === storage && entry.leaseSignal === leaseSignal &&
      entry.snapshot.context.localProfileId === profileId);
    const records = await listFriendsDirectRoutes({ storage, localProfileId: profileId, nowMs: clock() });
    if (leaseSignal.aborted || requireCurrent() !== true) return [];
    const active = new Set(records.filter(record => record.active).map(record => record.digest));
    let retired = false;
    for (const [key, entry] of previous) {
      if (entries.get(key) !== entry || active.has(entry.record.digest)) continue;
      forget(key, entry);
      retired = true;
    }
    if (retired) for (const subscriber of subscribers) refresh(subscriber);
    return records;
  }

  async function onActiveSnapshot({ snapshot, storage, leaseSignal, requireCurrent }) {
    if (!snapshot?.digest || !leaseSignal || leaseSignal.aborted || !requireCurrent()) return;
    const { localProfileId } = snapshot.context;
    const records = await readDirectRouteSnapshot({ storage, profileId: localProfileId, leaseSignal, requireCurrent });
    const record = records.find(candidate => candidate.digest === snapshot.digest);
    if (record?.direct.binding !== snapshot.binding) return;
    const previous = entries.get(entryKey(record.direct.context))?.snapshot;
    const installed = install(record, { storage, leaseSignal, requireCurrent });
    recoveryState(leaseSignal).verified.add(record.digest);
    return installed !== undefined && installed !== previous;
  }

  async function promoteSiblingInitiator(input) {
    return withSiblingBundle(input, async (tx, verified) => {
      const { scope, digest, peerDeviceId, sendRevision, receiveRevision, routeExpiresAtMs, activeExpiresAtMs } = verified;
      const context = Object.freeze({ kind: 'sibling', localProfileId: input.profileId, localDeviceId: scope.localDeviceId,
        peerProfileId: input.peerId, peerDeviceId, requestId: input.operationId, pairRevision: scope.pairRevision,
        friendSinceMs: scope.friendSinceMs, expiresAtMs: activeExpiresAtMs, route: scope.route, selectionRevision: scope.selectionRevision });
      const bootstrapRole = 'initiator';
      const binding = siblingConsentBinding(context, bootstrapRole);
      const pin = Buffer.from(verified.publicKey.serialize()).toString('base64url');
      const observedAtMs = clock();
      if (!await trackFriendsConsentFromTransaction(tx, { localProfileId: input.profileId, job: context, digest, routeExpiresAtMs,
        nowMs: observedAtMs, direct: { context, binding, pin, authority: scope.authority, bootstrapRole } }) ||
        !await saveSiblingBootstrap(tx, input.profileId, verified) ||
        !await noteFriendsDirectRouteFromTransaction(tx, { localProfileId: input.profileId, digest, binding,
          sendRevision, receiveRevision, expiresAtMs: activeExpiresAtMs, observedAtMs })) throw new SiblingIntentAuthorityLost();
      if (enableReauthPredecessorCapture === true) await captureFriendsReauthPredecessorFromTransaction(tx,
        { localProfileId: input.profileId, digest, nowMs: observedAtMs,
          pairStore: new FriendsPairStore({ storage: input.storage, localProfileId: input.profileId }) });
      return { status: 'active-snapshot', context, binding, digest, sendRevision, receiveRevision, observedAtMs, expiresAtMs: activeExpiresAtMs };
    });
  }

  async function refreshSiblingRequests(input, state, records, leaseCurrent) {
    const { storage, profileId, requireCurrent } = input;
    const nowMs = clock();
    const pending = await storage.transaction(async tx => {
      const jobsByAnchor = new Map();
      const peers = new Set();
      for (const record of records) {
        if (!record.active || peers.has(record.peerProfileId)) continue;
        const context = record.direct.context;
        const key = peerKey(context.localDeviceId, context.peerProfileId);
        if (!jobsByAnchor.has(key)) jobsByAnchor.set(key, await readSiblingJobs(tx, context));
        const jobs = jobsByAnchor.get(key);
        if (jobs && jobs.createdAtMs <= nowMs && jobs.expiresAtMs > nowMs && matchesSiblingConsent(jobs.scope, record)) {
          peers.add(record.peerProfileId);
        }
      }
      return peers;
    });
    if (!requireCurrent()) return false;
    for (const peerId of state.siblingJobAfter.keys()) {
      if (!pending.has(peerId)) state.siblingJobAfter.delete(peerId);
    }
    const peers = [...pending];
    const start = peers.indexOf(state.siblingAfter) + 1;
    const ordered = peers.slice(start).concat(peers.slice(0, start));
    let retry = peers.length > 4;
    for (const peerId of ordered.slice(0, 4)) {
      if (!requireCurrent()) break;
      state.siblingAfter = peerId;
      const scope = { ...input, peerId };
      try {
        const jobs = await consent.withTextRoster(scope, roster => storage.transaction(tx =>
          readPendingSiblingConsentIntentsFromTransaction(tx, {
            localProfileId: profileId, peerProfileId: peerId, roster, nowMs: clock(),
          })));
        // Release the roster lease before the worker reopens the exact authority.
        if (!jobs?.length || !requireCurrent()) continue;
        const next = (jobs.findIndex(job => job.operationId === state.siblingJobAfter.get(peerId)) + 1) % jobs.length;
        const { operationId } = jobs[next];
        state.siblingJobAfter.set(peerId, operationId);
        const request = { ...scope, operationId };
        let result = await requestSiblingConsent(request);
        if (withSiblingBundle && result.status === 'transport-active') {
          result = await promoteSiblingInitiator(request);
          if (result.status === 'active-snapshot') {
            await onActiveSnapshot({ snapshot: result, storage, leaseSignal: input.leaseSignal, requireCurrent: leaseCurrent });
          }
        }
        retry ||= jobs.length > 1 || ['pending', 'retry', 'awaiting-peer', 'waiting-for-prekeys'].includes(result.status);
      } catch {
        if (requireCurrent()) retry = true;
      }
    }
    return retry && requireCurrent();
  }

  async function refreshSamePairs(input, state, live) {
    const { storage, profileId, leaseSignal, requireCurrent } = input;
    const snapshots = [];
    if (typeof consent.authorizeRefresh !== 'function' || !live()) return { snapshots, retry: false };
    const anchors = await storage.transaction(tx => listFriendsConsentRefreshAnchorsFromTransaction(tx, {
      localProfileId: profileId, nowMs: clock(),
    }));
    const revision = consent.refreshRevision?.(profileId);
    if (state.refreshRevision !== revision || !state.refreshVisited) {
      state.refreshRevision = revision;
      state.refreshVisited = new Set();
    }
    const probes = state.rosterDiscoveryAt ??= new Map();
    const anchorDigests = new Set(anchors.map(record => record.digest));
    for (const digest of probes.keys()) {
      if (!anchorDigests.has(digest)) probes.delete(digest);
    }
    const discover = typeof consent.authorizeRosterDiscovery === 'function';
    const remaining = anchors.filter(record => !state.refreshVisited.has(record.digest));
    let retry = remaining.length > 4;
    for (const record of remaining.slice(0, 4)) {
      if (!live()) break;
      state.refreshVisited.add(record.digest);
      try {
        const attempt = { ...input, record, consent, clock, requireCurrent: live };
        if (await recoverHistoricalFriendsConsentRefresh(attempt)) {
          retry = true;
          state.verified.delete(record.digest);
          probes.delete(record.digest);
          const key = entryKey(record.direct.context);
          const entry = entries.get(key);
          if (entry?.record.digest === record.digest) {
            forget(key, entry);
            for (const subscriber of subscribers) refresh(subscriber);
          }
          continue;
        }
        const at = clock();
        if (discover && (probes.get(record.digest) ?? 0) <= at) {
          probes.set(record.digest, at + rosterDiscoveryIntervalMs);
          try { await discoverFriendsConsentRoster(attempt); } catch { /* A failed read cannot block a locally verified refresh. */ }
        }
        const result = await refreshFriendsConsent(attempt);
        retry ||= result?.retry === true;
        const snapshot = install(result?.record, { storage, leaseSignal, requireCurrent });
        if (snapshot) {
          state.verified.delete(record.digest);
          state.verified.add(snapshot.digest);
          snapshots.push(snapshot);
        }
      } catch {
        if (live()) retry = true;
      }
    }
    if (remaining.length <= 4) state.refreshVisited.clear();
    const nextRosterCheckAtMs = discover && probes.size ? Math.min(...probes.values()) : undefined;
    return { snapshots, retry, nextRosterCheckAtMs };
  }

  async function refreshSiblingReceipts({ storage, leaseSignal, signal, requireCurrent }, state, records) {
    const active = records.filter(record => record.active && record.direct.bootstrapRole &&
      (!record.refreshOf || record.direct.bootstrapRole === 'initiator'));
    const activeDigests = new Set(active.map(record => record.digest));
    for (const digest of state.receiptsSettled) {
      if (!activeDigests.has(digest)) state.receiptsSettled.delete(digest);
    }
    const pending = active.filter(record => !state.receiptsSettled.has(record.digest));
    const start = pending.findIndex(record => record.digest === state.receiptAfter) + 1;
    const ordered = pending.slice(start).concat(pending.slice(0, start));
    let recovered = 0;
    let retry = pending.length > 4;
    for (const record of ordered.slice(0, 4)) {
      if (!requireCurrent()) break;
      state.receiptAfter = record.digest;
      try {
        const authority = await openAuthority(record, storage, leaseSignal, requireCurrent);
        if (!authority || !requireCurrent()) {
          retry = true;
          continue;
        }
        if (!authority.mailbox?.supportsConsentReceiptRecovery) continue;
        const input = { record, authority, storage, signal, clock, requireCurrent };
        if (record.direct.bootstrapRole === 'receiver') {
          if (await publishSavedSiblingReceipt(input)) state.receiptsSettled.add(record.digest);
          else retry = true;
        } else {
          const originalRecord = record.refreshOf
            ? await storage.transaction(tx => readFriendsConsentReceiptOriginFromTransaction(tx, {
              localProfileId: record.localProfileId, digest: record.digest, nowMs: clock(),
            })) : undefined;
          if (record.refreshOf && !originalRecord) continue;
          const outcome = await recoverSavedSiblingReceipt({ ...input, api, originalRecord });
          if (outcome === 'confirmed' || outcome === 'recovered') state.receiptsSettled.add(record.digest);
          else retry = true;
          if (outcome === 'recovered') recovered++;
        }
      } catch {
        if (requireCurrent()) retry = true;
      }
    }
    return { recovered, retry };
  }

  async function refreshActiveRoutes({ storage, profileId, leaseSignal, signal, requireCurrent }) {
    const live = () => !signal.aborted && !leaseSignal.aborted && requireCurrent() === true;
    const state = recoveryState(leaseSignal);
    const refresh = await refreshSamePairs({ storage, profileId, leaseSignal, signal, requireCurrent }, state, live);
    const records = await readDirectRouteSnapshot({ storage, profileId, leaseSignal, requireCurrent: live });
    for (const record of records) install(record, { storage, leaseSignal, requireCurrent });
    const remaining = records.filter(record => !state.verified.has(record.digest));
    const after = remaining.findIndex(record => record.digest === state.after);
    const ordered = after < 0 ? remaining : remaining.slice(after + 1).concat(remaining.slice(0, after + 1));
    const activeSnapshots = refresh.snapshots;
    const checkedFileRoutes = new Map();
    for (const record of ordered.slice(0, 4)) {
      if (!live()) break;
      state.after = record.digest;
      try {
        const authority = await openAuthority(record, storage, leaseSignal, live);
        if (!authority || !live() || !authority.requireCurrent()) continue;
        const observed = await lookupRoute(record, authority, storage, signal, live);
        const snapshot = install(observed, { storage, leaseSignal, requireCurrent });
        if (!snapshot) continue;
        state.verified.add(record.digest);
        activeSnapshots.push(snapshot);
        if ((attachments?.relayGalleryCapability === true || attachments?.previewQualification) && !record.active) {
          checkedFileRoutes.set(record.digest, observed);
        }
      } catch {
        // A temporarily unavailable Relay leaves the last bounded observation available for local staging.
      }
    }
    let retrySibling = false;
    if (requestSiblingConsent && live()) {
      try {
        retrySibling = await refreshSiblingRequests({ storage, profileId, signal, leaseSignal, requireCurrent: live },
          state, records, requireCurrent);
      } catch {
        // A failed sibling scan must not interrupt ordinary friendship consent.
        retrySibling = live();
      }
    }
    const receiptRoutes = enableSiblingReceiptRecovery && live() && (requestSiblingConsent || refresh.snapshots.length > 0)
      ? await listFriendsDirectRoutes({ storage, localProfileId: profileId, nowMs: clock() }) : records;
    const receipts = enableSiblingReceiptRecovery && live()
      ? await refreshSiblingReceipts({ storage, leaseSignal, signal, requireCurrent: live }, state, receiptRoutes) : null;
    const readCheck = enableReadReceipts && live() ? await pumpReadReceiptRoutes({ storage, records: receiptRoutes, state, signal, live }) : undefined;
    const fileRoutes = receiptRoutes.map(record => record.active ? record : checkedFileRoutes.get(record.digest) ?? record);
    const galleryCheck = attachments?.relayGalleryCapability === true && live()
      ? await pumpGalleryPublications({ storage, records: fileRoutes, state, signal, live }) : undefined;
    const previewCheck = attachments?.previewQualification && live()
      ? await pumpPreviewPublications({ storage, records: fileRoutes, state, signal, live }) : undefined;
    const proposalCheck = typeof routeDisclosure?.publishCapability === 'function' && live()
      ? await pumpProposalCapabilities({ storage, records: await listFriendsDirectRoutes({ storage, localProfileId: profileId, nowMs: clock() }),
        state, signal, live }) : undefined;
    const originCheck = live() ? await pumpLifecycleOrigins({ storage, records: receiptRoutes, state, signal, live }) : undefined;
    const replyCheck = lifecycleControl && live()
      ? await pumpLifecycleReplies({ storage, records: receiptRoutes, signal, live }) : undefined;
    const profilePage = profileOutbox && live()
      ? await profileOutbox.processPage({ storage, profileId, signal, requireCurrent: live, after: state.profileAfter ?? null })
        .catch(() => ({ retry: true, nextAfter: null }))
      : null;
    if (profilePage) state.profileAfter = profilePage.nextAfter;
    const presenceCheck = contactPresenceOutbox && live()
      ? await stageContactPresence({ storage, profileId, signal, live, state, records }) : undefined;
    const urgentPresence = presenceCheck?.urgentPeers?.length ? presenceCheck.urgentPeers : null;
    const presencePage = contactPresenceOutbox && live() && (urgentPresence || presenceCheck?.processPending !== false)
      ? await contactPresenceOutbox.processPage({ storage, profileId, signal, requireCurrent: live,
        ...(urgentPresence ? { onlyPeers: urgentPresence } : { after: state.contactPresenceAfter ?? null }) })
        .catch(() => ({ retry: true, nextAfter: null }))
      : null;
    if (presencePage && !urgentPresence) state.contactPresenceAfter = presencePage.nextAfter;
    const checkpoints = [refresh.nextRosterCheckAtMs, readCheck, galleryCheck, previewCheck, proposalCheck, originCheck, replyCheck, presenceCheck?.nextCheck]
      .filter(Number.isSafeInteger);
    return { activeSnapshots, nextRosterCheckAtMs: checkpoints.length ? Math.min(...checkpoints) : undefined,
      ...(receipts?.recovered && { receiptsRecovered: receipts.recovered }),
      retry: refresh.retry || retrySibling || receipts?.retry === true ||
        Boolean(profilePage && (profilePage.retry || profilePage.nextAfter)) ||
        Boolean(presencePage && (presencePage.retry || state.contactPresenceAfter)) || remaining.some(record => !state.verified.has(record.digest)) };
  }

  async function stageContactPresence({ storage, profileId, signal, live, state, records }) {
    const at = clock();
    if (!Number.isSafeInteger(at) || at <= 0) return undefined;
    const peers = new Map();
    for (const { direct, active } of records) {
      if (!active || active.expiresAtMs <= at || direct.context.localProfileId !== profileId) continue;
      const { peerProfileId, pairRevision, friendSinceMs } = direct.context;
      if (!peers.has(peerProfileId)) peers.set(peerProfileId, { pairRevision, friendSinceMs });
    }
    const activity = state.contactActivity ?? 0;
    const due = state.contactPresenceDue ??= new Map();
    for (const peerId of due.keys()) if (!peers.has(peerId)) due.delete(peerId);
    const readyAt = peerId => {
      const previous = due.get(peerId);
      return previous?.activity === activity ? previous.nextAt : 0;
    };
    const ready = [...peers].filter(([peerId]) => readyAt(peerId) <= at)
      .sort(([left], [right]) => (due.get(left)?.attempt ?? 0) - (due.get(right)?.attempt ?? 0) || left.localeCompare(right));
    const renewal = Math.max(1000, Math.floor(contactPresence.ttlMs / 2));
    const urgentPeers = [];
    let processPending = ready.length === 0;
    for (const [peerId, pair] of ready.slice(0, Math.min(4, contactPresence.pageLimit))) {
      if (!live()) break;
      const previous = due.get(peerId);
      const regular = !previous || previous.nextAt <= at;
      state.contactPresenceAttempt = (state.contactPresenceAttempt ?? 0) + 1;
      const scheduled = { activity, nextAt: regular ? at + renewal : previous.nextAt, attempt: state.contactPresenceAttempt };
      due.set(peerId, scheduled);
      processPending ||= regular;
      const input = { storage, profileId, peerId, ...pair, signal, requireCurrent: live };
      try {
        const progress = await contactPresenceOutbox.readProgress({ ...input, includeLiveDeadline: !regular });
        if (progress?.status === 'ready' && live()) {
          // A live public pulse already covers activity until its deadline.
          // Leave its packet and retry cadence alone on an activity-only wake.
          if (!regular && progress.liveUntilMs > at) {
            scheduled.nextAt = Math.min(scheduled.nextAt, progress.liveUntilMs);
            continue;
          }
          const result = await contactPresenceOutbox.stage({ ...input,
            operationId: randomBytes(16).toString('hex'), expectedRevision: progress.revision });
          if (!regular && result.status === 'staged') urgentPeers.push(peerId);
        }
      } catch {
        // A transient contact publication failure must not stop other queues.
      }
    }
    return { processPending, urgentPeers,
      nextCheck: peers.size ? Math.max(at + 1000, Math.min(...[...peers.keys()].map(readyAt))) : undefined };
  }

  async function pumpLifecycleOrigins({ storage, records, state, signal, live }) {
    const due = state.lifecycleOrigins ??= new Map();
    const active = records.filter(record => record.active && record.direct?.context);
    const current = new Set(active.map(record => record.digest));
    for (const digest of due.keys()) if (!current.has(digest)) due.delete(digest);
    const at = clock();
    for (const record of active.filter(item => (due.get(item.digest) ?? 0) <= at).slice(0, 4)) {
      if (!live()) break;
      due.set(record.digest, at + 30_000);
      const { localProfileId: profileId, peerProfileId: peerId, peerDeviceId, route } = record.direct.context;
      let lease;
      try {
        lease = await acquireRoute({ profileId, peerId, peerDeviceId, route,
          storage, signal, requireCurrent: live });
        if (!lease || lease.routeBinding?.digest !== record.digest || !live()) continue;
        const result = await lifecycleOrigins.send({ storage, lease, signal, requireCurrent: live });
        if (result.status === 'queued') due.set(record.digest, at + 5_000);
      } catch {
        // A control delivery failure leaves its exact protected packet for retry.
      } finally { lease?.release?.(); }
    }
    return active.length ? Math.max(at + 1000, Math.min(...active.map(record => due.get(record.digest) ?? at))) : undefined;
  }

  async function pumpLifecycleReplies({ storage, records, signal, live }) {
    const active = records.filter(record => record.active && record.direct?.context);
    for (const record of active.slice(0, 4)) {
      if (!live()) break;
      const { localProfileId: profileId, peerProfileId: peerId, peerDeviceId, route } = record.direct.context;
      let lease;
      try {
        lease = await acquireRoute({ profileId, peerId, peerDeviceId, route,
          storage, signal, requireCurrent: live });
        if (lease?.routeBinding?.digest === record.digest && live()) {
          await lifecycleReplies.send({ storage, lease, signal, requireCurrent: live });
        }
      } catch {
        // The reply remains protected and exact for the next current route.
      } finally { lease?.release?.(); }
    }
    return active.length ? clock() + 5_000 : undefined;
  }

  async function pumpProposalCapabilities({ storage, records, state, signal, live }) {
    const scheduled = state.proposalCapabilities ??= new Map();
    const current = new Set(records.filter(record => record.active).map(record => record.digest));
    for (const digest of scheduled.keys()) if (!current.has(digest)) scheduled.delete(digest);
    const at = clock();
    const due = records.filter(record => current.has(record.digest) && (scheduled.get(record.digest) ?? 0) <= at);
    for (const record of due.slice(0, 4)) {
      if (!live()) break;
      const { localProfileId: profileId, peerProfileId: peerId, peerDeviceId, route } = record.direct.context;
      scheduled.set(record.digest, at + 5000);
      try {
        const lease = await acquireRoute({ profileId, peerId, peerDeviceId, route, signal, requireCurrent: live });
        if (lease?.routeBinding.digest !== record.digest) continue;
        if (lease.mailbox?.supportsStandbyCapability !== true) {
          scheduled.set(record.digest, at + 30_000);
          continue;
        }
        const expiresAtMs = await routeDisclosure.publishCapability({ storage, lease, signal, clock });
        if (!Number.isSafeInteger(expiresAtMs) || expiresAtMs <= at) continue;
        scheduled.set(record.digest, Math.max(at + 1000, at + Math.floor((expiresAtMs - at) / 2)));
        const pending = await routeProposals?.submit({ storage, profileId, peerId, peerDeviceId, carrierRoute: route,
          signal, requireCurrent: live });
        if (pending?.status === 'queued') scheduled.set(record.digest, at + 5000);
      } catch {
        // Capability refresh has its own next slot and never blocks other flows.
      }
    }
    return current.size ? Math.max(at + 1000, Math.min(...[...current].map(digest => scheduled.get(digest) ?? at))) : undefined;
  }

  async function pumpReadReceiptRoutes({ storage, records, state, signal, live }) {
    const routes = records.filter(record => record.active);
    const active = new Set(routes.map(record => record.digest));
    for (const digest of state.readRoutes.keys()) {
      if (!active.has(digest)) state.readRoutes.delete(digest);
    }
    const publicationKey = ({ direct: { context, authority } }) => [routeKey(context.route), context.localProfileId,
      context.localDeviceId, authority.localRosterHead].join('.');
    const activePublications = new Set(routes.map(publicationKey));
    for (const key of state.readPublications.keys()) {
      if (!activePublications.has(key)) state.readPublications.delete(key);
    }
    const start = routes.findIndex(record => record.digest === state.readAfter) + 1;
    const at = clock();
    let next = routes.length > 4 ? at + 5_000 : undefined;
    for (const record of routes.slice(start).concat(routes.slice(0, start)).slice(0, 4)) {
      if (!live()) break;
      state.readAfter = record.digest;
      const { localProfileId: profileId, peerProfileId: peerId, peerDeviceId, route } = record.direct.context;
      const progress = state.readRoutes.get(record.digest) ?? {};
      state.readRoutes.set(record.digest, progress);
      if (progress.disabledUntil > at) {
        next = Math.min(next ?? progress.disabledUntil, progress.disabledUntil);
        continue;
      }
      try {
        const lease = await acquireRoute({ profileId, peerId, peerDeviceId, route, signal, requireCurrent: live });
        if (lease && lease.routeBinding.digest === record.digest) {
          const key = publicationKey(record);
          const publication = state.readPublications.get(key) ?? {};
          state.readPublications.set(key, publication);
          const again = await processNativeReadReceiptRoute({ api, lease, storage, progress, publication, signal, clock });
          if (Number.isSafeInteger(again)) next = Math.min(next ?? again, again);
          else {
            progress.disabledUntil = at + 5 * 60_000;
            next = Math.min(next ?? progress.disabledUntil, progress.disabledUntil);
          }
        } else next = Math.min(next ?? at + 30_000, at + 30_000);
      } catch {
        if (live()) next = Math.min(next ?? at + 30_000, at + 30_000);
      }
    }
    return next;
  }

  async function publishGalleryCapability({ storage, record, signal, live }) {
    const { context: { localProfileId: profileId, localDeviceId: deviceId, peerProfileId: peerId, peerDeviceId, route },
      authority: { localRosterHead, peerRosterHead } } = record.direct;
    const lease = await acquireRoute({ profileId, peerId, peerDeviceId, route, signal, requireCurrent: live });
    if (!lease) return undefined;
    try {
      const { mailbox, routeBinding } = lease;
      const scope = nativeInteractiveScope(lease, true);
      let observedAt = clock();
      const current = () => {
        const now = clock();
        if (!live() || !lease.requireCurrent() || !Number.isSafeInteger(now) || now <= 0 || now < observedAt || now >= lease.expiresAtMs ||
            attachments.supportsPeer(scope.permission) !== true) return false;
        observedAt = now;
        return true;
      };
      if (!scope || mailbox?.supportsFileGalleryCapability !== true || typeof lease.issueFileGalleryCapability !== 'function' ||
          typeof lease.issueSignalIdentityProof !== 'function' || typeof mailbox.publishSignalIdentity !== 'function' ||
          typeof lease.verifyPair !== 'function' || routeBinding.digest !== record.digest ||
          routeBinding.sendRevision !== record.active.sendRevision || routeBinding.receiveRevision !== record.active.receiveRevision ||
          lease.localRosterHead !== localRosterHead || lease.peerDevice?.rosterHead !== peerRosterHead ||
          lease.peerDevice.deviceId !== peerDeviceId || lease.peerDevice.peerProfileId !== peerId || lease.pin !== record.direct.pin ||
          !current()) return undefined;
      const proof = await lease.issueFileGalleryCapability({ api, signal, routeExpiresAtMs: lease.expiresAtMs, requireRoute: current });
      if (!proof || !current() || proof.feature !== friendsFileGalleryCapability || proof.profileId !== profileId ||
          proof.deviceId !== deviceId || proof.rosterHead !== localRosterHead || proof.relayId !== route.relayId ||
          proof.generationId !== route.generationId || !Number.isSafeInteger(proof.issuedAtMs) || proof.issuedAtMs > observedAt ||
          !Number.isSafeInteger(proof.expiresAtMs) || proof.expiresAtMs <= observedAt || proof.expiresAtMs > lease.expiresAtMs) return undefined;
      const identity = await lease.issueSignalIdentityProof({ api, signal, requireRoute: current });
      if (!current() || observedAt >= proof.expiresAtMs || identity?.profileId !== profileId || identity.deviceId !== deviceId ||
          identity.rosterHead !== localRosterHead || identity.signalPublicKey !== proof.signalPublicKey) return undefined;

      async function publishGuarded(request) {
        let sent = false;
        await request({ signal, withSend: start => lease.withCurrent(() => storage.transaction(async tx => {
          if (!current()) return;
          const latest = await readExact(tx, record);
          if (latest?.active?.sendRevision !== routeBinding.sendRevision || latest.active.receiveRevision !== routeBinding.receiveRevision ||
              latest.active.expiresAtMs < proof.expiresAtMs || latest.direct.pin !== lease.pin ||
              latest.direct.authority.localRosterHead !== localRosterHead || latest.direct.authority.peerRosterHead !== peerRosterHead ||
              !await lease.verifyPair(tx) ||
              await readDMLocalSignalPublicKey(api, tx, { profileId, deviceId }) !== proof.signalPublicKey ||
              !current() || observedAt >= proof.expiresAtMs) return;
          sent = true;
          start();
        })) });
        return sent && current() && observedAt < proof.expiresAtMs;
      }
      if (!await publishGuarded(guard => mailbox.publishSignalIdentity(identity, guard)) ||
          !await publishGuarded(guard => mailbox.publishFileGalleryCapability({ proof }, guard))) return undefined;
      return proof.expiresAtMs - Math.min(galleryPublicationLeadMs, Math.floor((proof.expiresAtMs - observedAt) / 2));
    } finally { await lease.release?.(); }
  }

  async function pumpGalleryPublications({ storage, records, state, signal, live }) {
    const at = clock();
    if (!Number.isSafeInteger(at) || at <= 0) return undefined;
    const groups = new Map();
    for (const record of records) {
      if (!record.active || record.active.expiresAtMs <= at) continue;
      const { localProfileId, localDeviceId, route } = record.direct.context;
      const key = [localProfileId, localDeviceId, route.relayId, route.generationId, record.direct.authority.localRosterHead].join('.');
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(record);
    }
    const scheduled = state.galleryPublications ??= new Map();
    for (const key of scheduled.keys()) if (!groups.has(key)) scheduled.delete(key);
    const due = [...groups].filter(([key]) => (scheduled.get(key)?.at ?? 0) <= at);
    due.sort(([left], [right]) => (scheduled.get(left)?.at ?? 0) - (scheduled.get(right)?.at ?? 0));
    for (const [key, routes] of due.slice(0, galleryPublicationBatch)) {
      if (!live()) return undefined;
      const previous = scheduled.get(key);
      if (previous?.at > at) continue;
      const index = (routes.findIndex(record => record.digest === previous?.digest) + 1) % routes.length;
      const record = routes[index];
      const pending = { at: at + galleryPublicationRetryMs, digest: record.digest };
      scheduled.set(key, pending);
      try {
        const next = await publishGalleryCapability({ storage, record, signal, live });
        if (live() && scheduled.get(key) === pending && next !== undefined) pending.at = next;
      } catch {
        // A failed gallery advertisement must leave every other Relay and delivery lane runnable.
      }
    }
    return live() && groups.size ? Math.min(...[...groups.keys()].map(key => scheduled.get(key)?.at ?? at + 1_000)) : undefined;
  }

  async function pumpPreviewPublications({ storage, records, state, signal, live }) {
    const at = clock();
    const allowsIncoming = () => attachments.previewQualification.allowsIncoming === undefined ||
      attachments.previewQualification.allowsIncoming() === true;
    const supported = allowsIncoming();
    const active = records.filter(record => record.active?.expiresAtMs > at);
    const scheduled = state.previewPublications ??= new Map();
    if (state.previewSupport !== supported) {
      scheduled.clear();
      state.previewSupport = supported;
    }
    const currentDigests = new Set(active.map(record => record.digest));
    for (const digest of scheduled.keys()) if (!currentDigests.has(digest)) scheduled.delete(digest);
    const due = active.filter(record => (scheduled.get(record.digest) ?? 0) <= at);
    due.sort((left, right) => (scheduled.get(left.digest) ?? 0) - (scheduled.get(right.digest) ?? 0));
    for (const record of due.slice(0, galleryPublicationBatch)) {
      if (!live()) return undefined;
      scheduled.set(record.digest, at + galleryPublicationRetryMs);
      const { localProfileId: profileId, peerProfileId: peerId, peerDeviceId, route } = record.direct.context;
      let lease;
      try {
        lease = await acquireRoute({ profileId, peerId, peerDeviceId, route, signal, requireCurrent: live });
        if (lease?.routeBinding.digest !== record.digest) continue;
        const scope = nativeInteractiveScope(lease, false);
        const proof = scope && await publishFriendsFilePreview({ api, lease, storage, signal, clock, supported,
          requireCurrent: () => live() && allowsIncoming() === supported && attachments.supportsPeer(scope.permission) === true });
        if (process.env.PAWTALK_FRIENDS_STOCK_QA === 'qualified-native-candidate') {
          console.error(`FRIENDS_STOCK_QA_PREVIEW publication=${Boolean(proof)} supported=${supported} scope=${Boolean(scope)}`);
        }
        if (proof) {
          const now = clock();
          scheduled.set(record.digest, proof.expiresAtMs - Math.min(galleryPublicationLeadMs, Math.floor((proof.expiresAtMs - now) / 2)));
        }
      } catch (error) {
        if (process.env.PAWTALK_FRIENDS_STOCK_QA === 'qualified-native-candidate') {
          console.error(`FRIENDS_STOCK_QA_PREVIEW publication_error=${error?.code ?? error?.name ?? 'unknown'}`);
        }
        // A preview publication can be retried while baseline files remain available.
      } finally {
        await lease?.release?.();
      }
    }
    return live() && active.length ? Math.min(...active.map(record => scheduled.get(record.digest) ?? at + 1_000)) : undefined;
  }

  const files = attachments === undefined ? null : createNativeFriendsDirectFiles({ api, devices, acquireRoute, attachments, clock,
    ...(typeof consent.withTextRoster === 'function' && {
      withGalleryRecipients: (input, work) => withTextRecipients({ ...input, reconcileMissing: false }, work),
    }) });
  const interactiveOutbox = interactive === undefined ? null
    : createNativeFriendsInteractiveOutbox({ api, devices, acquireRoute, interactive, clock,
      ...(requireCompleteTextRoster && { withRecipients: (input, work) => typeof consent.withTextRoster === 'function'
        ? withTextRecipients({ ...input, reconcileMissing: false }, work) : null }) });
  const alternateDevices = typeof consent.authorizeAlternate === 'function' ? createFriendsAlternateDeviceRequests({
    api, consent, clock, enableReauthPredecessorCapture }) : null;
  async function readPeerProfile(input) {
    const { storage, profileId, peerId, pairRevision, friendSinceMs, requireCurrent } = input;
    return withTextRecipients({ ...input, expectedPairRevision: pairRevision, reconcileMissing: false }, roster => storage.transaction(async tx => {
      if (!requireCurrent() || !await roster.verifyTargets(tx)) return null;
      let details;
      for (const target of roster.targets) {
        const deviceId = roster.localDeviceId;
        const peerDeviceId = target.peerDeviceId;
        const scope = nativeInteractiveScope({ routeBinding: target.routeBinding,
          context: { localProfileId: profileId, localDeviceId: deviceId, peerProfileId: peerId, peerDeviceId, route: roster.route } }, false);
        if (!scope || profileExchange.supportsPeer(scope.permission) !== true) continue;
        const current = () => requireCurrent() && roster.requireCurrent() && profileExchange.supportsPeer(scope.permission) === true;
        const reader = createDMProfileReceiver({ profileId, deviceId, storage, maxPayloadBytes: profileExchange.maxPayloadBytes,
          requireCurrent: current, authorizePeer: () => ({ friendshipEpoch: friendSinceMs,
            originAuthorization: scope.originAuthorization, recipientAuthorization: scope.recipientAuthorization }) });
        const snapshot = await reader.readFromTransaction(tx, { profileId, deviceId, peerId, peerDeviceId });
        if (!snapshot) continue;
        if (details && JSON.stringify(details) !== JSON.stringify(snapshot.details)) return null;
        details = snapshot.details;
      }
      return requireCurrent() && roster.requireCurrent() ? details ?? null : null;
    }));
  }
  async function readPeerPresence(input) {
    const { storage, profileId, peerId, pairRevision, friendSinceMs, requireCurrent, expired } = input;
    let retirementCurrent;
    return withTextRecipients({ ...input, expectedPairRevision: pairRevision, reconcileMissing: false }, roster => storage.transaction(async tx => {
      if (!requireCurrent() || !await roster.verifyTargets(tx) || typeof roster.verifyContactPresencePublisher !== 'function') return null;
      const state = createContactPresenceState({ verifyPublisher: roster.verifyContactPresencePublisher, clock });
      for (const target of roster.targets) {
        const deviceId = roster.localDeviceId;
        const peerDeviceId = target.peerDeviceId;
        const scope = nativeInteractiveScope({ routeBinding: target.routeBinding, context: {
          localProfileId: profileId, localDeviceId: deviceId, peerProfileId: peerId, peerDeviceId, route: roster.route,
        } }, false);
        if (!scope || !supportsContactPresence(scope.permission)) continue;
        const current = () => requireCurrent() && roster.requireCurrent() && supportsContactPresence(scope.permission);
        const selected = { profileId, deviceId, peerId, peerDeviceId, friendshipEpoch: friendSinceMs,
          originAuthorization: scope.originAuthorization, recipientAuthorization: scope.recipientAuthorization, requireCurrent: current };
        if (expired) {
          if (!await state.retire(tx, selected, expired.observation, expired.at)) continue;
          retirementCurrent = current;
          return null;
        }
        const observation = await state.read(tx, selected);
        if (observation && current()) return observation;
      }
      return null;
    }, () => {
      if (retirementCurrent && !retirementCurrent()) throw new Error('Friends contact presence retirement scope changed');
    }));
  }
  const { outbox: primaryOutbox, ...textPort } = createNativeFriendsDirectOutbox({ api, devices, acquireRoute, textTTL, clock, requireCompleteTextRoster,
    preflightTextRecipients,
    ...(textMutations && { textMutations }),
    ...(sharedPins && { sharedPins }),
    ...(sharedCommunity && { sharedCommunity }),
    ...(ownSharedUnpins && { ownSharedUnpins }),
    ...(typeof attachments?.supportsRecoveryPeer === 'function' && { supportsFileRecovery: attachments.supportsRecoveryPeer }),
    ...(enablePendingText && { withPendingTextRoster: consent.withTextRoster }),
    ...(alternateDevices && { withAlternateSendTarget: alternateDevices.withSendTarget }),
    ...(typeof consent.resolveTextRoster === 'function' && { resolveTextRecipients }),
    ...(typeof consent.withTextRoster === 'function' && { withTextRecipients }) });
  async function textRetryRoutesReady(input) {
    return await withTextRecipients({ ...input, reconcileMissing: false }, scope =>
      input.storage.transaction(tx => scope.verifyTargets(tx))) === true;
  }
  const sharedCommunityRoutes = sharedCommunity && Object.freeze({
    withRecipients: (input, work) => withTextRecipients({ ...input,
      reconcileMissing: false, requireMessageTTL: true }, scope => {
      if (!Array.isArray(scope?.targets) || !scope.targets.length ||
          !scope.targets.every(target => {
            const permission = nativeInteractiveScope({ routeBinding: target.routeBinding,
              context: { localProfileId: input.profileId, localDeviceId: scope.localDeviceId,
                peerProfileId: input.peerId, peerDeviceId: target.peerDeviceId, route: scope.route } }, true)?.permission;
            return permission && sharedCommunity.supportsPeer(permission) === true;
          })) return null;
      return work(scope);
    }),
    async acquire(input) {
      if (!isId(input?.peerDeviceId) || !input?.signal || typeof input.requireCurrent !== 'function') return null;
      const lease = await acquireRoute(input);
      const permission = lease && nativeInteractiveScope(lease, true)?.permission;
      return lease?.context?.kind === undefined &&
        permission && sharedCommunity.supportsPeer(permission) === true ? lease : null;
    },
  });
  const primaryInbox = createNativeFriendsDirectInbox({ api, devices, acquireRoute, subscribeRoutes, clock,
    typingControlEnabled: enableTypingControl === true,
    attachments: files?.incoming, interactive, profileExchange, textMutations, sharedPins, sharedCommunity, routeDisclosure, lifecycleControl });
  const deliveryWorkers = bindFriendsStandbyDelivery({ outbox: primaryOutbox, inbox: primaryInbox, standby });

  // A typing audience is issued by the active conversation in History. This
  // list is only a hint for selecting an exact pair; acquiring and using a
  // route rechecks the accepted episode and both device grants.
  function listTypingRoutes(audience) {
    if (audience?.requireCurrent?.() !== true || !isId(audience.episodeId)) return [];
    const routes = [];
    for (const entry of entries.values()) {
      const context = entry.snapshot.context;
      if (context.kind !== undefined || !isCurrent(entry) ||
          context.localProfileId !== audience.profileId || context.peerProfileId !== audience.peerId ||
          context.friendSinceMs !== audience.friendSinceMs || context.pairRevision !== audience.pairRevision ||
          (context.episodeId !== undefined && context.episodeId !== audience.episodeId) ||
          !isId(context.localDeviceId) || !isId(context.peerDeviceId) ||
          !isId(context.route?.relayId) || !isId(context.route?.generationId)) continue;
      routes.push(Object.freeze({ localDeviceId: context.localDeviceId, peerDeviceId: context.peerDeviceId,
        episodeId: audience.episodeId, route: context.route }));
      if (routes.length > maxFriendsDirectRoutes) return [];
    }
    return Object.freeze(routes);
  }

  async function acquireTypingRoute(audience, selected, signal) {
    if (audience?.requireCurrent?.() !== true || !signal || signal.aborted || !selected?.route ||
        !listTypingRoutes(audience).some(item => item.peerDeviceId === selected?.peerDeviceId &&
          item.localDeviceId === selected.localDeviceId && item.episodeId === selected.episodeId &&
          routeKey(item.route) === routeKey(selected.route))) return null;
    const lease = await acquireRoute({ profileId: audience.profileId, peerId: audience.peerId,
      peerDeviceId: selected.peerDeviceId, route: selected.route, signal,
      requireCurrent: audience.requireCurrent });
    if (!lease || lease.context?.kind !== undefined ||
        (lease.context.episodeId !== undefined && lease.context.episodeId !== selected.episodeId) ||
        lease.context.friendSinceMs !== audience.friendSinceMs ||
        lease.context.pairRevision !== audience.pairRevision ||
        lease.context.localDeviceId !== selected.localDeviceId ||
        typeof lease.verifyPair !== 'function' || typeof audience.verifyPair !== 'function' ||
        !lease.requireCurrent()) return null;
    const verified = await lease.withCurrent(() => audience.storage.transaction(async tx =>
      await audience.verifyPair(tx) === true && await lease.verifyPair(tx) === true));
    if (verified !== true || !lease.requireCurrent() || !audience.requireCurrent()) return null;
    return lease;
  }

  return Object.freeze({ ...(alternateDevices && { alternateDevices: Object.freeze({
    list: alternateDevices.list, request: alternateDevices.request, advance: alternateDevices.advance, listSendTarget: alternateDevices.listSendTarget,
  }) }), acceptedConsent: Object.freeze({ ...consent, onActiveSnapshot, refreshActiveRoutes,
    enableReauthPredecessorCapture,
    ...(contactPresenceOutbox && { subscribeChanges: subscribeContactActivity }),
    ...(enableReadReceipts && { sendReadReceipts: true }),
    ...((attachments?.relayGalleryCapability === true || attachments?.previewQualification) && { publishGalleryCapability: true }),
    ...(typeof routeDisclosure?.publishCapability === 'function' && { publishProposalCapability: true }),
    ...(requestSiblingConsent && { trackSiblingConsentRequests: true }),
    ...(enableSiblingReceiptRecovery && { recoverSiblingReceipts: true }) }),
    ...textPort, ...deliveryWorkers,
    typingRoutes: Object.freeze({ list: listTypingRoutes, acquire: acquireTypingRoute }),
    ...(sharedCommunityRoutes && { sharedCommunityRoutes }),
    ...(enableTemporaryPostAcceptCarrier && { acquireTemporaryPostAcceptCarrier: acquireRoute }),
    ...(textPort.retryExpiredText && { textRetryRoutesReady }),
    ...(files && { fileOutbox: Object.freeze({ ...files.fileOutbox,
      ...(typeof consent.withTextRoster === 'function' && {
        withGalleryAudience: (input, work) => consent.withTextRoster(input, work),
      }) }) }),
    ...(interactiveOutbox && { interactiveOutbox, interactiveHistoryLimits: interactive.limits.journal }),
    ...(profileOutbox && { profileExchange: Object.freeze({ ...profileOutbox, read: readPeerProfile,
      ...(contactPresenceOutbox && { readPresence: readPeerPresence, stagePresence: contactPresenceOutbox.stage,
        readPresenceProgress: contactPresenceOutbox.readProgress, noteContactActivity }) }) }),
    ...(routeProposals && { routeProposals }),
    ...(lifecycleChallenges && { lifecycleFreshness: Object.freeze({ request: requestLifecycleFreshness,
      forStorage: lifecycleControl.forStorage }) }),
    lifecycleEvidence: Object.freeze({ publish: publishLifecycleEvidence }),
    ...(peerClosure && { peerClosure: Object.freeze({ send: peerClosure.send, receive: peerClosureInbox.receive }) }),
    ...(standby && { standbyText: standby }),
    ...(candidates && { relayCandidates: Object.freeze({ list: listRelayCandidates,
      check: async input => {
        const observed = await candidates.checkBound(input);
        return (await candidateStatus(observed, input))?.candidate;
      },
      ...(candidateConsent && { approve: candidateConsent.approve, prepareApproval: prepareCandidateApproval }),
      proposalReceived: candidates.automatic }) }),
  });
}

module.exports = { createNativeFriendsDirectMessaging };
