'use strict';

const { createHash } = require('node:crypto');
const { createNativeFriendsDirectInbox } = require('./friends-native-direct-inbox.cjs');
const { createNativeFriendsDirectOutbox } = require('./friends-native-direct-outbox.cjs');
const { processRelayInboxPage, submitStagedRelayDMText } = require('./dm-relay-delivery.cjs');
const { sameProposalRoute } = require('./dm-relay-route-proposal.cjs');
const { stageExactStandbyAudience } = require('./friends-standby-exact-audience.cjs');

const unavailable = Object.freeze({ status: 'unavailable' });
const validId = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);
const maxManualSweepPages = 32;
const refreshAnchorsMs = 5_000;

// Qualified peers explicitly opt into the B-bound encrypted text frame. This
// provider has no primary selection write or ordinary outbox fallback.
function createFriendsRelayStandbyText({ candidateConsent, api, devices, textTTL, supportsPeer, prepareCapability,
  withSignedAudience, clock = Date.now }) {
  if ([candidateConsent?.withActiveMailbox, candidateConsent?.withActiveScope, candidateConsent?.listAnchors, supportsPeer]
      .some(method => typeof method !== 'function') || (prepareCapability !== undefined && typeof prepareCapability !== 'function') ||
      (withSignedAudience !== undefined && typeof withSignedAudience !== 'function')) {
    throw new TypeError('Trusted standby text inputs required');
  }

  async function withLease(input, work, { singleRecipient = false, localOnly = false, verifyLocal } = {}) {
    if (!validId(input?.peerDeviceId)) return unavailable;
    const use = localOnly ? candidateConsent.withActiveScope : candidateConsent.withActiveMailbox;
    return use(input, async lease => {
      const { context: carrier, pin, peerDevice } = lease.carrier;
      const { profileId, deviceId, peerId, peerDeviceId } = input;
      if (carrier.localProfileId !== profileId || carrier.localDeviceId !== deviceId || carrier.peerProfileId !== peerId ||
          carrier.peerDeviceId !== peerDeviceId || peerDevice?.deviceId !== peerDeviceId) return unavailable;
      const context = Object.freeze({ ...carrier, route: lease.route });
      const feature = prepareCapability && await prepareCapability({ lease, storage: input.storage, signal: lease.signal, clock, localOnly });
      if (prepareCapability && (!Number.isSafeInteger(feature?.expiresAtMs) || typeof feature.verify !== 'function')) return unavailable;
      const expiresAtMs = Math.min(lease.expiresAtMs, feature?.expiresAtMs ?? Infinity);
      const current = () => lease.requireCurrent() && clock() < expiresAtMs;
      const verify = async (tx, until = expiresAtMs) => current() && until <= expiresAtMs && await lease.verify(tx) === true &&
        (!feature || await feature.verify(tx, until) === true) && current();
      if (!current() || (feature && await lease.withCurrent(() => input.storage.transaction(async tx =>
        (!verifyLocal || await verifyLocal(tx) === true) && await verify(tx))) !== true)) return unavailable;
      const directLease = Object.freeze({ ...lease, context, pin, peerDevice, expiresAtMs, requireCurrent: current,
        standby: Object.freeze({ digest: lease.routeBinding.digest, verify }),
        withHandoff: start => lease.withHandoff(() => { if (current()) start(); }, verify),
        withCurrent: work => lease.withCurrent(() => current() ? work() : null),
      });
      const acquireRoute = target => current() && target.profileId === profileId && target.peerId === peerId &&
        target.peerDeviceId === peerDeviceId && (!target.route || sameProposalRoute(target.route, lease.route)) ? directLease : null;
      return work({ ...directLease, verify, acquireRoute });
    }, (permission, { peerDeviceCount }) => supportsPeer(permission) === true && (!singleRecipient || peerDeviceCount === 1));
  }

  async function openLease(input, options) {
    const ready = Promise.withResolvers();
    const released = Promise.withResolvers();
    const stop = () => released.resolve();
    if (input.signal?.aborted) return null;
    input.signal?.addEventListener('abort', stop, { once: true });
    const finished = withLease(input, lease => {
      if (lease.signal.aborted) return unavailable;
      lease.signal.addEventListener('abort', stop, { once: true });
      ready.resolve({ ...lease, async close() {
        stop();
        lease.mailbox.close();
        await finished;
      } });
      return released.promise.finally(() => lease.signal.removeEventListener('abort', stop));
    }, options).catch(() => unavailable).finally(() => {
      input.signal?.removeEventListener('abort', stop);
      ready.resolve(null);
    });
    return ready.promise;
  }

  function outbox(lease) {
    return createNativeFriendsDirectOutbox({ api, devices, textTTL, acquireRoute: lease.acquireRoute, enableStandbyText: true, clock });
  }

  function stageText(input, lease) {
    const { localProfileId, localDeviceId, peerProfileId, peerDeviceId, friendSinceMs, pairRevision } = lease.context;
    if ((input.friendSinceMs !== undefined && input.friendSinceMs !== friendSinceMs) ||
        (input.expectedPairRevision !== undefined && input.expectedPairRevision !== pairRevision)) return unavailable;
    const { pin, routeBinding, expiresAtMs, messageDeadlineMs, requireCurrent, verify } = lease;
    return lease.withAuthority(() => outbox(lease).stageStandby({ store: input.storage, profileId: localProfileId, peerId: peerProfileId,
      messageId: input.messageId, text: input.text, friendSinceMs }, { localDeviceId, rosterHead: lease.peerDevice.rosterHead,
      route: lease.route, targets: [{ peerDeviceId, pin, routeBinding, expiresAtMs, messageDeadlineMs }], requireCurrent, verifyTargets: verify }));
  }

  async function listSendTarget(input, verifyPrimary) {
    if (!prepareCapability) return null;
    const local = await devices.get(input.profileId);
    if (local?.profileId !== input.profileId || !validId(local.deviceId) || input.requireCurrent() !== true) return null;
    const scope = { ...input, deviceId: local.deviceId };
    const matches = (await candidateConsent.listAnchors(scope)).filter(anchor => anchor.peerId === input.peerId);
    if (matches.length !== 1) return null;
    const { digest, route, peerDeviceId } = matches[0];
    const target = await withLease({ ...scope, route, peerDeviceId, expectedDigest: digest }, lease => {
      if (lease.context.friendSinceMs !== input.friendSinceMs || lease.context.pairRevision !== input.pairRevision) return null;
      return { digest, deviceId: peerDeviceId, localDeviceId: local.deviceId, expiresAtMs: lease.expiresAtMs, route,
        label: new URL(route.origin).host };
    }, { singleRecipient: true, localOnly: true, verifyLocal: verifyPrimary });
    return target?.digest ? target : null;
  }

  async function stage(input, target) {
    const storage = input?.storage ?? input?.store;
    if (!prepareCapability || !target?.route || !validId(target.digest) || !validId(input?.messageId) ||
        typeof input.text !== 'string' || !input.text.length) return unavailable;
    return await withLease({ ...input, storage, deviceId: target.localDeviceId, peerDeviceId: target.deviceId,
      route: target.route, expectedDigest: target.digest }, lease => stageText({ ...input, storage }, lease),
    { singleRecipient: true, localOnly: true }) ?? unavailable;
  }

  // Internal prerequisite only. No UI/IPC auto-route entry point calls this.
  // B's local capability is acquired before the ordinary roster gate. The
  // writer below uses the already-held A roster gate and rechecks both A and
  // B in its transaction, without reentering B's checkpoint gate.
  async function stageExactNewText(input, target) {
    const storage = input?.storage ?? input?.store;
    if (!prepareCapability || !withSignedAudience || !target?.route || !validId(target.digest) ||
        !validId(target.deviceId) || !validId(target.localDeviceId)) return unavailable;
    return await withLease({ ...input, storage, deviceId: target.localDeviceId, peerDeviceId: target.deviceId,
      route: target.route, expectedDigest: target.digest }, lease => stageExactStandbyAudience({ ...input, storage }, lease,
      withSignedAudience, (request, scope) => outbox(lease).stageStandby(request, scope)),
    { singleRecipient: true, localOnly: true }) ?? unavailable;
  }

  async function resolveOutboxRoute(address, digest, signal, { storage, requireCurrent }) {
    const { senderProfileId: profileId, senderDeviceId: deviceId, recipientProfileId: peerId, recipientDeviceId: peerDeviceId } = address;
    const lease = await openLease({ storage, profileId, deviceId, peerId, peerDeviceId, expectedDigest: digest, signal, requireCurrent },
      { singleRecipient: true });
    if (!lease) return null;
    let transferred = false;
    try {
      const bound = await outbox(lease).outbox.resolveRoute(address, signal, { storage, requireCurrent });
      if (!bound) return null;
      const exact = await storage.transaction(async tx => await lease.verify(tx) && await bound.checkRouteBinding(tx));
      if (!exact) return null;
      transferred = true;
      return { ...bound, release: lease.close, standbyDigest: digest,
        withCurrent: work => bound.withCurrent(() => lease.withAuthority(work)),
        async checkRouteBinding(tx, until) { return await lease.verify(tx, until) && await bound.checkRouteBinding(tx); } };
    } finally { if (!transferred) await lease.close(); }
  }

  async function send(input) {
    const { messageId, text, storage } = input ?? {};
    if (!input?.route || !validId(messageId) || typeof text !== 'string' || !text.length) return unavailable;
    const staged = await withLease(input, async lease => ({ result: await stageText(input, lease), digest: lease.routeBinding.digest }),
      { singleRecipient: true, localOnly: true });
    if (!['staged', 'already-staged'].includes(staged?.result?.status)) return unavailable;
    const address = { senderProfileId: input.profileId, senderDeviceId: input.deviceId, recipientProfileId: input.peerId,
      recipientDeviceId: input.peerDeviceId, envelopeId: messageId };
    let bound;
    try {
      bound = await resolveOutboxRoute(address, staged.digest, input.signal, input);
      if (bound) {
        const submitted = await submitStagedRelayDMText({ storage, address, now: clock, signal: input.signal, ...bound });
        if (submitted.status === 'relay-accepted' || submitted.status === 'delivered') return { status: submitted.status };
      }
    } catch {
      // The exact B packet is already committed and must stay queued on B.
    } finally { await bound?.release(); }
    return { status: 'staged' };
  }

  function receivePage(input, lease, { cursor, signal, mayProceed, onTextCommitted }) {
    const { profileId, deviceId, storage } = input;
    const inbox = createNativeFriendsDirectInbox({ api, devices, acquireRoute: lease.acquireRoute,
      subscribeRoutes: () => undefined, clock });
    return processRelayInboxPage({ inbox: lease.mailbox, local: { profileId, deviceId }, cursor, signal,
      mayProceed: () => mayProceed() && lease.requireCurrent(), withHandoff: lease.withHandoff, onTextCommitted,
      onDeliveryCommitted: () => onTextCommitted?.('friends-device-receipt'),
        async resolvePeer(address, signal, _fetchIdentity, route, envelopeId) {
          const peer = await inbox.resolvePeer({ address, signal, route, envelopeId, store: storage, requireCurrent: lease.requireCurrent });
          const { friendSinceMs, pairRevision } = lease.context;
          return peer && Object.freeze({ ...peer, notificationPair: { friendSinceMs, pairRevision }, storage: { async transaction(work) {
            let entered = false;
            const result = await lease.withAuthority(() => {
              entered = true;
              return peer.storage.transaction(work);
            });
            if (!entered) throw new Error('Standby authority changed');
            return result;
          } } });
        },
    });
  }

  async function receive(input) {
    if (input?.cursor != null) return unavailable;
    return withLease(input, async lease => {
      const counts = { processed: 0, deferred: 0, skipped: 0, failed: 0 };
      let cursor = null;
      for (let page = 0; page < maxManualSweepPages; page++) {
        const summary = await receivePage(input, lease, { cursor, signal: lease.signal, mayProceed: lease.requireCurrent,
          onTextCommitted: input.onTextCommitted });
        for (const key of Object.keys(counts)) counts[key] += summary[key];
        cursor = summary.nextCursor;
        if (cursor === null) break;
      }
      return { status: 'processed', ...counts, more: cursor !== null };
    });
  }

  function subscribeRoutes({ replaceRoutes, ...input }) {
    let stopped = false;
    let timer;
    let known = new Map();
    async function refresh() {
      if (stopped || input.signal.aborted || input.requireCurrent() !== true) return;
      const anchors = await candidateConsent.listAnchors(input);
      if (stopped || input.signal.aborted || input.requireCurrent() !== true) return;
      const next = new Map();
      for (const anchor of anchors) {
        const id = 'standby-' + createHash('sha256').update(anchor.digest + '.' + anchor.peerId + '.' + anchor.peerDeviceId).digest('hex');
        const previous = known.get(id);
        if (previous?.wallExpiry === anchor.expiresAtMs) { next.set(id, previous); continue; }
        const pair = { ...input, peerId: anchor.peerId, peerDeviceId: anchor.peerDeviceId, route: anchor.route, expectedDigest: anchor.digest };
        const leases = new WeakMap();
        const route = { id, relayId: anchor.route.relayId, generationId: anchor.route.generationId, supportsSelection: false,
          expiresAtMs: Math.floor(performance.now()) + Math.max(0, anchor.expiresAtMs - clock()),
          async open(signal) {
            const lease = await openLease({ ...pair, signal: AbortSignal.any([pair.signal, signal]) });
            if (!lease) throw new Error('Standby inbox authority unavailable');
            leases.set(lease.mailbox, lease);
            return lease.mailbox;
          },
          close: inbox => leases.get(inbox)?.close(),
          processPage: request => {
            const lease = leases.get(request.inbox);
            if (!lease) throw new Error('Standby inbox connection unavailable');
            return receivePage(input, lease, request);
          },
        };
        next.set(id, { route, wallExpiry: anchor.expiresAtMs });
      }
      known = next;
      replaceRoutes([...known.values()].map(item => item.route));
    }
    function schedule() {
      void refresh().catch(() => {}).finally(() => {
        if (!stopped && !input.signal.aborted) timer = setTimeout(schedule, refreshAnchorsMs);
      });
    }
    function stop() {
      stopped = true;
      clearTimeout(timer);
      input.signal.removeEventListener('abort', stop);
    }
    input.signal.addEventListener('abort', stop, { once: true });
    schedule();
    return stop;
  }

  return Object.freeze({ listSendTarget, stage, ...(withSignedAudience && { stageExactNewText }),
    resolveOutboxRoute, send, receive, subscribeRoutes });
}

module.exports = { createFriendsRelayStandbyText };
