'use strict';

const { readAuthenticatedFriendResolutionRoute } = require('./dm-relay-mailbox.cjs');
const { findFirstContactReturnFromTransaction } = require('./friends-first-contact-return.cjs');
const { listPendingFriendResolutions } = require('./friends-proof-outbox.cjs');
const { readStagedFirstContactResolution, stageFirstContactResolution } = require('./friends-first-contact-resolution-send.cjs');
const { createFirstContactResolutionTransport } = require('./friends-first-contact-resolution-transport.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { receiveExactPreacceptEvent } = require('./friends-preaccept-stock-receive.cjs');
const { sendStagedPreacceptEvent, receiveExactPreacceptReceipt } = require('./friends-preaccept-stock-transport.cjs');
const { pollPreacceptPage } = require('./friends-preaccept-stock-poll.cjs');

const isId = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;

function scopedRequest(input) {
  return input && [input.profileId, input.peerId, input.requestId].every(isId) && input.profileId !== input.peerId &&
    typeof input.store?.transaction === 'function' && typeof input.requireCurrent === 'function' &&
    typeof input.signal?.aborted === 'boolean';
}

// Main supplies a verified local device and a current reverse route lease. The
// protected return record only selects that route. It cannot authorize use.
function createFriendsRequestActions({ api, getLocalIdentity, issueResolution, acquireRoute, policy, maximumRequests,
  requireSelectedConsentRoute = false, allowInitialReturnSelection = false, now = Date.now, lifecycleOrigin,
  deviceIdentity }) {
  if (!api || ![getLocalIdentity, issueResolution, acquireRoute, now].every(callback => typeof callback === 'function')) {
    throw new TypeError('Invalid Friends request action provider');
  }

  async function run(input, operation, action) {
    if (!scopedRequest(input)) return { status: 'invalid-request' };
    const { store, profileId, peerId, requestId, signal, requireCurrent } = input;
    const live = () => !signal.aborted && requireCurrent() === true;
    if (!live()) return { status: 'locked' };
    const identity = await getLocalIdentity(profileId, signal);
    if (!live()) return { status: 'locked' };
    if (identity?.local?.profileId !== profileId || !isId(identity.local.deviceId) ||
        friendsProfileIdForRoot(identity.localRoot) !== profileId) return { status: 'unavailable' };
    const { local, localRoot } = identity;
    const at = now();
    if (!isTime(at)) return { status: 'unavailable' };
    const locator = await store.transaction(tx => findFirstContactReturnFromTransaction(tx, { localProfileId: profileId,
      localDeviceId: local.deviceId, direction: operation === 'receive' ? 'outgoing' : 'incoming', peerProfileId: peerId, requestId }, at));
    if (!live()) return { status: 'locked' };
    if (!locator) return { status: 'unavailable' };

    const route = locator.temporaryRoom ? await acquireRoute(locator, signal, operation, live)
      : await acquireRoute(locator, signal, operation);
    try {
      if (!live()) return { status: 'locked' };
      if (!route || !isTime(route.expiresAtMs) || typeof route.requireCurrent !== 'function' ||
          typeof route.withCurrent !== 'function') return { status: 'unavailable' };

      const { temporaryRoom } = locator;
      const transportRoute = temporaryRoom ? route.route : locator.route;
      if (!transportRoute || (temporaryRoom && (transportRoute.relayId !== temporaryRoom.relayId ||
          transportRoute.generationId !== temporaryRoom.generationId || !(route.signal instanceof AbortSignal)))) return { status: 'unavailable' };
      const expectedLocator = JSON.stringify(locator);
      const current = candidate => {
        if (!live() || JSON.stringify(candidate) !== expectedLocator || now() >= route.expiresAtMs ||
            route.requireCurrent(locator) !== true) return false;
        try {
          const authenticated = readAuthenticatedFriendResolutionRoute(route.mailbox, local, operation);
          const { origin, relayId, generationId, tlsFingerprint } = transportRoute;
          return authenticated.origin === origin && authenticated.relayId === relayId &&
            authenticated.generationId === generationId && authenticated.tlsFingerprint === tlsFingerprint;
        } catch (error) {
          if (error?.code !== 'DM_RELAY_MAILBOX_DENIED') throw error;
          return false;
        }
      };
      const withCurrent = (candidate, work) => {
        if (!current(candidate)) return null;
        return route.withCurrent(locator, requireAuthority => {
          const authorized = () => current(candidate) && (typeof requireAuthority === 'function' ? requireAuthority() === true : !temporaryRoom);
          return authorized() ? work(authorized) : null;
        });
      };
      if (!current(locator)) return { status: 'unavailable' };

      const [requesterId, recipientId] = operation === 'receive' ? [profileId, peerId] : [peerId, profileId];
      const authorizePending = request => request.requestId === requestId &&
        request.requestDigest === locator.requestDigest && request.senderProfileId === requesterId &&
        request.recipientProfileId === recipientId && request.expiresAtMs > now();
      let recordLifecycleOrigin;
      if (lifecycleOrigin && route.localRosterHead) {
        try { recordLifecycleOrigin = await lifecycleOrigin(store, local.deviceId, localRoot, route.localRosterHead, now()); }
        catch { /* Optional freshness origin remains pending. */ }
      }
      return await action({ storage: store, api, local, localRoot, policy, maximumRequests, authorizePending,
        peerDeviceKey: route.peerDeviceKey, peerRosterHead: route.peerRosterHead,
        ...(recordLifecycleOrigin && { recordLifecycleOrigin }),
        now, locator, requireCurrent: current, withCurrent, mailbox: route.mailbox, authorityExpiresAtMs: route.expiresAtMs,
        ...(temporaryRoom ? { temporaryRoom, transportRoute } : { directConsentRoute: route.directConsentRoute }),
        requireSelectedConsentRoute: !temporaryRoom && requireSelectedConsentRoute,
        peerProfileId: peerId, requestId, signal: temporaryRoom ? route.signal : signal });
    } finally {
      route?.release?.();
    }
  }

  async function resolveRequest(input) {
    const { expectedPairRevision, kind } = input ?? {};
    if ((!isTime(expectedPairRevision)) || (kind !== 'accept' && kind !== 'decline')) return { status: 'invalid-request' };
    return run(input, 'send', async ({ locator, withCurrent, ...context }) => {
      const staged = await withCurrent(locator, requireAuthority =>
        stageFirstContactResolution({ ...context, expectedPairRevision, kind, issueResolution,
          requireCurrent: candidate => requireAuthority() && context.requireCurrent(candidate),
          allowInitialReturnSelection: !locator.temporaryRoom && allowInitialReturnSelection }));
      if (staged?.status === 'staged' || staged?.status === 'already-staged') return { status: 'queued' };
      if (staged?.status === 'storage-conflict' || staged?.status === 'request-unavailable') return { status: 'none' };
      return { status: 'unavailable' };
    });
  }

  // Sending after staging requires a separate current lease. No old renderer
  // confirmation or pending-pair revision authorizes the transport.
  function submitResolution(input) {
    return run(input, 'send', async ({ locator, peerProfileId, requestId, signal, withCurrent, ...context }) => {
      if (locator.temporaryRoom && input.crossed === true) return { status: 'unavailable' };
      if (input.crossed === true && requireSelectedConsentRoute) {
        const staged = await withCurrent(locator, async () => {
          if (await readStagedFirstContactResolution({ ...context, peerProfileId, requestId })) return { status: 'already-staged' };
          return stageFirstContactResolution({ ...context, peerProfileId, requestId, issueResolution, kind: 'accept', crossed: true });
        });
        if (!['staged', 'already-staged'].includes(staged?.status)) return { status: 'unavailable' };
      }
      return createFirstContactResolutionTransport({ ...context, withCurrent }).submit({ peerProfileId, requestId, signal });
    });
  }

  function receiveResolution(input) {
    return run(input, 'receive', ({ peerProfileId, requestId, signal, ...context }) =>
      createFirstContactResolutionTransport(context).receive({ peerProfileId, requestId, signal }));
  }

  // Internal stock entry point. The caller must pass a page item returned by
  // this same pinned mailbox; the protected receiver verifies the exact
  // request, device, Signal event and local relationship before any ACK.
  async function receivePreacceptEvent(input) {
    if (!deviceIdentity || !input?.pending) return { status: 'unavailable' };
    const outcome = await run(input, 'send', ({ locator, local, localRoot, mailbox, storage, withCurrent,
      requireCurrent, peerDeviceKey, peerRosterHead, signal }) => {
      if (!mailbox.supportsPreacceptEvents || typeof api.PublicKey?.deserialize !== 'function') {
        return { status: 'unavailable' };
      }
      const raw = Buffer.from(locator.peerSignalPublicKey, 'base64url');
      let publicKey;
      try { publicKey = api.PublicKey.deserialize(raw); }
      catch { return { status: 'unavailable' }; }
      try { if (!Buffer.from(publicKey.serialize()).equals(raw)) return { status: 'unavailable' }; }
      catch { return { status: 'unavailable' }; }
      const route = locator.temporaryRoom ?? locator.route;
      const scope = { localProfileId: local.profileId, localDeviceId: local.deviceId,
        peerProfileId: locator.peerProfileId, peerDeviceId: locator.peerDeviceId,
        relayId: route.relayId, generationId: route.generationId, requestId: locator.requestId };
      return receiveExactPreacceptEvent({ mailbox, pending: input.pending, storage, scope,
        devices: deviceIdentity, api, local, peer: { profileId: locator.peerProfileId,
          deviceId: locator.peerDeviceId, publicKey }, localRoot, senderRoot: locator.peerRoot,
        peerDeviceKey, peerRosterHead,
        policy, maximumRequests, signal, now,
        withCurrent: work => withCurrent(locator, work),
        requireCurrent: () => requireCurrent(locator),
      });
    });
    return outcome ?? { status: 'unavailable' };
  }

  // These stock entry points are intentionally independent of the UI. They
  // require a new current route lease on every invocation and cannot stage a
  // fresh event from a renderer request. The protected outbox is the authority
  // for each exact packet and its addressed reverse receipts.
  function submitStagedPreacceptEvent(input) {
    if (!isId(input?.logicalId)) return { status: 'invalid-request' };
    return run(input, 'receive', ({ locator, local, mailbox, storage, withCurrent,
      requireCurrent, signal }) => {
      const route = locator.temporaryRoom ?? locator.route;
      return sendStagedPreacceptEvent({ mailbox, storage,
        scope: { localProfileId: local.profileId, localDeviceId: local.deviceId,
          peerProfileId: locator.peerProfileId, requestId: locator.requestId,
          relayId: route.relayId, generationId: route.generationId },
        logicalId: input.logicalId, expectedRecipientDeviceId: locator.peerDeviceId, signal, now,
        withCurrent: work => withCurrent(locator, work),
        requireCurrent: () => requireCurrent(locator) });
    });
  }

  function receivePreacceptReceipt(input) {
    if (!isId(input?.logicalId) || !input.pending) return { status: 'invalid-request' };
    return run(input, 'receive', ({ locator, local, mailbox, storage, withCurrent,
      requireCurrent, peerDeviceKey, signal }) => {
      if (input.pending.senderDeviceId !== locator.peerDeviceId) return { status: 'unavailable' };
      if (typeof api.PublicKey?.deserialize !== 'function') return { status: 'unavailable' };
      const raw = Buffer.from(locator.peerSignalPublicKey, 'base64url');
      let publicKey;
      try { publicKey = api.PublicKey.deserialize(raw); }
      catch { return { status: 'unavailable' }; }
      try { if (!Buffer.from(publicKey.serialize()).equals(raw)) return { status: 'unavailable' }; }
      catch { return { status: 'unavailable' }; }
      const route = locator.temporaryRoom ?? locator.route;
      return receiveExactPreacceptReceipt({ mailbox, pending: input.pending, storage,
        scope: { localProfileId: local.profileId, localDeviceId: local.deviceId,
          peerProfileId: locator.peerProfileId, requestId: locator.requestId,
          relayId: route.relayId, generationId: route.generationId },
        logicalId: input.logicalId, deviceKey: peerDeviceKey, api, local,
        peer: { profileId: locator.peerProfileId, deviceId: locator.peerDeviceId, publicKey },
        signal, now, withCurrent: work => withCurrent(locator, work),
        requireCurrent: () => requireCurrent(locator) });
    });
  }

  function pollPreacceptEventsPage(input) {
    return run(input, 'send', ({ locator, local, localRoot, mailbox, storage, withCurrent,
      requireCurrent, peerDeviceKey, peerRosterHead, signal }) => {
      if (!deviceIdentity || typeof api.PublicKey?.deserialize !== 'function') return { status: 'unavailable' };
      const raw = Buffer.from(locator.peerSignalPublicKey, 'base64url');
      let publicKey;
      try { publicKey = api.PublicKey.deserialize(raw); }
      catch { return { status: 'unavailable' }; }
      try { if (!Buffer.from(publicKey.serialize()).equals(raw)) return { status: 'unavailable' }; }
      catch { return { status: 'unavailable' }; }
      const route = locator.temporaryRoom ?? locator.route;
      const scope = { localProfileId: local.profileId, localDeviceId: local.deviceId,
        peerProfileId: locator.peerProfileId, peerDeviceId: locator.peerDeviceId,
        relayId: route.relayId, generationId: route.generationId, requestId: locator.requestId };
      const current = () => requireCurrent(locator);
      const fence = work => withCurrent(locator, work);
      return pollPreacceptPage({ mailbox, direction: 'event', cursor: input.cursor ?? null,
        scope, storage, requireCurrent: current, withCurrent: fence, signal, now,
        receive: ({ pending }) => receiveExactPreacceptEvent({ mailbox, pending, storage, scope,
          devices: deviceIdentity, api, local, peer: { profileId: locator.peerProfileId,
            deviceId: locator.peerDeviceId, publicKey }, localRoot, senderRoot: locator.peerRoot,
          peerDeviceKey, peerRosterHead, policy, maximumRequests, signal, now,
          withCurrent: fence, requireCurrent: current }) });
    });
  }

  function pollPreacceptReceiptsPage(input) {
    return run(input, 'receive', ({ locator, local, mailbox, storage, withCurrent,
      requireCurrent, peerDeviceKey, signal }) => {
      if (typeof api.PublicKey?.deserialize !== 'function') return { status: 'unavailable' };
      const raw = Buffer.from(locator.peerSignalPublicKey, 'base64url');
      let publicKey;
      try { publicKey = api.PublicKey.deserialize(raw); }
      catch { return { status: 'unavailable' }; }
      try { if (!Buffer.from(publicKey.serialize()).equals(raw)) return { status: 'unavailable' }; }
      catch { return { status: 'unavailable' }; }
      const route = locator.temporaryRoom ?? locator.route;
      const scope = { localProfileId: local.profileId, localDeviceId: local.deviceId,
        peerProfileId: locator.peerProfileId, peerDeviceId: locator.peerDeviceId,
        requestId: locator.requestId, relayId: route.relayId, generationId: route.generationId };
      const { peerDeviceId: _peerDeviceId, ...outboxScope } = scope;
      const current = () => requireCurrent(locator);
      const fence = work => withCurrent(locator, work);
      return pollPreacceptPage({ mailbox, direction: 'receipt', cursor: input.cursor ?? null,
        scope, storage, requireCurrent: current, withCurrent: fence, signal, now,
        receive: ({ pending, logicalId }) => receiveExactPreacceptReceipt({ mailbox, pending,
          storage, scope: outboxScope, logicalId, deviceKey: peerDeviceKey, api, local,
          peer: { profileId: locator.peerProfileId, deviceId: locator.peerDeviceId, publicKey },
          requireCurrent: current, withCurrent: fence, signal, now }) });
    });
  }

  async function listPendingResolutions({ store, profileId, signal, requireCurrent, cursor }) {
    const identity = await getLocalIdentity(profileId, signal);
    if (signal.aborted || !requireCurrent() || identity?.local?.profileId !== profileId ||
        !isId(identity.local.deviceId) || friendsProfileIdForRoot(identity.localRoot) !== profileId) {
      return { items: [], nextCursor: null };
    }
    return listPendingFriendResolutions({ storage: store, localProfileId: profileId, localDeviceId: identity.local.deviceId,
      nowMs: now(), cursor, includeCrossed: requireSelectedConsentRoute });
  }

  return Object.freeze({ resolveRequest, submitResolution, receiveResolution,
    receivePreacceptEvent, submitStagedPreacceptEvent, receivePreacceptReceipt,
    pollPreacceptEventsPage, pollPreacceptReceiptsPage, listPendingResolutions });
}

module.exports = { createFriendsRequestActions };
