'use strict';

const { openRelayMailbox } = require('./dm-relay-mailbox.cjs');
const { readDMLocalSignalRegistration } = require('./dm-signal-binding.cjs');
const { processFirstContactInboxPage } = require('./friends-first-contact-receive.cjs');
const { processEarlyOpaquePage } = require('./friends-first-contact-opaque-page.cjs');
const { acquireNativeFriendsRequestRoute } = require('./friends-native-request-route.cjs');
const { acquireTemporaryRoomRoute } = require('./friends-local-relay-route.cjs');
const { FriendsRelayAdmissions } = require('./friends-relay-admissions.cjs');
const { publishNativeFriendsPreKey } = require('./friends-native-prekey-publication.cjs');
const { createLocalLifecycleOriginProvider } = require('./friends-lifecycle-origin-provider.cjs');

const requestReceiveScope = 2;
const pagesBeforeRotation = 4;

async function createNativeFriendsFirstContactReceiver({ identity, devices, rosters, membership, api, storage, profileId, signal, temporaryRoute,
  listTemporaryRoutes, requireCurrent, policy, maximumRequests, authorizePending, ordinaryPreKeys, clock = Date.now, openTLS,
  openMailbox = openRelayMailbox, processPage = processFirstContactInboxPage, publishPreKey = publishNativeFriendsPreKey,
  acquireRoute = acquireNativeFriendsRequestRoute, receivePreacceptEvent,
  diagnose }) {
  const report = (stage, code) => {
    const safeCode = typeof code === 'string' && /^[A-Za-z0-9_-]{1,64}$/.test(code) ? code : 'unknown';
    try { diagnose?.(stage, safeCode); } catch { /* QA observation must not affect delivery. */ }
  };
  let closed = false;
  const live = () => !closed && !signal?.aborted && requireCurrent() === true;
  if (!live()) return null;
  const root = await identity.get();
  if (root?.profileId !== profileId || !live()) return null;
  const device = await devices.get(profileId);
  if (device?.profileId !== profileId || !live()) return null;
  const address = { profileId, deviceId: device.deviceId };
  const registrationId = await storage.transaction(tx => readDMLocalSignalRegistration(tx, address));
  if (!live()) return null;
  const local = { ...address, registrationId };
  const recordLifecycleOrigin = typeof devices.signLifecycleOrigin === 'function' &&
    typeof rosters?.readStoredProof === 'function'
    ? createLocalLifecycleOriginProvider({ storage, rosters, deviceIdentity: devices,
      readIdentity: () => identity.get(), localDeviceId: device.deviceId }) : undefined;
  const admissions = new FriendsRelayAdmissions({ storage, profileId, clock });
  const selectedRoom = membership && temporaryRoute && Object.freeze({ serverId: temporaryRoute.serverId,
    expected: Object.freeze({ ...temporaryRoute.expected }) });
  let temporaryPending = [];
  let publicTurnPending = false;
  let admissionCursor = null;
  let routes = [];
  let active;
  let polling = false;

  function disconnect() {
    const session = active;
    active = undefined;
    if (!session) return;
    try { session.mailbox.close(); } finally { session.lease.release(); }
  }

  async function openRoute(route, room) {
    const receptionDeadline = room?.validUntilMs ?? Infinity;
    const currentReception = () => live() && clock() < receptionDeadline;
    const lease = room ? await acquireTemporaryRoomRoute({ ...room, identity, devices, rosters, membership, storage,
      profileId, deviceId: local.deviceId, requireCurrent: currentReception, signal, clock, openTLS }) :
      await acquireRoute({ identity, devices, rosters, storage, route,
        profileId, localDeviceId: local.deviceId, receive: true, requireCurrent: live, signal, clock });
    if (!lease) return null;
    const selected = room ? lease.route : route;
    const { origin, relayId, generationId, tlsFingerprint: fingerprint } = selected;
    const relaySignal = room ? lease.signal : lease.policySignal ? AbortSignal.any([signal, lease.policySignal].filter(Boolean)) : signal;
    const relayTLS = room ? lease.openTLS : openTLS;
    let mailbox;
    try {
      mailbox = await openMailbox({ origin, signal: relaySignal,
        ...(relayTLS && { openTLS: relayTLS }),
        expected: { ...address, relayId, generationId, fingerprint, rosterHead: lease.rosterHead, scopes: requestReceiveScope },
        signChallenge: lease.signChallenge,
        withHandshakeSend: start => lease.withCurrent(current => { if (current()) start(); }),
      });
      if (!lease.requireCurrent()) {
        report('route-stale', 'AUTHORITY');
        mailbox.close();
        lease.release();
        return null;
      }
      return { mailbox, lease, cursor: null, opaqueCursor: null, pages: 0, nextPreKeyAtMs: 0, route: selected, signal: room ? relaySignal : signal,
        expiresAtMs: Math.min(lease.expiresAtMs, receptionDeadline),
        withLocal: room ? lease.withAuthority : lease.withCurrent,
        ...(room && { preKeyRoom: Object.freeze({ endpointId: lease.endpointId, relayId, generationId }),
          temporaryRoom: Object.freeze({ serverId: room.serverId, authorityId: lease.authorityId, relayId, generationId }) }) };
    } catch (error) {
      report('route-error', error?.code ?? error?.name ?? 'unknown');
      mailbox?.close();
      lease.release();
      throw error;
    }
  }

  const hasRoutes = () => routes.length > 0 || admissionCursor !== null || publicTurnPending || temporaryPending.length > 0;
  const hasMore = () => Boolean(active || hasRoutes());
  const loadRoomChoices = () => membership && listTemporaryRoutes
    ? listTemporaryRoutes({ deviceId: local.deviceId, nowMs: clock(), requireCurrent: live })
    : selectedRoom ? [selectedRoom] : [];

  async function poll() {
    if (!live() || polling) return { committed: 0, more: false };
    polling = true;
    let committed = 0;
    try {
      if (!hasMore()) {
        temporaryPending = await loadRoomChoices();
        if (!live()) return { committed, more: false };
      }
      if (!active && temporaryPending.length && !publicTurnPending) {
        publicTurnPending = true;
        active = await openRoute(undefined, temporaryPending.shift());
      }
      if (!active) {
        publicTurnPending = false;
        if (routes.length === 0) {
          const page = await admissions.listCurrentRoutes({ deviceId: local.deviceId, cursor: admissionCursor, requireCurrent: live, signal });
          if (!page || !live()) return { committed, more: false };
          routes = page.routes;
          admissionCursor = page.nextCursor;
          report('routes', routes.length ? 'available' : 'empty');
        }
        if (routes.length) {
          active = await openRoute(routes.shift());
          report('route-open', active ? 'ready' : 'unavailable');
        }
      }
      if (!live()) {
        disconnect();
        return { committed, more: false };
      }
      if (!active) return { committed, more: hasMore() };
      const { mailbox, lease, cursor, route, signal: relaySignal, withLocal, temporaryRoom, preKeyRoom, expiresAtMs } = active;
      let knownOpaque = [];
      if (mailbox.supportsPreacceptEvents) {
        const selected = active;
        const withSend = start => withLocal(requireAuthority => {
          if (!requireAuthority() || !lease.requireCurrent()) return false;
          start();
          return true;
        });
        const opaque = await processEarlyOpaquePage({ mailbox, storage,
          localProfileId: local.profileId, localDeviceId: local.deviceId,
          localDeviceKey: device.deviceKey,
          relayId: route.relayId, generationId: route.generationId,
          receiveKnown: typeof receivePreacceptEvent === 'function',
          cursor: selected.opaqueCursor, signal: relaySignal, withSend,
          requireCurrent: lease.requireCurrent, now: clock });
        if (active !== selected || !live()) return { committed: 0, more: false };
        selected.opaqueCursor = opaque.nextCursor;
        knownOpaque = opaque.known;
      }
      if (ordinaryPreKeys && clock() >= active.nextPreKeyAtMs) {
        const session = active;
        let complete = true;
        for (let slot = 0; slot < ordinaryPreKeys.pairsPerRelay && live(); slot++) {
          // A publication failure leaves the local pair staged for retry
          // and still allows the receiver to try its already queued packets.
          // Continue checking while the cursor is open: a failed publication
          // or an expired/claimed pair must not strand a quiet route.
          const published = await publishPreKey({ api, devices, storage, local, route, mailbox, lease, signal: relaySignal,
            temporaryRoom: preKeyRoom,
            lifetimeMs: ordinaryPreKeys.lifetimeMs, slot, clock }).catch(() => false);
          if (!published) { complete = false; break; }
        }
        if (active === session && live()) {
          session.nextPreKeyAtMs = clock() + (complete
            ? Math.min(10_000, Math.max(1_000, Math.floor(ordinaryPreKeys.lifetimeMs / 3))) : 5_000);
        }
      }
      const result = await processPage({ mailbox, local, localRoot: root.profileKey, storage, rosters, devices, api,
        recordLifecycleOrigin, localRosterHead: lease.rosterHead,
        cursor, signal: relaySignal, leaseExpiresAtMs: expiresAtMs, requireCurrent: lease.requireCurrent, withLocal,
        ...(temporaryRoom && { temporaryRoom }),
        policy, maximumRequests, authorizePending, now: clock, onCommitted() { committed++; } });
      report('page', result.committed ? 'committed' : result.rejected ? 'rejected' :
        result.deferred ? 'deferred' : result.duplicate ? 'duplicate' : result.ackDeferred ? 'ack-deferred' : 'empty');
      if (live() && active && result.nextCursor !== null && !result.ackDeferred && !knownOpaque.length) {
        active.pages++;
        // A Relay may always return another page. Give other known
        // admissions a turn, then reconnect without the retired cursor.
        if (active.pages % pagesBeforeRotation === 0 && !temporaryRoom && listTemporaryRoutes && !hasRoutes()) {
          temporaryPending = await loadRoomChoices();
          if (!live() || !active) return { committed: 0, more: false };
        }
        if (active.pages >= pagesBeforeRotation && hasRoutes()) disconnect();
        else active.cursor = result.nextCursor;
      } else disconnect();
      // The exact stock action acquires its own current route. Release this
      // connection first so one receiver never exceeds the Relay budget.
      if (knownOpaque.length && typeof receivePreacceptEvent === 'function' && live()) {
        disconnect();
        for (const pending of knownOpaque) {
          if (!live()) break;
          await receivePreacceptEvent({ store: storage, profileId: local.profileId,
            peerId: pending.senderId, requestId: pending.requestId, pending,
            signal, requireCurrent: live });
        }
      }
    } catch (error) {
      report('poll-error', error?.code ?? error?.name ?? 'unknown');
      disconnect();
      // A failed Relay must leave later routes in the sweep reachable.
      // On the last route the outer job uses its bounded failure backoff.
      if (!committed && !hasMore() && live()) throw error;
    } finally {
      polling = false;
    }
    return { committed: live() ? committed : 0, more: live() && hasMore() };
  }

  return Object.freeze({ poll, close() {
    closed = true;
    routes = [];
    temporaryPending = [];
    publicTurnPending = false;
    admissionCursor = null;
    disconnect();
  } });
}

module.exports = { createNativeFriendsFirstContactReceiver };
