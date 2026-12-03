'use strict';

const { openRelayMailbox } = require('./dm-relay-mailbox.cjs');
const { readDMLocalSignalRegistration } = require('./dm-signal-binding.cjs');
const { processFirstContactInboxPage } = require('./friends-first-contact-receive.cjs');
const { acquireNativeFriendsRequestRoute } = require('./friends-native-request-route.cjs');
const { acquireTemporaryRoomRoute } = require('./friends-local-relay-route.cjs');
const { FriendsRelayAdmissions } = require('./friends-relay-admissions.cjs');
const { publishNativeFriendsPreKey } = require('./friends-native-prekey-publication.cjs');

const requestReceiveScope = 2;
const pagesBeforeRotation = 4;

async function createNativeFriendsFirstContactReceiver({ identity, devices, rosters, membership, api, storage, profileId, signal, temporaryRoute,
  requireCurrent, policy, maximumRequests, authorizePending, ordinaryPreKeys, clock = Date.now, openTLS,
  openMailbox = openRelayMailbox, processPage = processFirstContactInboxPage }) {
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
  const admissions = new FriendsRelayAdmissions({ storage, profileId, clock });
  const selectedRoom = membership && temporaryRoute && Object.freeze({ serverId: temporaryRoute.serverId,
    expected: Object.freeze({ ...temporaryRoute.expected }) });
  let temporaryPending = Boolean(selectedRoom);
  let publicTurnPending = temporaryPending;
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
    const lease = room ? await acquireTemporaryRoomRoute({ ...room, identity, devices, rosters, membership, storage,
      profileId, deviceId: local.deviceId, requireCurrent: live, signal, clock, openTLS }) :
      await acquireNativeFriendsRequestRoute({ identity, devices, rosters, storage, route,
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
        mailbox.close();
        lease.release();
        return null;
      }
      return { mailbox, lease, cursor: null, pages: 0, route: selected, signal: room ? relaySignal : signal,
        withLocal: room ? lease.withAuthority : lease.withCurrent,
        ...(room && { preKeyRoom: Object.freeze({ endpointId: lease.endpointId, relayId, generationId }),
          temporaryRoom: Object.freeze({ serverId: room.serverId, authorityId: lease.authorityId, relayId, generationId }) }) };
    } catch (error) {
      mailbox?.close();
      lease.release();
      throw error;
    }
  }

  const hasRoutes = () => routes.length > 0 || admissionCursor !== null || publicTurnPending || temporaryPending;
  const hasMore = () => Boolean(active || hasRoutes());

  async function poll() {
    if (!live() || polling) return { committed: 0, more: false };
    polling = true;
    let committed = 0;
    try {
      if (!hasMore()) {
        temporaryPending = Boolean(selectedRoom);
        publicTurnPending = temporaryPending;
      }
      if (!active && temporaryPending) {
        temporaryPending = false;
        active = await openRoute(undefined, selectedRoom);
      }
      if (!active && routes.length === 0) {
        publicTurnPending = false;
        const page = await admissions.listCurrentRoutes({ deviceId: local.deviceId, cursor: admissionCursor, requireCurrent: live, signal });
        if (!page || !live()) return { committed, more: false };
        routes = page.routes;
        admissionCursor = page.nextCursor;
      }
      if (!active && routes.length) active = await openRoute(routes.shift());
      if (!live()) {
        disconnect();
        return { committed, more: false };
      }
      if (!active) return { committed, more: hasMore() };
      const { mailbox, lease, cursor, route, signal: relaySignal, withLocal, temporaryRoom, preKeyRoom } = active;
      if (ordinaryPreKeys && cursor === null) {
        for (let slot = 0; slot < ordinaryPreKeys.pairsPerRelay && live(); slot++) {
          // A publication failure leaves the local pair staged for retry
          // and still allows the receiver to try its already queued packets.
          const published = await publishNativeFriendsPreKey({ api, devices, storage, local, route, mailbox, lease, signal: relaySignal,
            temporaryRoom: preKeyRoom,
            lifetimeMs: ordinaryPreKeys.lifetimeMs, slot, clock }).catch(() => false);
          if (!published) break;
        }
      }
      const result = await processPage({ mailbox, local, localRoot: root.profileKey, storage, rosters, api,
        cursor, signal: relaySignal, leaseExpiresAtMs: lease.expiresAtMs, requireCurrent: lease.requireCurrent, withLocal,
        ...(temporaryRoom && { temporaryRoom }),
        policy, maximumRequests, authorizePending, now: clock, onCommitted() { committed++; } });
      if (live() && active && result.nextCursor !== null && !result.ackDeferred) {
        active.pages++;
        // A Relay may always return another page. Give other known
        // admissions a turn, then reconnect without the retired cursor.
        if (active.pages >= pagesBeforeRotation && hasRoutes()) disconnect();
        else active.cursor = result.nextCursor;
      } else disconnect();
    } catch (error) {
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
    temporaryPending = false;
    publicTurnPending = false;
    admissionCursor = null;
    disconnect();
  } });
}

module.exports = { createNativeFriendsFirstContactReceiver };
