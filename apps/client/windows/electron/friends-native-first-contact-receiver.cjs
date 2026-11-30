'use strict';

const { openRelayMailbox } = require('./dm-relay-mailbox.cjs');
const { readDMLocalSignalRegistration } = require('./dm-signal-binding.cjs');
const { processFirstContactInboxPage } = require('./friends-first-contact-receive.cjs');
const { acquireNativeFriendsRequestRoute } = require('./friends-native-request-route.cjs');
const { FriendsRelayAdmissions } = require('./friends-relay-admissions.cjs');
const { publishNativeFriendsPreKey } = require('./friends-native-prekey-publication.cjs');

const requestReceiveScope = 2;
const pagesBeforeRotation = 4;

async function createNativeFriendsFirstContactReceiver({ identity, devices, rosters, api, storage, profileId, signal,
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

  async function openRoute(route) {
    const lease = await acquireNativeFriendsRequestRoute({ identity, devices, rosters, storage, route,
      profileId, localDeviceId: local.deviceId, receive: true, requireCurrent: live, signal, clock });
    if (!lease) return null;
    const { origin, relayId, generationId, tlsFingerprint: fingerprint } = route;
    let mailbox;
    try {
      mailbox = await openMailbox({ origin, signal: lease.policySignal ? AbortSignal.any([signal, lease.policySignal].filter(Boolean)) : signal,
        ...(openTLS && { openTLS }),
        expected: { ...address, relayId, generationId, fingerprint, rosterHead: lease.rosterHead, scopes: requestReceiveScope },
        signChallenge: lease.signChallenge,
        withHandshakeSend: start => lease.withCurrent(current => { if (current()) start(); }),
      });
      if (!lease.requireCurrent()) {
        mailbox.close();
        lease.release();
        return null;
      }
      return { mailbox, lease, cursor: null, pages: 0, route };
    } catch (error) {
      mailbox?.close();
      lease.release();
      throw error;
    }
  }

  const hasMore = () => Boolean(active || routes.length || admissionCursor !== null);

  async function poll() {
    if (!live() || polling) return { committed: 0, more: false };
    polling = true;
    let committed = 0;
    try {
      if (!active && routes.length === 0) {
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
      const { mailbox, lease, cursor, route } = active;
      if (ordinaryPreKeys && cursor === null) {
        for (let slot = 0; slot < ordinaryPreKeys.pairsPerRelay && live(); slot++) {
          // A publication failure leaves the local pair staged for retry
          // and still allows the receiver to try its already queued packets.
          const published = await publishNativeFriendsPreKey({ api, devices, storage, local, route, mailbox, lease, signal,
            lifetimeMs: ordinaryPreKeys.lifetimeMs, slot, clock }).catch(() => false);
          if (!published) break;
        }
      }
      const result = await processPage({ mailbox, local, localRoot: root.profileKey, storage, rosters, api,
        cursor, signal, leaseExpiresAtMs: lease.expiresAtMs, requireCurrent: lease.requireCurrent, withLocal: lease.withCurrent,
        policy, maximumRequests, authorizePending, now: clock, onCommitted() { committed++; } });
      if (live() && active && result.nextCursor !== null && !result.ackDeferred) {
        active.pages++;
        // A Relay may always return another page. Give other known
        // admissions a turn, then reconnect without the retired cursor.
        if (active.pages >= pagesBeforeRotation && (routes.length || admissionCursor !== null)) disconnect();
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
    admissionCursor = null;
    disconnect();
  } });
}

module.exports = { createNativeFriendsFirstContactReceiver };
