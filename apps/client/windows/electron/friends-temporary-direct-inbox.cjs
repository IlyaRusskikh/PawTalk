'use strict';

const { createHash } = require('node:crypto');
const { processRelayInboxPage } = require('./dm-relay-delivery.cjs');
const { createNativeFriendsDirectInbox } = require('./friends-native-direct-inbox.cjs');
const { listTemporaryConsentsFromTransaction, readCurrentTemporaryConsentFromTransaction } = require('./friends-temporary-consent.cjs');
const { listCurrentTemporarySiblingRoutesFromTransaction } = require('./friends-temporary-sibling-route-store.cjs');

const refreshIntervalMs = 5_000;
const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const scopeKey = ({ serverId, authorityId, relayId, generationId }) => [serverId, authorityId, relayId, generationId].join('.');

function sameRoute(left, right) {
  return left && right && left.origin === right.origin && left.tlsFingerprint === right.tlsFingerprint &&
    left.relayId === right.relayId && left.generationId === right.generationId;
}

function sameBinding(left, right) {
  return left && right && left.digest === right.digest && left.sendRevision === right.sendRevision && left.receiveRevision === right.receiveRevision;
}

function matches(lease, entry) {
  const { context, routeBinding } = lease;
  return context?.temporaryRoom && scopeKey(context.temporaryRoom) === scopeKey(entry.temporaryRoom) &&
    context.localProfileId === entry.profileId && context.localDeviceId === entry.deviceId &&
    context.peerProfileId === entry.peerId && context.peerDeviceId === entry.peerDeviceId &&
    context.route?.relayId === entry.temporaryRoom.relayId && context.route.generationId === entry.temporaryRoom.generationId &&
    sameBinding(routeBinding, entry.expectedRouteBinding);
}

// Schedule polling by opaque room generation. The private physical route is
// available only inside the active connection and peer acquisition.
function createTemporaryFriendsDirectInbox({ api, devices, acquireRoute, postAcceptCandidate,
  clock = Date.now, tick = () => Math.floor(performance.now()) }) {
  if ([acquireRoute, clock, tick].some(value => typeof value !== 'function')) throw new TypeError('Invalid temporary Friends inbox provider');
  const carrier = new WeakMap();
  const handlesRoute = value => carrier.has(value);
  const nativeInbox = createNativeFriendsDirectInbox({ api, devices, temporary: true, clock, subscribeRoutes,
    acquireRoute({ routeCarrier, ...input }) {
      const { connection, entry, route } = carrier.get(routeCarrier) ?? {};
      if (!connection) return null;
      const { lease } = connection;
      if (lease.requireCurrent() !== true || input.requireCurrent() !== true) return null;
      if (matches(lease, entry)) return { ...lease, release() {} };
      return acquireRoute({ ...input, route });
    } });

  function resolvePeer(input) {
    const { entry, route } = carrier.get(input?.route) ?? {};
    const { address } = input ?? {};
    if (!entry || address?.senderProfileId !== entry.peerId || address.senderDeviceId !== entry.peerDeviceId ||
        address.recipientProfileId !== entry.profileId || address.recipientDeviceId !== entry.deviceId) return null;
    return nativeInbox.resolvePeer({ ...input, route, routeCarrier: input.route,
      temporaryRoom: entry.temporaryRoom, expectedRouteBinding: entry.expectedRouteBinding });
  }

  function subscribeRoutes({ profileId, deviceId, storage, signal, requireCurrent, replaceRoutes }) {
    if (![profileId, deviceId].every(isId) || typeof storage?.transaction !== 'function' ||
        !(signal instanceof AbortSignal) || typeof requireCurrent !== 'function' || typeof replaceRoutes !== 'function') {
      throw new TypeError('Invalid temporary Friends inbox subscription');
    }
    let stopped = false;
    let timer;
    let observedAt = 0;
    let observedTick = 0;
    let known = new Map();
    const activeConnections = new Set();
    const live = () => !stopped && !signal.aborted && requireCurrent() === true;

    function release(connection) {
      if (activeConnections.delete(connection)) return connection.lease.release();
    }

    function makeRoute(key, entries, expiresAtMs) {
      const id = 'temporary-' + createHash('sha256').update(key).digest('hex');
      const { relayId, generationId } = entries[0].temporaryRoom;
      const connections = new WeakMap();
      const mayOpen = () => live() && known.get(key)?.route === route;
      const route = Object.freeze({ id, relayId, generationId, expiresAtMs, supportsSelection: false,
        async open(operationSignal) {
          const current = () => mayOpen() && !operationSignal.aborted;
          if (!current()) return null;
          const scopedSignal = AbortSignal.any([signal, operationSignal]);
          for (const entry of entries) {
            let lease;
            try {
              lease = await acquireRoute({ ...entry, storage, signal: scopedSignal, requireCurrent: current });
              if (!lease || !current() || !matches(lease, entry) || lease.requireCurrent() !== true) continue;
              const inbox = lease.mailbox;
              const connection = { lease };
              connections.set(inbox, connection);
              activeConnections.add(connection);
              lease = undefined;
              return inbox;
            } catch {
              if (!current()) return null;
              // Another accepted contact may still authorize this room.
            } finally { lease?.release?.(); }
          }
          return null;
        },
        close(inbox) {
          const connection = connections.get(inbox);
          connections.delete(inbox);
          if (connection) return release(connection);
        },
        processPage({ selected, ...request }) {
          const connection = connections.get(request.inbox);
          const lease = connection?.lease;
          if (selected !== undefined || !lease || !mayOpen() || !lease.requireCurrent()) throw new Error('Temporary Friends inbox authority unavailable');
          const physicalRoute = lease.context.route;
          return processRelayInboxPage({ ...request,
            mayProceed: () => mayOpen() && request.mayProceed() && lease.requireCurrent() === true,
            withHandoff: start => lease.withCurrent(current => {
              if (current() === true && mayOpen()) start();
            }),
            onDeliveryCommitted: () => request.onTextCommitted?.('friends-device-receipt'),
            async resolvePeer(address, operationSignal, fetchIdentity, authenticatedRoute, envelopeId) {
              if (!sameRoute(physicalRoute, authenticatedRoute) || operationSignal.aborted || !mayOpen()) return null;
              const entry = entries.find(candidate => candidate.peerId === address.senderProfileId &&
                candidate.peerDeviceId === address.senderDeviceId);
              if (!entry) return null;
              // The brand is removed after peer resolution. It cannot be
              // supplied by the renderer or copied onto another room route.
              const marker = Object.freeze({ relayId, generationId });
              carrier.set(marker, { connection, entry, route: physicalRoute });
              try { return await request.resolvePeer(address, operationSignal, fetchIdentity, marker, envelopeId); }
              finally { carrier.delete(marker); }
            },
          });
        },
      });
      return route;
    }

    async function refresh() {
      if (!live()) return;
      const nowMs = clock();
      const nowTick = tick();
      if (!isTime(nowMs) || nowMs < observedAt || !Number.isSafeInteger(nowTick) || nowTick < observedTick) {
        known.clear();
        replaceRoutes([]);
        return;
      }
      observedAt = nowMs;
      observedTick = nowTick;
      const groups = await storage.transaction(async tx => {
        const partition = new Map();
        for (const record of await listTemporaryConsentsFromTransaction(tx, { localProfileId: profileId, nowMs })) {
          if (!record.active || record.revoked || record.job.localDeviceId !== deviceId || record.active.expiresAtMs <= nowMs) continue;
          const current = await readCurrentTemporaryConsentFromTransaction(tx, { storage, localProfileId: profileId, entry: record, nowMs });
          if (!current) continue;
          const key = scopeKey(record.binding);
          const group = partition.get(key) ?? [];
          const { sendRevision, receiveRevision, expiresAtMs } = record.active;
          group.push({ profileId, deviceId, peerId: record.job.peerProfileId, peerDeviceId: record.job.peerDeviceId,
            temporaryRoom: record.binding, expectedRouteBinding: { digest: record.offer.digest, sendRevision, receiveRevision }, expiresAtMs });
          partition.set(key, group);
        }
        const siblings = await listCurrentTemporarySiblingRoutesFromTransaction(tx, { storage, localProfileId: profileId,
          localDeviceId: deviceId, nowMs });
        for (const route of siblings) {
          const { temporaryRoom, peerProfileId: peerId, peerDeviceId, digest, sendRevision, receiveRevision, expiresAtMs } = route;
          const key = scopeKey(temporaryRoom);
          const group = partition.get(key) ?? [];
          const samePeer = candidate => candidate.peerId === peerId && candidate.peerDeviceId === peerDeviceId;
          const matching = group.filter(samePeer);
          if (matching.length) {
            // Two independent records for the same recipient must agree, or
            // no arbitrary record may determine this device's inbound scope.
            if (matching.length !== 1 || !sameBinding(matching[0].expectedRouteBinding, route)) {
              const remaining = group.filter(candidate => !samePeer(candidate));
              if (remaining.length) partition.set(key, remaining);
              else partition.delete(key);
            }
          } else {
            group.push({ profileId, deviceId, peerId, peerDeviceId, temporaryRoom,
              expectedRouteBinding: { digest, sendRevision, receiveRevision }, expiresAtMs });
            partition.set(key, group);
          }
        }
        const candidates = postAcceptCandidate ? await postAcceptCandidate.listCandidateRoutesFromTransaction(tx,
          { profileId, deviceId, nowMs }) : [];
        for (const candidate of candidates) {
          const key = scopeKey(candidate.temporaryRoom);
          const group = partition.get(key) ?? [];
          const samePeer = row => row.peerId === candidate.peerId && row.peerDeviceId === candidate.peerDeviceId;
          const matching = group.filter(samePeer);
          if (matching.length) {
            if (matching.length !== 1 || !sameBinding(matching[0].expectedRouteBinding, candidate.expectedRouteBinding)) {
              const remaining = group.filter(row => !samePeer(row));
              if (remaining.length) partition.set(key, remaining);
              else partition.delete(key);
            }
          } else {
            group.push(candidate);
            partition.set(key, group);
          }
        }
        return partition;
      });
      if (!live()) return;
      const next = new Map();
      for (const [key, entries] of groups) {
        const signature = JSON.stringify(entries);
        const previous = known.get(key);
        const expiresAtMs = nowTick + Math.max(...entries.map(entry => entry.expiresAtMs)) - nowMs;
        const same = previous?.signature === signature && previous.route.expiresAtMs > nowTick;
        next.set(key, same ? previous : { signature, route: makeRoute(key, entries, expiresAtMs) });
      }
      known = next;
      replaceRoutes([...known.values()].map(({ route }) => route));
    }

    function schedule() {
      void refresh().catch(() => {
        if (!live()) return;
        known.clear();
        replaceRoutes([]);
      }).finally(() => {
        if (live()) timer = setTimeout(schedule, refreshIntervalMs);
      });
    }
    function stop() {
      if (stopped) return;
      stopped = true;
      known.clear();
      clearTimeout(timer);
      signal.removeEventListener('abort', stop);
      for (const connection of activeConnections) release(connection);
    }
    signal.addEventListener('abort', stop, { once: true });
    schedule();
    return stop;
  }

  return Object.freeze({ getDeviceId: nativeInbox.getDeviceId, subscribeRoutes, resolvePeer, handlesRoute });
}

module.exports = { createTemporaryFriendsDirectInbox };
