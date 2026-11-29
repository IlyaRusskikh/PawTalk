'use strict';

const { createHash } = require('node:crypto');
const { firstContactReturnBinding, readFirstContactReturnFromTransaction } = require('./friends-first-contact-return.cjs');
const { createNativeFriendsDirectInbox } = require('./friends-native-direct-inbox.cjs');
const { createNativeFriendsDirectOutbox } = require('./friends-native-direct-outbox.cjs');

const maxInboxRoutes = 16;
const tick = () => Math.floor(performance.now());
const peerKey = (profileId, peerId) => profileId + '.' + peerId;
const routeKey = ({ origin, relayId, generationId, tlsFingerprint }) =>
  createHash('sha256').update(JSON.stringify([origin, relayId, generationId, tlsFingerprint])).digest('hex');

// An active lookup selects a candidate only. Each operation reacquires the
// native consent authority and the authenticated first-contact Signal pin.
function createNativeFriendsDirectMessaging({ api, devices, consent, textTTL, clock = Date.now }) {
  const entries = new Map();
  const subscribers = new Set();
  const boundSignals = new WeakSet();

  function isCurrent(entry) {
    const now = clock();
    return !entry.leaseSignal.aborted && entry.requireCurrent() === true &&
      now >= entry.snapshot.observedAtMs && now < entry.snapshot.expiresAtMs && tick() < entry.expiresAtTick &&
      entries.get(peerKey(entry.snapshot.context.localProfileId, entry.snapshot.context.peerProfileId)) === entry;
  }

  async function acquireRoute({ profileId, peerId, peerDeviceId, route, signal, requireCurrent = () => true, isolatedInbox = false }) {
    signal.throwIfAborted();
    const entry = entries.get(peerKey(profileId, peerId));
    if (!entry) return null;
    const { snapshot, storage, leaseSignal } = entry;
    const { context, binding } = snapshot;
    const live = () => !signal.aborted && requireCurrent() === true && isCurrent(entry);
    if (!live() || (peerDeviceId !== undefined && peerDeviceId !== context.peerDeviceId) ||
        (route !== undefined && routeKey(route) !== routeKey(context.route))) return null;
    const authority = await consent.authorize({ operation: 'lookup', context, binding, storage,
      signal: isolatedInbox ? signal : leaseSignal, requireCurrent: live });
    if (!authority) return null;

    let transferred = false;
    try {
      if (authority.binding !== binding || !live() || !authority.requireCurrent()) return null;
      const readLocator = () => storage.transaction(async tx => {
        const locator = await readFirstContactReturnFromTransaction(tx, context, clock());
        if (!locator || locator.peerDeviceId !== context.peerDeviceId || firstContactReturnBinding(locator) !== context.returnBinding) return null;
        return locator.peerSignalPublicKey;
      });
      const pin = await authority.withCurrent(readLocator);
      if (!pin || !live() || !authority.requireCurrent()) return null;
      const expiresAtMs = Math.min(snapshot.expiresAtMs, authority.expiresAtMs);
      const current = () => live() && clock() < expiresAtMs && authority.requireCurrent() === true;
      transferred = true;
      return { context, mailbox: authority.mailbox, pin, expiresAtMs, requireCurrent: current,
        withCurrent: work => authority.withCurrent(async () => {
          if (!current() || await readLocator() !== pin || !current()) return null;
          return work();
        }) };
    } finally {
      if (isolatedInbox && !transferred) authority.mailbox.close();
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
      const key = routeKey(entry.snapshot.context.route);
      const existing = groups.get(key);
      groups.set(key, Math.max(existing ?? 0, entry.expiresAtTick));
    }
    const routes = new Map();
    for (const [id, expiresAtMs] of [...groups].slice(0, maxInboxRoutes)) {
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
      routes.set(id, { id, expiresAtMs, open });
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

  function onActiveSnapshot({ snapshot, storage, leaseSignal, requireCurrent }) {
    const now = clock();
    if (!leaseSignal || leaseSignal.aborted || requireCurrent() !== true || !storage ||
        snapshot?.status !== 'active-snapshot' || now < snapshot.observedAtMs || now >= snapshot.expiresAtMs) return;
    const key = peerKey(snapshot.context.localProfileId, snapshot.context.peerProfileId);
    const previous = entries.get(key);
    if (previous?.leaseSignal === leaseSignal && previous.snapshot.binding === snapshot.binding &&
        previous.snapshot.sendRevision === snapshot.sendRevision && previous.snapshot.receiveRevision === snapshot.receiveRevision &&
        previous.snapshot.expiresAtMs === snapshot.expiresAtMs) return;
    if (!boundSignals.has(leaseSignal)) {
      boundSignals.add(leaseSignal);
      leaseSignal.addEventListener('abort', () => {
        for (const [key, entry] of entries) if (entry.leaseSignal === leaseSignal) entries.delete(key);
        for (const subscriber of subscribers) refresh(subscriber);
      }, { once: true });
    }
    entries.set(key, { snapshot, storage, leaseSignal, requireCurrent, expiresAtTick: tick() + snapshot.expiresAtMs - now });
    for (const subscriber of subscribers) refresh(subscriber);
  }

  return Object.freeze({ acceptedConsent: Object.freeze({ ...consent, onActiveSnapshot }),
    ...createNativeFriendsDirectOutbox({ api, devices, acquireRoute, textTTL, clock }),
    inbox: createNativeFriendsDirectInbox({ api, devices, acquireRoute, subscribeRoutes, clock }) });
}

module.exports = { createNativeFriendsDirectMessaging };
