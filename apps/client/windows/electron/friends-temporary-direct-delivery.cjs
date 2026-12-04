'use strict';

const { readFriendsRelaySelectionFromTransaction } = require('./friends-relay-selections.cjs');
const { readTemporaryTextPacketBindingFromTransaction } = require('./friends-native-direct-outbox.cjs');
const { readTemporaryIncomingRoom } = require('./friends-first-contact-inbox.cjs');
const { listPendingFriendsTextFromTransaction } = require('./friends-pending-text.cjs');
const { listTemporaryConsentsFromTransaction, readCurrentTemporaryConsentFromTransaction } = require('./friends-temporary-consent.cjs');
const { listCurrentTemporarySiblingRoutesFromTransaction } = require('./friends-temporary-sibling-route-store.cjs');

const unavailable = Object.freeze({ status: 'unavailable' });
class TemporarySelectionChanged extends Error {}

async function readTemporaryTextSelectionFromTransaction(tx, { storage, localProfileId, localDeviceId, peerProfileId, nowMs }) {
  const entries = await listTemporaryConsentsFromTransaction(tx, { localProfileId, nowMs });
  let selected = null;
  const devices = new Set();
  for (const entry of entries) {
    if (!entry.active || entry.revoked || entry.job.localDeviceId !== localDeviceId || entry.job.peerProfileId !== peerProfileId) continue;
    if (!await readCurrentTemporaryConsentFromTransaction(tx, { storage, localProfileId, entry, nowMs })) continue;
    const room = readTemporaryIncomingRoom(entry.binding);
    if (!room || devices.has(entry.job.peerDeviceId) ||
        (selected && Object.keys(room).some(field => selected[field] !== room[field]))) return null;
    devices.add(entry.job.peerDeviceId);
    selected = room;
  }
  const siblings = await listCurrentTemporarySiblingRoutesFromTransaction(tx, { storage, localProfileId, localDeviceId, peerProfileId, nowMs });
  for (const route of siblings) {
    const room = route.temporaryRoom;
    if (devices.has(route.peerDeviceId) || (selected && Object.keys(room).some(field => selected[field] !== room[field]))) return null;
    devices.add(route.peerDeviceId);
    selected = room;
  }
  return selected;
}

async function matchesTemporaryTextSelection(tx, scope, room) {
  const selected = await readTemporaryTextSelectionFromTransaction(tx, scope);
  return selected !== null && Object.keys(selected).every(field => selected[field] === room[field]);
}

function bindTemporaryFriendsDelivery({ primary, temporary, temporaryInbox, clock = Date.now }) {
  const { outbox, inbox } = primary;
  if (!outbox || !inbox || typeof primary.stage !== 'function') return {};

  async function stage(input) {
    const { store, profileId, peerId, signal, requireCurrent } = input;
    if (input.replyTo !== undefined) return primary.stage(input);
    const live = () => !signal?.aborted && requireCurrent() === true;
    if (!live()) return unavailable;
    const deviceId = await temporary.outbox.getDeviceId({ profileId, signal });
    if (!deviceId || !live()) return unavailable;
    const scope = { localProfileId: profileId, localDeviceId: deviceId, peerProfileId: peerId };
    const preferred = tx => readFriendsRelaySelectionFromTransaction(tx, scope);
    const { temporaryRoom, hasBoundIntent } = await store.transaction(async tx => {
      const intents = await listPendingFriendsTextFromTransaction(tx, { localProfileId: profileId });
      const hasBoundIntent = intents.some(intent => intent.temporaryRoom && intent.messageId === input.messageId);
      const temporaryRoom = (await preferred(tx)).route ? null :
        await readTemporaryTextSelectionFromTransaction(tx, { storage: store, ...scope, nowMs: clock() });
      return { temporaryRoom, hasBoundIntent };
    });
    if (!live()) return unavailable;
    if (!temporaryRoom) return hasBoundIntent ? unavailable : primary.stage(input);

    // The writer serializes a concurrently selected persistent route with
    // the initial packet. A staged packet always retains its original scope.
    const guard = source => ({ transaction: (work, beforeCommit) => source.transaction(async tx => {
      if (!live() || (await preferred(tx)).route) throw new TemporarySelectionChanged();
      return work(tx);
    }, beforeCommit) });
    try {
      return await temporary.stage({ ...input, temporaryRoom, store: { ...guard(store), delivery: bind => guard(store.delivery(bind)) },
        verifyTemporaryRoom: (tx, room, localDeviceId, nowMs) => matchesTemporaryTextSelection(tx, {
          storage: store, ...scope, localDeviceId, nowMs,
        }, room) });
    } catch (error) {
      if (error instanceof TemporarySelectionChanged) return unavailable;
      throw error;
    }
  }

  async function processPendingText({ after, ...input }) {
    const persistent = await primary.processPendingText?.({ ...input, after: after?.persistent });
    const room = await temporary.processPendingText({ ...input, after: after?.room,
      verifyTemporaryRoom: (tx, selected, localDeviceId, peerProfileId, nowMs) => matchesTemporaryTextSelection(tx, {
        storage: input.storage, localProfileId: input.profileId, localDeviceId, peerProfileId, nowMs,
      }, selected),
    });
    const expired = (persistent?.expired ?? 0) + (room.expired ?? 0);
    return { committed: (persistent?.committed ?? 0) + room.committed, ...(expired > 0 && { expired }),
      ...(room.updated > 0 && { updated: room.updated }),
      after: { persistent: persistent?.after, room: room.after } };
  }

  return {
    stage,
    ...(typeof temporary.processPendingText === 'function' && { processPendingText }),
    outbox: Object.freeze({ ...outbox, async resolveRoute(address, signal, options) {
      const { storage, requireCurrent } = options ?? {};
      if (signal?.aborted || requireCurrent?.() !== true || typeof storage?.transaction !== 'function') return null;
      const binding = await storage.transaction(tx => readTemporaryTextPacketBindingFromTransaction(tx, address));
      if (signal?.aborted || requireCurrent() !== true) return null;
      const selected = binding ? temporary.outbox : outbox;
      return selected.resolveRoute(address, signal, options);
    } }),
    inbox: Object.freeze({ ...inbox,
      resolvePeer(input) {
        return (temporaryInbox.handlesRoute(input.route) ? temporaryInbox : inbox).resolvePeer(input);
      },
      async subscribeRoutes(input) {
        let publicRoutes = [], roomRoutes = [];
        let stopped = false;
        const publish = () => {
          if (!stopped && !input.signal.aborted) input.replaceRoutes(publicRoutes.concat(roomRoutes));
        };
        const unsubscribe = await inbox.subscribeRoutes({ ...input, replaceRoutes(routes) { publicRoutes = routes; publish(); } });
        try {
          const stopRooms = await temporaryInbox.subscribeRoutes({ ...input, replaceRoutes(routes) { roomRoutes = routes; publish(); } });
          return () => { stopped = true; unsubscribe?.(); stopRooms?.(); };
        } catch (error) {
          stopped = true;
          unsubscribe?.();
          throw error;
        }
      },
    }),
  };
}

module.exports = { bindTemporaryFriendsDelivery, readTemporaryTextSelectionFromTransaction };
