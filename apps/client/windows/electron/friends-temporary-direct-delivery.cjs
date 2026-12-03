'use strict';

const { readFriendsRelaySelectionFromTransaction } = require('./friends-relay-selections.cjs');
const { readTemporaryTextPacketBindingFromTransaction } = require('./friends-native-direct-outbox.cjs');
const { listTemporaryConsentsFromTransaction, readCurrentTemporaryConsentFromTransaction } = require('./friends-temporary-consent.cjs');

const unavailable = Object.freeze({ status: 'unavailable' });
class TemporarySelectionChanged extends Error {}

async function hasTemporaryTextSelectionFromTransaction(tx, { storage, localProfileId, localDeviceId, peerProfileId, nowMs }) {
  const entries = await listTemporaryConsentsFromTransaction(tx, { localProfileId, nowMs });
  let selected = false;
  for (const entry of entries) {
    if (!entry.active || entry.revoked || entry.job.localDeviceId !== localDeviceId || entry.job.peerProfileId !== peerProfileId) continue;
    if (!await readCurrentTemporaryConsentFromTransaction(tx, { storage, localProfileId, entry, nowMs })) continue;
    if (selected) return false;
    selected = true;
  }
  return selected;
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
    const selectTemporary = await store.transaction(async tx => !(await preferred(tx)).route &&
      hasTemporaryTextSelectionFromTransaction(tx, { storage: store, ...scope, nowMs: clock() }));
    if (!live()) return unavailable;
    if (!selectTemporary) return primary.stage(input);

    // The writer serializes a concurrently selected persistent route with
    // the initial packet. A staged packet always retains its original scope.
    const guard = source => ({ transaction: (work, beforeCommit) => source.transaction(async tx => {
      if (!live() || (await preferred(tx)).route) throw new TemporarySelectionChanged();
      return work(tx);
    }, beforeCommit) });
    try {
      return await temporary.stage({ ...input, store: { ...guard(store), delivery: bind => guard(store.delivery(bind)) } });
    } catch (error) {
      if (error instanceof TemporarySelectionChanged) return unavailable;
      throw error;
    }
  }

  return {
    stage,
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

module.exports = { bindTemporaryFriendsDelivery, hasTemporaryTextSelectionFromTransaction };
