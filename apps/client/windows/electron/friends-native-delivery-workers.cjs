'use strict';

const { maxFriendsDirectRoutes } = require('./friends-consent-revocations.cjs');
const { readStandbyPacketDigest } = require('./dm-standby-packet.cjs');

// Select transport by the persisted packet binding, never by the result of a
// failed primary attempt. Both route sources share the existing inbox pool.
function bindFriendsStandbyDelivery({ outbox, inbox, standby }) {
  if (!standby) return { outbox, inbox };
  return {
    outbox: Object.freeze({ ...outbox, async resolveRoute(address, signal, options) {
      const { storage, requireCurrent } = options ?? {};
      if (signal?.aborted || requireCurrent?.() !== true || typeof storage?.transaction !== 'function') return null;
      const digest = await storage.transaction(tx => readStandbyPacketDigest(tx, address));
      if (signal?.aborted || requireCurrent() !== true) return null;
      return digest === null ? outbox.resolveRoute(address, signal, options) : standby.resolveOutboxRoute(address, digest, signal, options);
    } }),
    inbox: Object.freeze({ ...inbox, subscribeRoutes(input) {
      const { storage, requireCurrent, replaceRoutes } = input;
      if (typeof storage?.transaction !== 'function' || typeof requireCurrent !== 'function') return inbox.subscribeRoutes(input);
      let primary = [], reserve = [];
      const publish = () => replaceRoutes(primary.concat(reserve).slice(0, maxFriendsDirectRoutes));
      const unsubscribe = inbox.subscribeRoutes({ ...input, replaceRoutes(routes) { primary = routes; publish(); } });
      const stopReserve = standby.subscribeRoutes({ ...input, replaceRoutes(routes) { reserve = routes; publish(); } });
      return () => { unsubscribe(); stopReserve(); };
    } }),
  };
}

module.exports = { bindFriendsStandbyDelivery };
