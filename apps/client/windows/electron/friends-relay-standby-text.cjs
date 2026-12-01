'use strict';

const { createNativeFriendsDirectInbox } = require('./friends-native-direct-inbox.cjs');
const { createNativeFriendsDirectOutbox } = require('./friends-native-direct-outbox.cjs');
const { processRelayInboxPage, submitStagedRelayDMText } = require('./dm-relay-delivery.cjs');
const { sameProposalRoute } = require('./dm-relay-route-proposal.cjs');

const unavailable = Object.freeze({ status: 'unavailable' });
const validId = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);

// Qualified peers explicitly opt into the B-bound encrypted text frame. This
// provider has no primary selection write or ordinary outbox fallback.
function createFriendsRelayStandbyText({ candidateConsent, api, devices, textTTL, supportsPeer, clock = Date.now }) {
  if (typeof candidateConsent?.withActiveMailbox !== 'function' || typeof supportsPeer !== 'function') {
    throw new TypeError('Trusted standby text inputs required');
  }

  async function withTransport(input, work, singleRecipient = false) {
    if (!validId(input?.peerDeviceId)) return unavailable;
    return candidateConsent.withActiveMailbox(input, async lease => {
      const { context: carrier, pin, peerDevice } = lease.carrier;
      const { profileId, deviceId, peerId, peerDeviceId } = input;
      if (carrier.localProfileId !== profileId || carrier.localDeviceId !== deviceId || carrier.peerProfileId !== peerId ||
          carrier.peerDeviceId !== peerDeviceId || peerDevice?.deviceId !== peerDeviceId) return unavailable;
      const context = Object.freeze({ ...carrier, route: lease.route });
      const current = lease.requireCurrent;
      const verify = async tx => current() && await lease.verify(tx) && current();
      if (!current()) return unavailable;
      const directLease = Object.freeze({ ...lease, context, pin, peerDevice, requireCurrent: current,
        standby: Object.freeze({ digest: lease.routeBinding.digest, verify }),
        withHandoff: start => lease.withHandoff(() => { if (current()) start(); }),
        withCurrent: work => lease.withCurrent(() => current() ? work() : null),
      });
      const acquireRoute = target => current() && target.profileId === profileId && target.peerId === peerId &&
        target.peerDeviceId === peerDeviceId && (!target.route || sameProposalRoute(target.route, lease.route)) ? directLease : null;
      return work({ ...directLease, verify, acquireRoute });
    }, (permission, { peerDeviceCount }) => supportsPeer(permission) === true && (!singleRecipient || peerDeviceCount === 1));
  }

  async function send(input) {
    const { messageId, text, storage } = input ?? {};
    if (!input?.route || !validId(messageId) || typeof text !== 'string' || !text.length) return unavailable;
    return withTransport(input, async lease => {
      const { localProfileId, localDeviceId, peerProfileId, peerDeviceId, friendSinceMs } = lease.context;
      const { pin, routeBinding, expiresAtMs, requireCurrent, verify, signal, acquireRoute } = lease;
      const transport = createNativeFriendsDirectOutbox({ api, devices, textTTL, acquireRoute, enableStandbyText: true, clock });
      const staged = await lease.withAuthority(() => transport.stageStandby({ store: storage, profileId: localProfileId, peerId: peerProfileId,
        messageId, text, friendSinceMs }, { localDeviceId, rosterHead: lease.peerDevice.rosterHead, route: lease.route,
        targets: [{ peerDeviceId, pin, routeBinding, expiresAtMs }], requireCurrent, verifyTargets: verify })) ?? unavailable;
      if (!['staged', 'already-staged'].includes(staged.status)) return staged;
      const address = { senderProfileId: localProfileId, senderDeviceId: localDeviceId,
        recipientProfileId: peerProfileId, recipientDeviceId: peerDeviceId, envelopeId: messageId };
      try {
        const bound = await transport.outbox.resolveRoute(address, signal, { storage, requireCurrent });
        if (!bound) return { status: 'staged' };
        const submitted = await submitStagedRelayDMText({ storage, address, mailbox: bound.mailbox,
          withCurrent: bound.withCurrent, requireCurrent: bound.requireCurrent, routeRevision: bound.routeRevision,
          standbyDigest: routeBinding.digest, signal, now: clock,
          async checkRouteBinding(tx) { return await verify(tx) && await bound.checkRouteBinding(tx); } });
        if (submitted.status === 'relay-accepted' || submitted.status === 'delivered') return { status: submitted.status };
      } catch {
        // The text and its exact B custody were already committed. A lost
        // response may only retry that same packet under the same B consent.
      }
      return { status: 'staged' };
    }, true);
  }

  async function receive(input) {
    return withTransport(input, async lease => {
      const { profileId, deviceId, storage } = input;
      const inbox = createNativeFriendsDirectInbox({ api, devices, acquireRoute: lease.acquireRoute,
        subscribeRoutes: () => undefined, clock });
      const summary = await processRelayInboxPage({ inbox: lease.mailbox, local: { profileId, deviceId },
        cursor: input.cursor ?? null, signal: lease.signal, mayProceed: lease.requireCurrent, withHandoff: lease.withHandoff,
        async resolvePeer(address, signal, _fetchIdentity, route, envelopeId) {
          const peer = await inbox.resolvePeer({ address, signal, route, envelopeId, store: storage, requireCurrent: lease.requireCurrent });
          return peer && Object.freeze({ ...peer, storage: { async transaction(work) {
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
      return { status: 'processed', ...summary };
    });
  }

  return Object.freeze({ send, receive });
}

module.exports = { createFriendsRelayStandbyText };
