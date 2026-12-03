'use strict';

const { randomBytes } = require('node:crypto');
const { openRelayMailbox } = require('./dm-relay-mailbox.cjs');
const { contactCardLifetimeMs, serializeContactCard } = require('./friends-contact-exchange.cjs');
const { acquireTemporaryRoomRoute } = require('./friends-local-relay-route.cjs');
const { changeCurrentFriendsCode } = require('./friends-native-friend-code.cjs');
const { publishNativeFriendsPreKey } = require('./friends-native-prekey-publication.cjs');
const { createFriendsOwnInviteStore } = require('./friends-own-invite-store.cjs');

const requestReceiveScope = 2;
const unavailable = () => ({ status: 'unavailable' });
const indeterminate = () => ({ status: 'indeterminate' });
const isTime = value => Number.isSafeInteger(value) && value > 0;

function createFriendsTemporaryOwnInvites({ identity, devices, rosters, membership, api, ordinaryPreKeys,
  clock = Date.now, openTLS, acquireRoute = acquireTemporaryRoomRoute, openMailbox = openRelayMailbox,
  publishPreKey = publishNativeFriendsPreKey, changeCode = changeCurrentFriendsCode }) {
  async function withRoom({ scope, serverId, expected, current }, fallback, work) {
    if (!scope || typeof current !== 'function') return fallback();
    const { storage, profileId, localDeviceId: deviceId, signal } = scope;
    const requireCurrent = () => !signal?.aborted && scope.requireCurrent() === true && current() === true;
    const lease = await acquireRoute({ serverId, expected, profileId, deviceId, identity, devices, rosters, membership, storage,
      requireCurrent, signal, clock, openTLS });
    if (!lease) return fallback();
    try {
      const { route, endpointId, authorityId } = lease;
      const { relayId, generationId } = route;
      const currentBinding = Object.freeze({ endpointId, authorityId, relayId, generationId });
      const temporaryRoom = Object.freeze({ serverId, ...currentBinding });
      const journal = createFriendsOwnInviteStore({ storage, profileId, deviceId });
      return await work({ storage, local: { profileId, deviceId }, route, lease, journal, temporaryRoom, currentBinding, requireCurrent });
    } finally {
      lease.release();
    }
  }

  async function ensureOrdinaryPair({ storage, local, route, lease, temporaryRoom }) {
    const { endpointId, relayId, generationId } = temporaryRoom;
    const mailbox = await openMailbox({ origin: route.origin, signal: lease.signal, openTLS: lease.openTLS,
      expected: { ...local, relayId, generationId, fingerprint: route.tlsFingerprint, rosterHead: lease.rosterHead, scopes: requestReceiveScope },
      signChallenge: lease.signChallenge, withHandshakeSend: lease.withCurrent });
    try {
      return await publishPreKey({ api, devices, storage, local, route, lease, mailbox, signal: lease.signal, clock,
        temporaryRoom: { endpointId, relayId, generationId }, lifetimeMs: ordinaryPreKeys.lifetimeMs, slot: 0 });
    } finally {
      mailbox.close();
    }
  }

  return Object.freeze({
    list(input) {
      return withRoom(input, () => null, async ({ journal, temporaryRoom, lease, currentBinding }) => {
        const page = await lease.withAuthority(requireCurrent => journal.list({ temporaryRoom, cursor: input.cursor, requireCurrent }));
        return page && { ...page, expected: currentBinding };
      });
    },
    async issue(input) {
      const { activateReception, scope } = input;
      if (typeof activateReception !== 'function' || !api || !isTime(ordinaryPreKeys?.lifetimeMs)) return unavailable();
      return withRoom(input, unavailable, async context => {
        const { local, route, lease, journal, temporaryRoom, currentBinding, requireCurrent } = context;
        if (await ensureOrdinaryPair(context).catch(() => false) !== true) return unavailable();
        const codeId = randomBytes(32).toString('hex');
        const createdAtMs = clock();
        if (await lease.withAuthority(guard => journal.reserve({ temporaryRoom, codeId, createdAtMs, requireCurrent: guard })) !== true) {
          return unavailable();
        }
        const result = await changeCode({ profileId: local.profileId, route, temporaryLease: lease,
          codeId, operation: 'issue', requireCurrent, clock, signal: lease.signal,
          async finalizeIssue(issued, grant) {
            const validUntilMs = Math.min(grant.validUntilMs, createdAtMs + contactCardLifetimeMs);
            const live = () => requireCurrent() && grant.requireCurrent() && clock() < validUntilMs;
            if (!live() || !await journal.markIssued({ temporaryRoom, codeId, expiresAtMs: issued.expiresAtMs, requireCurrent: live })) return null;
            const card = await identity.issuePrivateContactCard({ expectedProfileId: local.profileId, selectedRoutes: [],
              purpose: 'friend-request', expiresAtMs: validUntilMs, maxLifetimeMs: contactCardLifetimeMs, clock });
            if (!live() || card.status !== 'issued-card') return null;
            const temporaryRoute = Object.freeze({ serverId: input.serverId, expected: currentBinding });
            if (await activateReception({ scope, temporaryRoute, validUntilMs, requireCurrent: live }) !== true || !live()) return null;
            return { status: 'issued', codeId, friendCode: issued.friendCode, cardText: serializeContactCard(card.card), expiresAtMs: validUntilMs };
          },
        });
        if (result.status === 'unavailable') {
          await lease.withAuthority(guard => journal.remove({ temporaryRoom, codeId, requireCurrent: guard }));
        }
        return result.status === 'issued' ? result : { status: result.status };
      });
    },
    async revoke(input) {
      const { codeId } = input;
      if (typeof codeId !== 'string' || codeId.length !== 64 || /[^a-f0-9]/.test(codeId) || !/[1-9a-f]/.test(codeId)) return unavailable();
      return withRoom(input, unavailable, async ({ local, route, lease, journal, temporaryRoom, requireCurrent }) => {
        const result = await changeCode({ profileId: local.profileId, route, temporaryLease: lease,
          codeId, operation: 'revoke', requireCurrent, clock, signal: lease.signal });
        if (result.status !== 'revoked') return { status: result.status };
        return await lease.withAuthority(guard => journal.remove({ temporaryRoom, codeId, requireCurrent: guard })) === true
          ? { status: 'revoked' } : indeterminate();
      });
    },
  });
}

module.exports = { createFriendsTemporaryOwnInvites };
