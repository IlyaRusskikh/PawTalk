'use strict';

const { randomBytes } = require('node:crypto');
const { contactCardLifetimeMs, serializeContactCard } = require('./friends-contact-exchange.cjs');
const { changeCurrentFriendsCode } = require('./friends-native-friend-code.cjs');
const { createFriendsOwnInviteStore } = require('./friends-own-invite-store.cjs');
const { FriendsRelayAdmissions } = require('./friends-relay-admissions.cjs');

function createFriendsOwnInvites({ identity, devices, rosters, clock = Date.now, openTLS, diagnose }) {
  function context(scope, current) {
    const { storage, profileId, localDeviceId: deviceId, signal } = scope;
    const requireCurrent = () => !signal?.aborted && scope.requireCurrent() === true && current() === true;
    const admissions = new FriendsRelayAdmissions({ storage, profileId, clock });
    const journal = createFriendsOwnInviteStore({ storage, profileId, deviceId });
    return { profileId, deviceId, signal, requireCurrent, admissions, journal };
  }

  return Object.freeze({
    listRoutes({ scope, cursor, current }) {
      const { admissions, deviceId, requireCurrent, signal } = context(scope, current);
      return admissions.listCurrentRoutes({ deviceId, cursor, requireCurrent, signal });
    },
    list({ scope, route, cursor, current }) {
      const { journal, requireCurrent } = context(scope, current);
      return journal.list({ route, cursor, requireCurrent });
    },
    async issue({ scope, route, current }) {
      const { profileId, admissions, journal, requireCurrent, signal } = context(scope, current);
      const codeId = randomBytes(32).toString('hex');
      const createdAtMs = clock();
      let reserved;
      try { reserved = await journal.reserve({ route, codeId, createdAtMs, requireCurrent }); }
      catch (error) {
        try { diagnose?.('journal-error', typeof error?.code === 'string' ? error.code : error?.name ?? 'error'); }
        catch { /* QA observation cannot affect the operation. */ }
        throw error;
      }
      if (!reserved) {
        try { diagnose?.('journal-reserve', 'none'); } catch { /* QA observation cannot affect the operation. */ }
        return { status: 'unavailable' };
      }
      const result = await changeCurrentFriendsCode({ identity, devices, rosters, admissions, profileId, route,
        codeId, operation: 'issue', requireCurrent, clock, signal, openTLS, diagnose,
        async finalizeIssue(issued, grant) {
          const expiresAtMs = Math.min(grant.validUntilMs, createdAtMs + contactCardLifetimeMs);
          const handoffCurrent = () => requireCurrent() && grant.requireCurrent();
          if (!await journal.markIssued({ route, codeId, expiresAtMs: issued.expiresAtMs, requireCurrent: handoffCurrent })) return null;
          if (!handoffCurrent() || expiresAtMs <= clock()) return null;
          const card = await identity.issuePrivateContactCard({ expectedProfileId: profileId, selectedRoutes: [route],
            purpose: 'friend-request', expiresAtMs, maxLifetimeMs: contactCardLifetimeMs, clock,
            readRouteDisclosure: () => handoffCurrent() ? { profileId, observedAtMs: clock(),
              routes: [{ route, use: true, disclose: true, validUntilMs: grant.validUntilMs }] } : null });
          if (!handoffCurrent() || card.status !== 'issued-card' || expiresAtMs <= clock()) return null;
          return { status: 'issued', friendCode: issued.friendCode, cardText: serializeContactCard(card.card), expiresAtMs };
        },
      });
      if (result.status === 'unavailable' && requireCurrent()) await journal.remove({ route, codeId, requireCurrent });
      return result.status === 'issued' ? result : { status: result.status };
    },
    async revoke({ scope, route, codeId, current }) {
      const { profileId, admissions, journal, requireCurrent, signal } = context(scope, current);
      const result = await changeCurrentFriendsCode({ identity, devices, rosters, admissions, profileId, route,
        codeId, operation: 'revoke', requireCurrent, clock, signal, openTLS });
      if (result.status !== 'revoked') return { status: result.status };
      return { status: await journal.remove({ route, codeId, requireCurrent }) ? 'revoked' : 'indeterminate' };
    },
  });
}

module.exports = { createFriendsOwnInvites };
