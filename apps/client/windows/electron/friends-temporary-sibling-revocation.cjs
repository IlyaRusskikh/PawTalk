'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { openRelayMailbox, readAuthenticatedDirectMailboxRoute, readAuthenticatedDirectMailboxStorage } = require('./dm-relay-mailbox.cjs');
const { acquireTemporaryRoomRoute } = require('./friends-local-relay-route.cjs');
const { listRetiredTemporarySiblingRoutesFromTransaction, settleRetiredTemporarySiblingRouteFromTransaction } =
  require('./friends-temporary-sibling-route-store.cjs');

function createTemporarySiblingRevoker({ identity, devices, rosters, membership, clock = Date.now, openTLS,
  acquireRoom = acquireTemporaryRoomRoute, openMailbox = openRelayMailbox }) {
  return async function revoke({ storage, route, signal, requireCurrent }) {
    const { localProfileId: profileId, localDeviceId: deviceId, temporaryRoom, digest, expiresAtMs } = route;
    const { serverId, authorityId, relayId, generationId } = temporaryRoom;
    let observedAt = 0;
    let deadline = expiresAtMs;
    let lease;
    let mailbox;
    const current = () => {
      const now = clock();
      if (signal.aborted || requireCurrent() !== true || lease?.signal.aborted ||
          !Number.isSafeInteger(now) || now <= 0 || now < observedAt || now >= deadline) return false;
      observedAt = now;
      return true;
    };
    const selector = () => ({ storage, localProfileId: profileId, localDeviceId: deviceId, nowMs: observedAt });
    const expected = JSON.stringify(route);
    const stillRetired = async tx => (await listRetiredTemporarySiblingRoutesFromTransaction(tx, selector()))
      .some(candidate => JSON.stringify(candidate) === expected);

    try {
      if (!current() || !await storage.transaction(stillRetired)) return false;
      lease = await acquireRoom({ serverId, expected: temporaryRoom, profileId, deviceId, identity, devices, rosters, membership, storage,
        clock, openTLS, signal, requireCurrent: current });
      const physical = lease?.route;
      if (!physical || lease.authorityId !== authorityId || physical.relayId !== relayId || physical.generationId !== generationId ||
          lease.scope?.profileId !== profileId || lease.scope.deviceId !== deviceId) return false;
      deadline = Math.min(deadline, lease.expiresAtMs);
      const checkedWriter = work => current() && lease.requireCurrent() ? lease.withAuthority(allowed => storage.transaction(async tx => {
        if (!allowed() || !current() || !await stillRetired(tx) || !allowed() || !current()) return false;
        return work(tx);
      }, () => { if (!allowed() || !current()) throw new Error('Temporary sibling revocation scope expired'); })) : null;
      const withSend = start => checkedWriter(() => { start(); return true; });
      mailbox = await openMailbox({ origin: physical.origin, expected: { profileId, deviceId, relayId, generationId,
        fingerprint: physical.tlsFingerprint, rosterHead: lease.rosterHead, scopes: 4 | 8 }, signal: lease.signal,
      openTLS: lease.openTLS, signChallenge: lease.signChallenge, withHandshakeSend: withSend });
      if (!mailbox.supportsDirectConsent || readAuthenticatedDirectMailboxStorage(mailbox, profileId, deviceId) !== 'volatile') return false;
      const authenticated = readAuthenticatedDirectMailboxRoute(mailbox, profileId, deviceId, 'send');
      if (!authenticated || !['origin', 'tlsFingerprint', 'relayId', 'generationId'].every(field => authenticated[field] === physical[field])) return false;
      const requestId = createHash('sha256').update(signatureFrame('pawtalk-temporary-sibling-revocation-v1',
        profileId, deviceId, relayId, generationId, digest)).digest('hex');
      await mailbox.invalidateDirectConsent({ digest, requestId }, { signal: lease.signal, withSend });
      return await checkedWriter(tx => settleRetiredTemporarySiblingRouteFromTransaction(tx, { storage, route, nowMs: observedAt })) === true;
    } catch { return false; }
    finally { try { mailbox?.close(); } finally { lease?.release(); } }
  };
}

module.exports = { createTemporarySiblingRevoker };
