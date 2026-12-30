'use strict';

const { openRelayMailbox, readAuthenticatedDirectMailboxRoute, readAuthenticatedDirectMailboxStorage } = require('./dm-relay-mailbox.cjs');
const { acquireTemporaryRoomRoute } = require('./friends-local-relay-route.cjs');
const { isOwnDeviceCategory } = require('./friends-own-device-categories.cjs');
const { readTemporaryOwnDeviceConsentOffer, readTemporaryOwnDeviceConsentPrepare, readTemporaryOwnDeviceConsentConfirm,
  readTemporaryOwnDeviceConsentRevoke } = require('./friends-temporary-own-device-consent.cjs');

const directScopes = 4 | 8;
const hex = (value, size = 64) => typeof value === 'string' && value.length === size && !/[^0-9a-f]/.test(value);
const timestamp = value => Number.isSafeInteger(value) && value > 0;
const routeFields = ['origin', 'tlsFingerprint', 'relayId', 'generationId'];

// The caller supplies the currently selected admitted room and a native
// confirmation callback. Never forward a renderer-supplied decision here.
function createNativeTemporaryOwnDeviceConsentControl({ identity, devices, rosters, membership, storage,
  clock = Date.now, openTLS, acquireRoom = acquireTemporaryRoomRoute, openMailbox = openRelayMailbox }) {
  async function withControl(input, work) {
    const { serverId, profileId, deviceId, peerDeviceId, expected, expectedRosterHead, signal, requireCurrent } = input ?? {};
    if (!hex(serverId, 32) || ![profileId, deviceId, peerDeviceId, expectedRosterHead].every(value => hex(value)) ||
        deviceId === peerDeviceId || !(signal instanceof AbortSignal) || typeof requireCurrent !== 'function' ||
        !['authorityId', 'relayId', 'generationId'].every(field => hex(expected?.[field])) ||
        (expected.endpointId !== undefined && !hex(expected.endpointId))) return null;
    const binding = Object.freeze({ ...expected });
    let observedAt = 0;
    let deadline = Number.MAX_SAFE_INTEGER;
    function readTime() {
      if (signal.aborted || requireCurrent() !== true) return null;
      const at = clock();
      if (!timestamp(at) || at < observedAt || at >= deadline) return null;
      observedAt = at;
      return at;
    }
    let lease;
    try {
      if (readTime() === null) return null;
      lease = await acquireRoom({ serverId, profileId, deviceId, identity, devices, rosters, membership, storage,
        signal, requireCurrent: () => readTime() !== null, expected: binding, expectedRosterHead,
        ownDevicePeerId: peerDeviceId, localOnly: false, clock, openTLS });
      const route = lease?.route;
      const peer = lease?.ownDevicePeer;
      if (!route || route.relayId !== binding.relayId || route.generationId !== binding.generationId ||
          lease.authorityId !== binding.authorityId || (binding.endpointId !== undefined && lease.endpointId !== binding.endpointId) ||
          lease.scope?.profileId !== profileId || lease.scope.deviceId !== deviceId || lease.scope.origin !== route.origin ||
          lease.scope.fingerprint !== route.tlsFingerprint || lease.rosterHead !== expectedRosterHead ||
          peer?.deviceId !== peerDeviceId || peer.rosterHead !== expectedRosterHead ||
          !timestamp(lease.expiresAtMs) || !timestamp(peer.expiresAtMs) || !(lease.signal instanceof AbortSignal)) return null;
      deadline = Math.min(lease.expiresAtMs, peer.expiresAtMs);
      const temporaryRoom = Object.freeze({ serverId, authorityId: binding.authorityId, relayId: route.relayId, generationId: route.generationId });
      const scope = Object.freeze({ relayId: route.relayId, generationId: route.generationId, profileId, deviceId,
        peerDeviceId, rosterHead: expectedRosterHead });
      const current = () => readTime() !== null && !lease.signal.aborted && lease.requireCurrent() === true;
      const withAuthority = work => current() ? lease.withAuthority(check =>
        check() && current() ? work(() => check() && current()) : null) : null;
      const withSend = start => current() ? lease.withCurrent(check => {
        if (check() && current()) start();
      }) : null;
      const guard = Object.freeze({ signal: lease.signal, withSend });
      async function exchange(work) {
        if (await withAuthority(check => check()) !== true) return null;
        const mailbox = await openMailbox({ origin: route.origin,
          expected: { relayId: scope.relayId, generationId: scope.generationId, profileId, deviceId,
            rosterHead: scope.rosterHead, fingerprint: route.tlsFingerprint, scopes: directScopes },
          signal: lease.signal, openTLS: lease.openTLS, signChallenge: lease.signChallenge, withHandshakeSend: withSend });
        try {
          const observed = readAuthenticatedDirectMailboxRoute(mailbox, profileId, deviceId, 'send');
          if (!routeFields.every(field => route[field] === observed[field]) || !mailbox.supportsTemporaryOwnDeviceConsent ||
              readAuthenticatedDirectMailboxStorage(mailbox, profileId, deviceId) !== 'volatile' || !current()) return null;
          return await work(mailbox, guard);
        } finally {
          if (typeof mailbox.release === 'function') await mailbox.release();
          else mailbox.close();
        }
      }
      return await work({ scope, temporaryRoom, current, withAuthority, exchange, readTime, signal: lease.signal, expiresAtMs: deadline,
        limitDeadline: expiresAtMs => { deadline = Math.min(deadline, expiresAtMs); } });
    } catch {
      return null;
    } finally {
      lease?.release();
    }
  }

  async function prepareOffer(input) {
    const body = readTemporaryOwnDeviceConsentPrepare({ peerDeviceId: input?.peerDeviceId });
    if (!body) return null;
    return withControl(input, async ({ scope, current, exchange, readTime, expiresAtMs }) => {
      const response = await exchange((mailbox, guard) => mailbox.prepareTemporaryOwnDeviceConsent(body, guard));
      const offer = readTemporaryOwnDeviceConsentOffer(response, { expected: scope, nowMs: readTime() });
      return current() && offer?.permissionExpiresAtMs <= expiresAtMs ? offer : null;
    });
  }

  async function confirmPrepared(input, prepared, remember, category = 'nickname') {
    if (!isOwnDeviceCategory(category)) return null;
    if (typeof devices?.signTemporaryOwnDeviceConsent !== 'function' || typeof remember !== 'function') return null;
    return withControl(input, async ({ scope, current, withAuthority, exchange, readTime, signal, expiresAtMs, limitDeadline }) => {
      const offer = readTemporaryOwnDeviceConsentOffer(prepared, { expected: scope, nowMs: readTime() });
      if (!current() || !offer || offer.permissionExpiresAtMs > expiresAtMs) return null;
      limitDeadline(offer.challengeExpiresAtMs);
      const { digest, permissionExpiresAtMs } = offer;
      const approval = Object.freeze({ digest, rosterHead: offer.rosterHead, permissionRevisions: offer.permissionRevisions,
        permissionExpiresAtMs, category });
      if (await remember(approval) !== true || !current()) return null;
      const signature = await devices.signTemporaryOwnDeviceConsent({ offer, expected: scope, clock: readTime, withCurrent: withAuthority, signal });
      const body = readTemporaryOwnDeviceConsentConfirm({ peerDeviceId: scope.peerDeviceId, digest, signature });
      if (!body) return null;
      const result = await exchange((mailbox, guard) => mailbox.confirmTemporaryOwnDeviceConsent(body, guard));
      return result && current() ? Object.freeze({ status: result.status, digest, approval }) : null;
    });
  }

  async function confirm(input, approve) {
    if (typeof approve !== 'function') return null;
    const offer = await prepareOffer(input);
    if (!offer) return null;
    const { serverId, profileId, deviceId, peerDeviceId, expected: { authorityId, relayId, generationId } } = input;
    const { digest, challengeExpiresAtMs, permissionExpiresAtMs } = offer;
    const temporaryRoom = Object.freeze({ serverId, authorityId, relayId, generationId });
    if (await approve(Object.freeze({ temporaryRoom, profileId, deviceId, peerDeviceId, digest, challengeExpiresAtMs,
      permissionExpiresAtMs })) !== true) return null;
    return confirmPrepared(input, offer, () => true);
  }

  async function revoke(input, approve) {
    const body = readTemporaryOwnDeviceConsentRevoke({ peerDeviceId: input?.peerDeviceId,
      digest: input?.digest, requestId: input?.requestId });
    if (!body || typeof approve !== 'function') return null;
    return withControl(input, async ({ scope, temporaryRoom, current, exchange }) => {
      const prompt = Object.freeze({ temporaryRoom, profileId: scope.profileId, deviceId: scope.deviceId,
        peerDeviceId: scope.peerDeviceId, digest: body.digest });
      if (!current() || await approve(prompt) !== true || !current()) return null;
      const result = await exchange((mailbox, guard) => mailbox.revokeTemporaryOwnDeviceConsent(body, guard));
      return result && current() ? Object.freeze({ status: result.status, digest: body.digest }) : null;
    });
  }

  return Object.freeze({ confirm, prepareOffer, confirmPrepared, revoke });
}

module.exports = { createNativeTemporaryOwnDeviceConsentControl };
