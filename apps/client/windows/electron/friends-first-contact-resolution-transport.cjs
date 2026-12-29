'use strict';

const { readAuthenticatedFriendResolutionRoute } = require('./dm-relay-mailbox.cjs');
const { readTemporaryIncomingRoom } = require('./friends-first-contact-inbox.cjs');
const { loadFirstContactReturn, readFirstContactReturnFromTransaction } = require('./friends-first-contact-return.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { markStagedFirstContactResolutionRelayAccepted, readStagedFirstContactResolution,
  readStagedFirstContactResolutionFromTransaction } =
  require('./friends-first-contact-resolution-send.cjs');
const { commitFirstContactResolutionPacket, createFirstContactResolutionOpener, loadFirstContactResolutionState,
  readFirstContactResolutionPair, readCrossedResolution,
  readFirstContactResolutionStateFromTransaction, markFirstContactResolutionAcknowledged } =
  require('./friends-first-contact-resolution-inbox.cjs');

const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const timestamp = value => Number.isSafeInteger(value) && value > 0;

class ResolutionAuthorizationLost extends Error {}

function sameRoute(left, right) {
  return Boolean(left && right && left.origin === right.origin && left.relayId === right.relayId &&
    left.generationId === right.generationId && left.tlsFingerprint === right.tlsFingerprint);
}

function sameRoom(left, right) {
  return Boolean(left && right && left.serverId === right.serverId && left.authorityId === right.authorityId &&
    left.relayId === right.relayId && left.generationId === right.generationId);
}

function sameLocator(current, expected) {
  return current && current.localDeviceId === expected.localDeviceId && current.peerDeviceId === expected.peerDeviceId &&
    current.peerRoot === expected.peerRoot && current.peerSignalPublicKey === expected.peerSignalPublicKey &&
    current.requestDigest === expected.requestDigest && current.expiresAtMs === expected.expiresAtMs &&
    (expected.temporaryRoom ? sameRoom(current.temporaryRoom, expected.temporaryRoom) : sameRoute(current.route, expected.route));
}

// The main caller supplies a current, profile-bound lease and holds both
// roster authorizations during withCurrent. There is no IPC entry point.
function createFirstContactResolutionTransport({ storage, mailbox, local, localRoot, api, policy, maximumRequests,
  authorizePending, requireCurrent, withCurrent, directConsentRoute, requireSelectedConsentRoute, temporaryRoom: requestedRoom,
  transportRoute, recordLifecycleOrigin, now = Date.now, openPacket }) {
  if (!isId(local?.profileId) || !isId(local.deviceId) || typeof requireCurrent !== 'function' ||
      typeof withCurrent !== 'function' || typeof now !== 'function') throw new Error('Invalid first-contact response transport');
  const identity = Object.freeze({ profileId: local.profileId, deviceId: local.deviceId, registrationId: local.registrationId });
  const temporaryRoom = readTemporaryIncomingRoom(requestedRoom);
  let lastObserved = 0;
  function readTime() {
    const at = now();
    if (!timestamp(at) || at < lastObserved) throw new ResolutionAuthorizationLost();
    lastObserved = at;
    return at;
  }

  async function run(operation, input, task) {
    const { peerProfileId, requestId, signal } = input ?? {};
    if (!isId(peerProfileId) || peerProfileId === identity.profileId || !isId(requestId)) return { status: 'invalid-request' };
    if (!mailbox?.supportsFriendResolution) return { status: 'unsupported' };
    if (requestedRoom !== undefined && (!temporaryRoom || !transportRoute || transportRoute.relayId !== temporaryRoom.relayId ||
        transportRoute.generationId !== temporaryRoom.generationId)) return { status: 'route-unavailable' };
    const localProfileId = identity.profileId;
    const localDeviceId = identity.deviceId;
    const scope = { direction: operation === 'send' ? 'incoming' : 'outgoing', localProfileId, localDeviceId, peerProfileId, requestId,
      ...(temporaryRoom && { temporaryRoom }) };
    let route;
    try {
      signal?.throwIfAborted();
      route = readAuthenticatedFriendResolutionRoute(mailbox, identity, operation);
      const load = () => loadFirstContactReturn({ storage, ...scope, nowMs: readTime() });
      const locator = await load();
      if (!locator || !sameRoute(route, temporaryRoom ? transportRoute : locator.route)) return { status: 'route-unavailable' };

      function live() {
        signal?.throwIfAborted();
        return readTime() < locator.expiresAtMs && requireCurrent(locator) === true;
      }

      async function withinLease(work) {
        const result = await withCurrent(locator, async requireAuthority => {
          if (temporaryRoom && typeof requireAuthority !== 'function') throw new ResolutionAuthorizationLost();
          const current = () => (requireAuthority === undefined || requireAuthority() === true) && live();
          if (!current() || !sameRoute(readAuthenticatedFriendResolutionRoute(mailbox, identity, operation), route)) {
            throw new ResolutionAuthorizationLost();
          }
          return { value: await work(current) };
        });
        if (!result) throw new ResolutionAuthorizationLost();
        return result.value;
      }

      function requireLocator(stored, current) {
        if (!sameLocator(stored, locator) || !current()) throw new ResolutionAuthorizationLost();
      }

      const fenced = work => withinLease(async current => {
        requireLocator(await load(), current);
        return work(current);
      });
      const fencedTransaction = work => withinLease(current => storage.transaction(async tx => {
        requireLocator(await readFirstContactReturnFromTransaction(tx, scope, readTime()), current);
        return work(tx, current);
      }));

      return await task({ locator, route, fenced, fencedTransaction, signal, peerProfileId, requestId });
    } catch (error) {
      if (error instanceof ResolutionAuthorizationLost) return { status: 'authority-expired' };
      if (error?.code === 'DM_RELAY_MAILBOX_DENIED') return { status: route ? 'unavailable' : 'route-unavailable' };
      if (error?.code === 'DM_RELAY_MAILBOX_CLOSED' && !signal?.aborted) return { status: 'retry' };
      throw error;
    }
  }

  async function submit(input) {
    return run('send', input, async ({ locator, fenced, signal, peerProfileId, requestId }) => {
      const selection = { storage, local: identity, peerProfileId, requestId, now: readTime, ...(temporaryRoom && { temporaryRoom }) };
      const packet = await fenced(() => readStagedFirstContactResolution(selection));
      if (!packet || !sameLocator(packet.locator, locator)) return { status: 'response-unavailable' };
      const ciphertext = Buffer.from(packet.ciphertext);
      const accepted = await mailbox.submitFriendResolution({ requesterId: peerProfileId, requestId,
        expiresAtMs: packet.expiresAtMs, ciphertext }, { signal, withSend: start => fenced(current => storage.transaction(async tx => {
        const staged = await readStagedFirstContactResolutionFromTransaction(tx, selection);
        if (!staged || !sameLocator(staged.locator, locator) || staged.expiresAtMs !== packet.expiresAtMs ||
            !staged.ciphertext.equals(ciphertext) || !current() || readTime() >= staged.expiresAtMs) {
          throw new ResolutionAuthorizationLost();
        }
        // Serialize local relationship changes with handoff, then release before waiting for the relay.
        start();
      })) });
      // The authenticated reply is a historical fact. The protected store
      // still guards this profile, even if the sending route just expired.
      if (!await markStagedFirstContactResolutionRelayAccepted({ storage, locator })) return { status: 'retry' };
      return { status: 'relay-accepted', ...accepted };
    });
  }

  async function receive(input) {
    return run('receive', input, async ({ locator, route, fenced, fencedTransaction, signal, peerProfileId, requestId }) => {
      const pairs = new FriendsPairStore({ storage, localProfileId: identity.profileId });
      const exactScope = { storage, localProfileId: identity.profileId, localDeviceId: identity.deviceId,
        peerProfileId, peerDeviceId: locator.peerDeviceId, requestId, envelopeId: requestId, now: readTime,
        ...(temporaryRoom ? { temporaryRoom } : { route }) };
      const loadReceipt = () => loadFirstContactResolutionState(exactScope);

      async function settle(outcome, existing) {
        try {
          const receipt = existing ?? await fenced(loadReceipt);
          if (!receipt) return { ...outcome, acknowledged: false };
          if (receipt.acknowledged) return { ...outcome, acknowledged: true };
          await mailbox.acknowledgeFriendResolution({ requestId, digest: receipt.digest }, { signal,
            withSend: start => fencedTransaction(async (tx, currentAuthority) => {
              const current = await readFirstContactResolutionPair(tx, pairs, locator, readTime);
              if (!current || !['accepted', 'declined'].includes(current.request.status)) throw new ResolutionAuthorizationLost();
              const exact = await readFirstContactResolutionStateFromTransaction(tx, { ...exactScope, nowMs: readTime() });
              if (!exact || exact.digest !== receipt.digest || exact.expiresAtMs !== receipt.expiresAtMs ||
                  exact.episodeId !== receipt.episodeId || exact.selectionRevision !== receipt.selectionRevision) throw new ResolutionAuthorizationLost();
              const crossing = receipt.episodeId !== undefined && await readCrossedResolution(tx, { pair: current.snapshot.pair, locator,
                nowMs: readTime(), episodeId: receipt.episodeId, selectionRevision: receipt.selectionRevision });
              if ((receipt.episodeId !== undefined && !crossing) || !currentAuthority() ||
                  readTime() >= Math.min(receipt.expiresAtMs, current.request.expiresAtMs, crossing?.expiresAtMs ?? Infinity)) {
                throw new ResolutionAuthorizationLost();
              }
              start();
            }) });
          const acknowledged = await fenced(currentAuthority => markFirstContactResolutionAcknowledged({ ...exactScope,
            digest: receipt.digest, expiresAtMs: receipt.expiresAtMs, requireCurrent: currentAuthority }));
          return { ...outcome, acknowledged };
        } catch (error) {
          // Once the response has committed, a receipt lookup or local ACK
          // write failure must not hide the relationship change from callers.
          if (outcome.status === 'committed' || error instanceof ResolutionAuthorizationLost || error?.status === 'locked' || signal?.aborted ||
              ['DM_RELAY_MAILBOX_DENIED', 'DM_RELAY_MAILBOX_CLOSED', 'DM_RELAY_MAILBOX_PROTOCOL'].includes(error?.code)) {
            return { ...outcome, acknowledged: false };
          }
          throw error;
        }
      }

      const existing = await fenced(loadReceipt);
      if (existing) return settle({ status: 'duplicate',
        ...(existing.episodeId !== undefined && { decision: 'crossed-consent' }) }, existing);
      const packet = await mailbox.fetchFriendResolution({ requestId }, { signal, withSend: start => fencedTransaction(async (tx, currentAuthority) => {
        const current = await readFirstContactResolutionPair(tx, pairs, locator, readTime);
        const crossed = !temporaryRoom && current?.request.status === 'accepted' && await readCrossedResolution(tx,
          { pair: current.snapshot.pair, locator, nowMs: readTime() });
        if (!current || (current.request.status !== 'pending' && !crossed) || !currentAuthority() ||
            readTime() >= Math.min(current.request.expiresAtMs, crossed?.expiresAtMs ?? Infinity)) throw new ResolutionAuthorizationLost();
        start();
      }) });
      const result = await fenced(currentAuthority => commitFirstContactResolutionPacket({ ...exactScope, localRoot,
        recordLifecycleOrigin,
        expiresAtMs: packet.expiresAtMs, ciphertext: packet.ciphertext, policy, maximumRequests, authorizePending,
        directConsentRoute, requireSelectedConsentRoute, requireCurrent: currentAuthority,
        openPacket: openPacket ?? createFirstContactResolutionOpener({ api, local: identity }),
      }));
      if (result.status !== 'committed' && result.status !== 'duplicate') return result;
      return settle(result);
    });
  }

  return Object.freeze({ submit, receive });
}

module.exports = { createFirstContactResolutionTransport };
