'use strict';

const { readAuthenticatedFriendResolutionRoute } = require('./dm-relay-mailbox.cjs');
const { loadFirstContactReturn } = require('./friends-first-contact-return.cjs');
const { markStagedFirstContactResolutionRelayAccepted, readStagedFirstContactResolution,
  readStagedFirstContactResolutionFromTransaction } =
  require('./friends-first-contact-resolution-send.cjs');
const { commitFirstContactResolutionPacket, createFirstContactResolutionOpener, loadFirstContactResolutionReceipt } =
  require('./friends-first-contact-resolution-inbox.cjs');

const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const timestamp = value => Number.isSafeInteger(value) && value > 0;

class ResolutionAuthorizationLost extends Error {}

function sameRoute(left, right) {
  return left.origin === right.origin && left.relayId === right.relayId &&
    left.generationId === right.generationId && left.tlsFingerprint === right.tlsFingerprint;
}

function sameLocator(current, expected) {
  return current && current.localDeviceId === expected.localDeviceId && current.peerDeviceId === expected.peerDeviceId &&
    current.peerRoot === expected.peerRoot && current.peerSignalPublicKey === expected.peerSignalPublicKey &&
    current.requestDigest === expected.requestDigest && current.expiresAtMs === expected.expiresAtMs &&
    sameRoute(current.route, expected.route);
}

// The main caller supplies a current, profile-bound lease and holds both
// roster authorizations during withCurrent. There is no IPC entry point.
function createFirstContactResolutionTransport({ storage, mailbox, local, localRoot, api, policy, maximumRequests,
  authorizePending, requireCurrent, withCurrent, directConsentRoute, now = Date.now, openPacket }) {
  if (!isId(local?.profileId) || !isId(local.deviceId) || typeof requireCurrent !== 'function' ||
      typeof withCurrent !== 'function' || typeof now !== 'function') throw new Error('Invalid first-contact response transport');
  const identity = Object.freeze({ profileId: local.profileId, deviceId: local.deviceId, registrationId: local.registrationId });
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
    const localProfileId = identity.profileId;
    const localDeviceId = identity.deviceId;
    const scope = { direction: operation === 'send' ? 'incoming' : 'outgoing', localProfileId, localDeviceId, peerProfileId, requestId };
    let route;
    try {
      signal?.throwIfAborted();
      route = readAuthenticatedFriendResolutionRoute(mailbox, identity, operation);
      const load = () => loadFirstContactReturn({ storage, ...scope, nowMs: readTime() });
      const locator = await load();
      if (!locator || !sameRoute(route, locator.route)) return { status: 'route-unavailable' };

      function live() {
        signal?.throwIfAborted();
        return readTime() < locator.expiresAtMs && requireCurrent(locator) === true;
      }

      async function fenced(work) {
        const result = await withCurrent(locator, async () => {
          if (!live() || !sameRoute(readAuthenticatedFriendResolutionRoute(mailbox, identity, operation), route) ||
              !sameLocator(await load(), locator) || !live()) throw new ResolutionAuthorizationLost();
          return { value: await work() };
        });
        if (!result) throw new ResolutionAuthorizationLost();
        return result.value;
      }

      return await task({ locator, route, fenced, live, signal, peerProfileId, requestId });
    } catch (error) {
      if (error instanceof ResolutionAuthorizationLost) return { status: 'authority-expired' };
      if (error?.code === 'DM_RELAY_MAILBOX_DENIED') return { status: route ? 'unavailable' : 'route-unavailable' };
      if (error?.code === 'DM_RELAY_MAILBOX_CLOSED' && !signal?.aborted) return { status: 'retry' };
      throw error;
    }
  }

  async function submit(input) {
    return run('send', input, async ({ locator, fenced, live, signal, peerProfileId, requestId }) => {
      const selection = { storage, local: identity, peerProfileId, requestId, now: readTime };
      const packet = await fenced(() => readStagedFirstContactResolution(selection));
      if (!packet || !sameLocator(packet.locator, locator)) return { status: 'response-unavailable' };
      const ciphertext = Buffer.from(packet.ciphertext);
      const accepted = await mailbox.submitFriendResolution({ requesterId: peerProfileId, requestId,
        expiresAtMs: packet.expiresAtMs, ciphertext }, { signal, withSend: start => fenced(() => storage.transaction(async tx => {
        const staged = await readStagedFirstContactResolutionFromTransaction(tx, selection);
        if (!staged || !sameLocator(staged.locator, locator) || staged.expiresAtMs !== packet.expiresAtMs ||
            !staged.ciphertext.equals(ciphertext) || !live() || readTime() >= staged.expiresAtMs) {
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
    return run('receive', input, async ({ locator, route, fenced, live, signal, peerProfileId, requestId }) => {
      const exactScope = { storage, localProfileId: identity.profileId, localDeviceId: identity.deviceId,
        peerProfileId, peerDeviceId: locator.peerDeviceId, requestId, envelopeId: requestId, route, now: readTime };
      const loadReceipt = () => loadFirstContactResolutionReceipt(exactScope);

      async function settle(outcome) {
        try {
          const receipt = await fenced(loadReceipt);
          if (!receipt) return { ...outcome, acknowledged: false };
          await mailbox.acknowledgeFriendResolution({ requestId, digest: receipt.digest }, { signal,
            withSend: start => fenced(async () => {
              const exact = await loadReceipt();
              if (!exact || exact.digest !== receipt.digest || exact.expiresAtMs !== receipt.expiresAtMs ||
                  !live() || readTime() >= receipt.expiresAtMs) throw new ResolutionAuthorizationLost();
              start();
            }) });
          return { ...outcome, acknowledged: true };
        } catch (error) {
          if (error instanceof ResolutionAuthorizationLost || signal?.aborted ||
              ['DM_RELAY_MAILBOX_DENIED', 'DM_RELAY_MAILBOX_CLOSED', 'DM_RELAY_MAILBOX_PROTOCOL'].includes(error?.code)) {
            return { ...outcome, acknowledged: false };
          }
          throw error;
        }
      }

      if (await fenced(loadReceipt)) return settle({ status: 'duplicate' });
      const packet = await mailbox.fetchFriendResolution({ requestId }, { signal, withSend: start => fenced(() => start()) });
      const result = await fenced(() => commitFirstContactResolutionPacket({ ...exactScope, localRoot,
        expiresAtMs: packet.expiresAtMs, ciphertext: packet.ciphertext, policy, maximumRequests, authorizePending,
        directConsentRoute, requireCurrent: live, openPacket: openPacket ?? createFirstContactResolutionOpener({ api, local: identity }),
      }));
      if (result.status !== 'committed' && result.status !== 'duplicate') return result;
      return settle(result);
    });
  }

  return Object.freeze({ submit, receive });
}

module.exports = { createFirstContactResolutionTransport };
