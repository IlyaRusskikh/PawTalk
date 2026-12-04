'use strict';

const { createHash } = require('node:crypto');
const { createFriendsSignalPreKeyBundle } = require('./friends-signal-prekey-bundle.cjs');
const { verifyFriendsSignalIdentityProof } = require('./friends-signal-identity.cjs');
const { saveSiblingBootstrap, readSiblingBootstrap } = require('./friends-sibling-bootstrap-state.cjs');
const { acquireTemporaryRoomRoute } = require('./friends-local-relay-route.cjs');
const { openRelayMailbox } = require('./dm-relay-mailbox.cjs');
const { publishNativeFriendsPreKey } = require('./friends-native-prekey-publication.cjs');

const id = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value);
const same = (left, right, fields) => !!left && !!right && fields.every(field => left[field] === right[field]);
const roomFields = ['serverId', 'authorityId', 'relayId', 'generationId'];
const bindingFields = ['digest', 'sendRevision', 'receiveRevision'];
const hash = (domain, fields) => createHash('sha256').update(JSON.stringify([domain, ...fields])).digest('hex');

// Only the ratchet is scoped to the bilateral consent. Signal identity and
// consumption of a published one-time key still share the protected writer.
function temporarySiblingSignalState(tx, room, digest) {
  if (!room || ![room.relayId, room.generationId, digest].every(id)) throw new Error('Invalid temporary sibling Signal scope');
  const scope = hash('pawtalk-temporary-sibling-signal-state-v1', [room.relayId, room.generationId, digest]);
  function access(method, namespace, key, ...args) {
    return namespace === 'session' ? tx[method]('temp-sibling-signal-session', `${scope}.${key}`, ...args)
      : tx[method](namespace, key, ...args);
  }
  return Object.freeze({ getState: (...args) => access('getState', ...args), putState: (...args) => access('putState', ...args),
    insertState: (...args) => access('insertState', ...args), removeState: (...args) => access('removeState', ...args) });
}

function createNativeTemporarySiblingSignalBootstrap({ api, acquireRoute, clock = Date.now }) {
  return async function prepare({ storage, profileId, peerId, target, signal, requireCurrent }) {
    const { peerDeviceId, pin, temporaryRoom, routeBinding } = target;
    const current = () => !signal?.aborted && requireCurrent() === true;
    if (!current()) return false;
    let lease;
    try {
      lease = await acquireRoute({ storage, profileId, peerId, peerDeviceId, temporaryRoom,
        expectedRouteBinding: routeBinding, signal, requireCurrent: current });
      if (!lease) return false;
      const { context, mailbox, peerDevice, rosterHeads } = lease;
      if (context.kind !== 'temporary-sibling' || context.siblingRole !== 'initiator' || !mailbox?.supportsConsentPreKey ||
          !same(lease.temporaryRoom, temporaryRoom, roomFields) || !same(lease.routeBinding, routeBinding, bindingFields) ||
          lease.pin !== pin || peerDevice?.deviceId !== peerDeviceId || peerDevice.rosterHead !== rosterHeads?.peerRosterHead) return false;
      const { digest } = routeBinding;
      const route = { relayId: temporaryRoom.relayId, generationId: temporaryRoom.generationId };
      const exactPeer = { peerProfileId: peerId, peerDeviceId, peerRosterHead: peerDevice.rosterHead };
      const readBundle = tx => readSiblingBootstrap(tx, { api, profileId, digest, route, ...exactPeer, pin, nowMs: clock() });
      if (await lease.withCurrent(() => storage.transaction(readBundle))) return true;
      const guard = { signal: lease.signal, withSend: start => lease.withCurrent(allowed => { if (allowed() && current()) start(); }) };
      const identityProof = await mailbox.fetchConsentSignalIdentity({ digest, ...exactPeer }, guard);
      const peer = { ...peerDevice, peerProfileId: peerId };
      const identity = verifyFriendsSignalIdentityProof({ api, proof: identityProof, device: peer, peerProfileId: peerId, nowMs: clock() });
      if (!current() || !identity || Buffer.from(identity.publicKey.serialize()).toString('base64url') !== pin) return false;
      const attemptId = hash('pawtalk-temporary-sibling-prekey-claim-v1', [route.relayId, route.generationId,
        profileId, context.localDeviceId, peerId, peerDeviceId, digest]);
      const preKeyProof = await mailbox.claimConsentSignalPreKey({ digest, attemptId, ...exactPeer }, guard, true);
      if (!current() || !preKeyProof) return false;
      if (preKeyProof.status === 'claim-expired') {
        return await lease.withCurrent(allowed => allowed() && current()) === true ? 'claim-expired' : false;
      }
      const verified = createFriendsSignalPreKeyBundle({ api, route, device: peer,
        identityProof, preKeyProof, nowMs: clock() });
      if (!verified || Buffer.from(verified.publicKey.serialize()).toString('base64url') !== pin) return false;
      const expiresAtMs = Math.min(lease.expiresAtMs, target.expiresAtMs, verified.expiresAtMs);
      return await lease.withCurrent(allowed => storage.transaction(async tx => {
        if (!allowed() || !current() || clock() >= expiresAtMs) return false;
        if (await readBundle(tx)) return true;
        return saveSiblingBootstrap(tx, profileId, { digest, expiresAtMs, identityProof, preKeyProof, peerDevice: peer });
      }, () => { if (!allowed() || !current() || clock() >= expiresAtMs) throw new Error('Temporary sibling consent changed'); })) === true;
    } catch { return false; }
    finally { lease?.release(); }
  };
}

async function publishTemporarySiblingSignalPreKey({ api, identity, devices, rosters, membership, storage, temporaryRoom,
  profileId, deviceId, rosterHead, signal, requireCurrent, lifetimeMs, slots = 1, openTLS, clock = Date.now }) {
  if (!temporaryRoom || !Number.isSafeInteger(lifetimeMs) || lifetimeMs <= 0 || !Number.isSafeInteger(slots) || slots < 1 || slots > 16) return false;
  const lease = await acquireTemporaryRoomRoute({ serverId: temporaryRoom.serverId, expected: temporaryRoom, expectedRosterHead: rosterHead,
    profileId, deviceId, identity, devices, rosters, membership, storage, clock, openTLS, signal, requireCurrent });
  if (!lease) return false;
  let mailbox;
  try {
    const { route } = lease;
    const own = { profileId, deviceId };
    mailbox = await openRelayMailbox({ origin: route.origin, signal: lease.signal, openTLS: lease.openTLS,
      expected: { ...own, relayId: route.relayId, generationId: route.generationId, fingerprint: route.tlsFingerprint, rosterHead, scopes: 2 },
      signChallenge: lease.signChallenge, withHandshakeSend: start => lease.withCurrent(allowed => { if (allowed()) start(); }) });
    const pool = { endpointId: lease.endpointId, relayId: route.relayId, generationId: route.generationId };
    for (let slot = 0; slot < slots; slot++) {
      if (!await publishNativeFriendsPreKey({ api, devices, storage, local: own, route, mailbox, lease, signal: lease.signal,
        temporaryRoom: pool, lifetimeMs, slot, clock })) return false;
    }
    return true;
  } catch { return false; }
  finally { try { mailbox?.close(); } finally { lease.release(); } }
}

module.exports = { createNativeTemporarySiblingSignalBootstrap, publishTemporarySiblingSignalPreKey, temporarySiblingSignalState };
