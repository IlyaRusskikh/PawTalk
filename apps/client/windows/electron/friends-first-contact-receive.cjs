'use strict';

const { createHash } = require('node:crypto');
const { maximumRosterChainProofs } = require('../../../../shared/dm-roster-checkpoint.mjs');
const { readAuthenticatedFriendRequestRoute } = require('./dm-relay-mailbox.cjs');
const { createDMSignalBinding } = require('./dm-signal-binding.cjs');
const { readSignedRosterDevice } = require('./dm-roster-reader.cjs');
const { verifyFriendsSignalIdentityProof } = require('./friends-signal-identity.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { commitFirstContactPacket, loadFirstContactReceipt } = require('./friends-first-contact-inbox.cjs');

const id = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const maximumPageItems = 16;

function expired() {
  return Object.assign(new Error('First-contact receive authority expired'), { code: 'FRIENDS_FIRST_CONTACT_STALE' });
}

function sameRosterDevice(current, expected) {
  return current?.deviceId === expected.deviceId && current.deviceKey === expected.deviceKey && current.rosterHead === expected.rosterHead;
}

// Main supplies an authenticated receiver mailbox and a current local route
// lease. Optional roster history is obtained before holding any write lock.
// An acknowledgment settles only the addressed Relay copy and follows the
// durable local commit or confirmation of an exact replay.
async function processFirstContactInboxPage({ mailbox, local, localRoot, storage, rosters, api,
  cursor = null, signal, leaseExpiresAtMs, requireCurrent, readRosterHistory, policy, maximumRequests,
  authorizePending, now = Date.now, bindSignal = createDMSignalBinding }) {
  const receiver = Object.freeze({ profileId: local?.profileId, deviceId: local?.deviceId, registrationId: local?.registrationId });
  if (!id(receiver.profileId) || !id(receiver.deviceId) || friendsProfileIdForRoot(localRoot) !== receiver.profileId ||
      !time(leaseExpiresAtMs) || typeof requireCurrent !== 'function') throw new Error('Invalid first-contact receiver');

  let lastTime = 0;
  function readTime() {
    signal?.throwIfAborted();
    const current = now();
    if (!time(current) || current < lastTime) throw expired();
    lastTime = current;
    return current;
  }
  function live(deadline) {
    return readTime() < Math.min(deadline, leaseExpiresAtMs) && requireCurrent() === true;
  }
  function requireLive(deadline = leaseExpiresAtMs) {
    if (!live(deadline)) throw expired();
  }

  requireLive();
  const returnRoute = readAuthenticatedFriendRequestRoute(mailbox, receiver);
  const page = await mailbox.pendingFriendRequests(cursor, { signal, beforeSend: requireLive });
  requireLive();
  if (!Array.isArray(page?.items) || page.items.length > maximumPageItems ||
      (page.nextCursor !== null && !id(page.nextCursor))) throw new Error('Invalid first-contact inbox page');
  const counts = { committed: 0, duplicate: 0, rejected: 0, deferred: 0, settled: 0, ackDeferred: 0,
    nextCursor: page.nextCursor };
  const pairs = new FriendsPairStore({ storage, localProfileId: receiver.profileId });

  async function processItem(item) {
    const { senderId, requestId, expiresAtMs } = item ?? {};
    if (!id(senderId) || !id(requestId) || senderId === receiver.profileId || !time(expiresAtMs)) return 'rejected';
    if (!live(expiresAtMs)) return 'deferred';

    const address = { senderId, requestId };
    const receipt = await loadFirstContactReceipt({ storage, localProfileId: receiver.profileId,
      localDeviceId: receiver.deviceId, senderProfileId: senderId, requestId });
    if (receipt) return settle(address, receipt.digest, expiresAtMs, 'duplicate');

    const metadata = await mailbox.fetchFriendRequestSender(address, { signal, beforeSend: () => requireLive(expiresAtMs) });
    if (!live(expiresAtMs)) return 'deferred';
    const senderRoot = metadata?.roster?.root;
    const senderDeviceId = metadata?.proof?.deviceId;
    if (friendsProfileIdForRoot(senderRoot) !== senderId || metadata.proof?.profileId !== senderId || !id(senderDeviceId)) {
      return 'rejected';
    }
    const checkAt = readTime();
    const { previousRoster, verifiedAtMs } = metadata;
    const historical = previousRoster !== undefined || verifiedAtMs !== undefined;
    if (historical && (previousRoster?.root !== senderRoot || !time(verifiedAtMs) || verifiedAtMs > checkAt)) return 'rejected';
    const deviceInput = { pinnedRoot: senderRoot, deviceId: senderDeviceId };
    const claimed = readSignedRosterDevice({ ...deviceInput, proof: metadata.roster, nowMs: checkAt });
    const signedBy = historical ? readSignedRosterDevice({ ...deviceInput, proof: previousRoster, nowMs: verifiedAtMs }) : claimed;
    if (!claimed || !signedBy || claimed.deviceKey !== signedBy.deviceKey) return 'rejected';
    if (historical && (signedBy.revision >= claimed.revision ||
        (signedBy.revision + 1 === claimed.revision && metadata.roster.record.predecessor !== signedBy.rosterHead))) {
      return 'rejected';
    }
    // The Relay timestamp can only place the old signature inside its signed
    // window. Current authorization comes from the independently verified head.
    const peer = verifyFriendsSignalIdentityProof({ api, proof: metadata.proof,
      device: { ...signedBy, peerProfileId: senderId }, peerProfileId: senderId, nowMs: historical ? verifiedAtMs : checkAt });
    if (!peer) return 'rejected';
    const pair = await pairs.readPair(receiver.profileId, senderId);
    if (pair?.pair.blocked || (pair && pair.peerRoot !== senderRoot)) return 'rejected';
    const rosterInput = { ...deviceInput, localProfileId: receiver.profileId, proof: metadata.roster };
    const history = await readRosterHistory?.({ ...rosterInput, signal });
    let observed = await rosters.observe({ ...rosterInput, nowMs: readTime(),
      headProof: history?.headProof ?? metadata.roster, predecessorProof: history?.predecessorProof });
    if (observed.decision === 'missing-authority-proof' && historical && !history?.headProof) {
      observed = await rosters.observe({ ...rosterInput, nowMs: readTime(),
        headProof: previousRoster, predecessorProof: history?.predecessorProof });
    }
    if (['missing-authority-proof', 'missing-ancestry', 'writer-transfer-unproven'].includes(observed.decision) &&
        mailbox.supportsFriendRosterChain === true) {
      const checkpoint = await rosters.readCheckpoint(rosterInput);
      const deadline = Math.min(expiresAtMs, claimed.expiresAtMs);
      if (!checkpoint || checkpoint.quarantined || !live(deadline)) return 'deferred';
      const missingRevisions = claimed.revision - checkpoint.head.revision;
      if (missingRevisions < 1 || missingRevisions > maximumRosterChainProofs) {
        return 'deferred';
      }
      const chain = await mailbox.fetchFriendRequestRosterChain({ ...address, knownRevision: checkpoint.head.revision,
        knownHead: checkpoint.head.digest, rosterHead: claimed.rosterHead }, { signal, beforeSend: () => requireLive(deadline) });
      if (!live(deadline)) return 'deferred';
      observed = await rosters.observeChain({ ...rosterInput, chain, nowMs: readTime() });
    }
    if (!['accepted', 'unchanged'].includes(observed.decision)) return 'deferred';
    const device = await rosters.readCurrentDevice({ ...rosterInput, nowMs: readTime() });
    if (!sameRosterDevice(device, claimed)) return 'rejected';
    const deadline = Math.min(expiresAtMs, device.expiresAtMs);
    if (!live(deadline)) return 'deferred';

    async function withSend(start) {
      const started = await rosters.useCurrentDevice({ ...rosterInput, nowMs: readTime() }, current => {
        if (!sameRosterDevice(current, device) || !live(deadline)) return false;
        start();
        return true;
      });
      if (started !== true) throw expired();
    }

    const envelope = await mailbox.fetchFriendRequest(address, { signal, withSend });
    if (envelope.expiresAtMs !== expiresAtMs || !Buffer.isBuffer(envelope.ciphertext)) return 'rejected';
    if (!live(deadline)) return 'deferred';
    const ciphertext = Buffer.from(envelope.ciphertext);

    const result = await rosters.useCurrentDevice({ ...rosterInput, nowMs: readTime() }, current => {
      if (!sameRosterDevice(current, device) || !live(deadline)) return null;
      return commitFirstContactPacket({ storage, localProfileId: receiver.profileId, localDeviceId: receiver.deviceId,
        localRoot, senderProfileId: senderId, senderDeviceId, senderRoot, requestId, expiresAtMs, ciphertext,
        now: readTime, requireCurrent: () => live(deadline), policy, maximumRequests, authorizePending,
        ...(returnRoute && { returnRoute, peerSignalPublicKey: Buffer.from(peer.publicKey.serialize()).toString('base64url') }),
        async openPacket({ tx, address: pairAddress, ciphertext }) {
          if (ciphertext[0] !== api.CiphertextMessageType.PreKey) return null;
          return bindSignal({ api, local: receiver, peer })(tx).decryptMessage(pairAddress, ciphertext);
        } });
    });
    if (result?.status === 'committed' || result?.status === 'duplicate') {
      return settle(address, createHash('sha256').update(ciphertext).digest('hex'), expiresAtMs, result.status);
    }
    if (!result || result.status === 'authority-expired' || result.status === 'signal-session-unavailable') return 'deferred';
    return 'rejected';
  }

  async function settle(address, digest, expiresAtMs, outcome) {
    counts[outcome]++;
    try {
      await mailbox.acknowledgeFriendRequest({ ...address, digest }, { signal, withSend(start) {
        requireLive(expiresAtMs);
        start();
      } });
      counts.settled++;
    } catch {
      counts.ackDeferred++;
      // Start the next attempt without a cursor bound to this connection.
      // The exact recipient's durable receipt does not need the sender roster.
      counts.nextCursor = null;
    }
    return null;
  }

  for (const item of page.items) {
    requireLive();
    try {
      const status = await processItem(item);
      if (status !== null) counts[status]++;
      if (counts.ackDeferred) break;
    } catch (error) {
      if (!['DM_RELAY_MAILBOX_DENIED', 'FRIENDS_FIRST_CONTACT_STALE'].includes(error?.code)) throw error;
      requireLive();
      counts.deferred++;
    }
  }
  return counts;
}

module.exports = { processFirstContactInboxPage };
