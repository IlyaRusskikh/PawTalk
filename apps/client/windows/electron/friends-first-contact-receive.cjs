'use strict';

const { createHash } = require('node:crypto');
const { maximumRosterChainProofs } = require('../../../../shared/dm-roster-checkpoint.mjs');
const { readAuthenticatedFriendRequestRoute } = require('./dm-relay-mailbox.cjs');
const { createDMSignalBinding } = require('./dm-signal-binding.cjs');
const { readSignedRosterDevice } = require('./dm-roster-reader.cjs');
const { verifyFriendsSignalIdentityProof } = require('./friends-signal-identity.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { commitFirstContactPacket, loadFirstContactReceipt,
  readFirstContactReceiptFromTransaction, readTemporaryIncomingRoom } = require('./friends-first-contact-inbox.cjs');
const { commitStagedGenericPreacceptFromTransaction, readStage } = require('./friends-first-contact-v2-inbox.cjs');
const { readDecisionGenesisFromTransaction } = require('./friends-first-contact-decision-genesis.cjs');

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
async function processFirstContactInboxPage({ mailbox, local, localRoot, storage, rosters, devices, api,
  cursor = null, signal, leaseExpiresAtMs, requireCurrent, readRosterHistory, policy, maximumRequests,
  authorizePending, withLocal, temporaryRoom: requestedRoom, onCommitted, recordLifecycleOrigin, localRosterHead,
  now = Date.now, bindSignal = createDMSignalBinding }) {
  const receiver = Object.freeze({ profileId: local?.profileId, deviceId: local?.deviceId, registrationId: local?.registrationId });
  if (!id(receiver.profileId) || !id(receiver.deviceId) || friendsProfileIdForRoot(localRoot) !== receiver.profileId ||
      !time(leaseExpiresAtMs) || typeof requireCurrent !== 'function' || (withLocal !== undefined && typeof withLocal !== 'function') ||
      (onCommitted !== undefined && typeof onCommitted !== 'function')) throw new Error('Invalid first-contact receiver');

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

  function underLocal(deadline, work) {
    if (!live(deadline)) return null;
    const fenced = requireAuthority => {
      if (typeof requireAuthority !== 'function') return null;
      const current = () => live(deadline) && requireAuthority() === true;
      return current() ? work(current) : null;
    };
    return withLocal ? withLocal(fenced) : fenced(() => true);
  }

  async function handoff(fence, start) {
    const started = await fence(requireAuthority => {
      if (!requireAuthority()) return false;
      start();
      return true;
    });
    if (started !== true) throw expired();
  }

  const localSend = deadline => start => handoff(work => underLocal(deadline, work), start);
  function metadataGuard(deadline) {
    return withLocal ? { signal, withSend: localSend(deadline) } : { signal, beforeSend: () => requireLive(deadline) };
  }
  function observeUnderLocal(deadline, observe) {
    return underLocal(deadline, async requireAuthority => {
      if (!requireAuthority()) return null;
      const result = await observe(commit => requireAuthority() ? commit() : false);
      return requireAuthority() ? result : null;
    });
  }

  requireLive();
  const localProof = localRosterHead && await rosters.readStoredProof({
    localProfileId: receiver.profileId, pinnedRoot: localRoot, nowMs: readTime() }).catch(() => null);
  const localDevice = localProof && readSignedRosterDevice({ pinnedRoot: localRoot, proof: localProof,
    deviceId: receiver.deviceId, nowMs: readTime() });
  const captureOrigin = localDevice?.rosterHead === localRosterHead
    ? (tx, input) => recordLifecycleOrigin(tx, { ...input, rosterProof: localProof,
      expectedRosterHead: localRosterHead }) : undefined;
  const returnRoute = readAuthenticatedFriendRequestRoute(mailbox, receiver);
  const temporaryRoom = readTemporaryIncomingRoom(requestedRoom);
  if (requestedRoom !== undefined && (!temporaryRoom || !withLocal || !returnRoute ||
      returnRoute.relayId !== temporaryRoom.relayId || returnRoute.generationId !== temporaryRoom.generationId)) throw expired();
  const routeBinding = temporaryRoom ? { temporaryRoom } : returnRoute && { returnRoute };
  const page = await mailbox.pendingFriendRequests(cursor, metadataGuard(leaseExpiresAtMs));
  requireLive();
  if (!Array.isArray(page?.items) || page.items.length > maximumPageItems ||
      (page.nextCursor !== null && !id(page.nextCursor))) throw new Error('Invalid first-contact inbox page');
  const counts = { committed: 0, duplicate: 0, rejected: 0, deferred: 0, settled: 0, ackDeferred: 0,
    nextCursor: page.nextCursor };
  const pairs = new FriendsPairStore({ storage, localProfileId: receiver.profileId });
  const receiptInput = ({ senderId, requestId }) => ({ localProfileId: receiver.profileId, localDeviceId: receiver.deviceId,
    senderProfileId: senderId, requestId, ...(temporaryRoom && { temporaryRoom }) });

  async function confirmStoredGenesis(address, deadline) {
    if (!mailbox.supportsDecisionHead) return true;
    if (typeof mailbox.confirmFriendDecisionGenesis !== 'function') return false;
    const stored = await storage.transaction(async tx => {
      const receipt = await readFirstContactReceiptFromTransaction(tx, receiptInput(address));
      if (!receipt) return null;
      return readDecisionGenesisFromTransaction(tx, {
        localProfileId: receiver.profileId, localDeviceId: receiver.deviceId,
        peerProfileId: address.senderId, requestId: address.requestId,
      });
    });
    if (!stored || !live(deadline)) return false;
    const withSend = start => handoff(work => underLocal(deadline, requireAuthority => storage.transaction(async tx => {
      const receipt = await readFirstContactReceiptFromTransaction(tx, receiptInput(address));
      const current = receipt && await readDecisionGenesisFromTransaction(tx, {
        localProfileId: receiver.profileId, localDeviceId: receiver.deviceId,
        peerProfileId: address.senderId, requestId: address.requestId,
      });
      if (!receipt || !current || JSON.stringify(current) !== JSON.stringify(stored) || !requireAuthority()) return false;
      return work(requireAuthority);
    })), start);
    try {
      await mailbox.confirmFriendDecisionGenesis({ requesterId: address.senderId,
        requestId: address.requestId, decisionGenesis: stored }, { signal, withSend });
      return true;
    } catch (error) {
      signal?.throwIfAborted();
      if (error?.code === 'FRIENDS_FIRST_CONTACT_STALE') throw error;
      return false;
    }
  }

  async function processItem(item) {
    const { senderId, requestId, expiresAtMs } = item ?? {};
    if (!id(senderId) || !id(requestId) || senderId === receiver.profileId || !time(expiresAtMs)) return 'rejected';
    if (!live(expiresAtMs)) return 'deferred';

    const address = { senderId, requestId };
    const receipt = await loadFirstContactReceipt({ storage, ...receiptInput(address) });
    if (receipt) {
      if (!await confirmStoredGenesis(address, expiresAtMs)) return 'deferred';
      if (mailbox.supportsDecisionHead && onCommitted) {
        try { await onCommitted(); } catch { /* A notice cannot undo the protected receipt. */ }
      }
      return settle(address, receipt.digest, expiresAtMs, 'duplicate');
    }

    const metadata = await mailbox.fetchFriendRequestSender(address, metadataGuard(expiresAtMs));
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
    const rosterDeadline = Math.min(expiresAtMs, claimed.expiresAtMs);
    const history = await readRosterHistory?.({ ...rosterInput, signal, withSend: localSend(rosterDeadline) });
    const observe = headProof => observeUnderLocal(rosterDeadline, withCommit => rosters.observe({ ...rosterInput, nowMs: readTime(),
      headProof, predecessorProof: history?.predecessorProof, ...(temporaryRoom && { withCommit }) }));
    let observed = await observe(history?.headProof ?? metadata.roster);
    if (!observed) return 'deferred';
    if (observed.decision === 'missing-authority-proof' && historical && !history?.headProof) {
      observed = await observe(previousRoster);
      if (!observed) return 'deferred';
    }
    if (['missing-authority-proof', 'missing-ancestry', 'writer-transfer-unproven'].includes(observed.decision) &&
        mailbox.supportsFriendRosterChain === true) {
      const checkpoint = await rosters.readCheckpoint(rosterInput);
      if (!checkpoint || checkpoint.quarantined || !live(rosterDeadline)) return 'deferred';
      const missingRevisions = claimed.revision - checkpoint.head.revision;
      if (missingRevisions < 1 || missingRevisions > maximumRosterChainProofs) {
        return 'deferred';
      }
      const chain = await mailbox.fetchFriendRequestRosterChain({ ...address, knownRevision: checkpoint.head.revision,
        knownHead: checkpoint.head.digest, rosterHead: claimed.rosterHead }, metadataGuard(rosterDeadline));
      observed = await observeUnderLocal(rosterDeadline, withCommit => rosters.observeChain({ ...rosterInput, chain, nowMs: readTime(),
        ...(temporaryRoom && { withCommit }) }));
    }
    if (!['accepted', 'unchanged'].includes(observed?.decision)) return 'deferred';
    const device = await rosters.readCurrentDevice({ ...rosterInput, nowMs: readTime() });
    if (!sameRosterDevice(device, claimed)) return 'rejected';
    const deadline = Math.min(expiresAtMs, device.expiresAtMs);
    if (!live(deadline)) return 'deferred';

    function underPeer(work) {
      return underLocal(deadline, requireLocal => rosters.useCurrentDevice({ ...rosterInput, nowMs: readTime() }, current => {
        const requireAuthority = () => requireLocal() && readTime() < current.expiresAtMs;
        return sameRosterDevice(current, device) && requireAuthority() ? work(requireAuthority) : null;
      }));
    }

    const withSend = start => handoff(work => underPeer(requireAuthority => storage.transaction(async tx => {
      const current = await pairs.readPairFromTransaction(tx, receiver.profileId, senderId);
      if (current?.pair.blocked || (current && current.peerRoot !== senderRoot) ||
          (current?.pair.revision ?? 0) !== (pair?.pair.revision ?? 0) || !requireAuthority()) return false;
      return work(requireAuthority);
    })), start);
    const envelope = await mailbox.fetchFriendRequest(address, { signal, withSend });
    if (envelope.expiresAtMs !== expiresAtMs || !Buffer.isBuffer(envelope.ciphertext)) return 'rejected';
    if (!live(deadline)) return 'deferred';
    const ciphertext = Buffer.from(envelope.ciphertext);

    const staged = mailbox.supportsPreacceptEvents && await storage.transaction(async tx => {
      const raw = await tx.getState('friends-first-contact-v2-stage',
        [receiver.profileId, receiver.deviceId, senderId].join('.'));
      return raw === null ? null : readStage(raw);
    });
    const needsSigner = Boolean(staged || mailbox.supportsDecisionHead);
    if (needsSigner && ((staged && (staged.senderDeviceId !== senderDeviceId || staged.requestId !== requestId)) ||
        !returnRoute || !localDevice || localDevice.rosterHead !== localRosterHead ||
        typeof devices?.usePreacceptReceiptSigner !== 'function')) {
      staged.ciphertext.fill(0);
      return 'deferred';
    }
    const commit = signer => underPeer(requireAuthority => commitFirstContactPacket({
      storage, localProfileId: receiver.profileId, localDeviceId: receiver.deviceId,
      localDeviceKey: localDevice && localDevice.rosterHead === localRosterHead ? localDevice.deviceKey : null,
      recordLifecycleOrigin: captureOrigin,
      localRoot, senderProfileId: senderId, senderDeviceId,
      senderDeviceKey: device.deviceKey, senderRosterHead: device.rosterHead,
      senderRoot, requestId, expiresAtMs, ciphertext,
      requestCommitment: metadata.requestCommitment,
      requireDecisionHead: mailbox.supportsDecisionHead === true,
      ...(mailbox.supportsDecisionHead && {
        decisionGenesisSigner: signer, decisionGenesisRosterHead: localRosterHead,
        decisionGenesisExpiresAtMs: localDevice.expiresAtMs,
      }),
      now: readTime, requireCurrent: requireAuthority, policy, maximumRequests, authorizePending,
      ...(routeBinding && { ...routeBinding, peerSignalPublicKey: Buffer.from(peer.publicKey.serialize()).toString('base64url') }),
      establishedPacket: ciphertext[0] === api.CiphertextMessageType.Whisper,
      deferOnOpaqueStage: mailbox.supportsPreacceptEvents === true,
      ...(staged && { pairedPreaccept: ({ tx, packet, nowMs, requireCurrent }) =>
        commitStagedGenericPreacceptFromTransaction({ tx, packet,
          input: { storage, localProfileId: receiver.profileId, localDeviceId: receiver.deviceId,
            localRoot, senderProfileId: senderId, senderRoot, senderDeviceId,
            relayId: returnRoute.relayId, generationId: returnRoute.generationId,
            requestId, eventId: staged.eventId, expiresAtMs: staged.expiresAtMs,
            requireCurrent, now: readTime },
          localDeviceKey: signer.localDeviceKey, signReceipt: signer.signReceipt,
          verifySenderDevice: () => ({ authoritative: true, deviceId: senderDeviceId,
            deviceKey: device.deviceKey, rosterHead: device.rosterHead }),
          verifyRecipientDevice: () => ({ authoritative: true, deviceId: receiver.deviceId,
            deviceKey: localDevice.deviceKey }),
          nowMs, requireCurrent,
          openPacket({ tx, address: pairAddress, ciphertext }) {
            if (ciphertext[0] !== api.CiphertextMessageType.Whisper) return null;
            return bindSignal({ api, local: receiver, peer })(tx).decryptMessage(pairAddress, ciphertext,
              { requireExistingSession: true });
          },
          sealReceipt({ tx, address: pairAddress, plaintext }) {
            return bindSignal({ api, local: receiver, peer })(tx).encryptMessage(pairAddress,
              plaintext, { requireWhisper: true });
          },
        }) }),
      async openPacket({ tx, address: pairAddress, ciphertext }) {
        if (ciphertext[0] !== api.CiphertextMessageType.PreKey && ciphertext[0] !== api.CiphertextMessageType.Whisper) return null;
        return bindSignal({ api, local: receiver, peer })(tx).decryptMessage(pairAddress, ciphertext);
      },
    }));
    let result;
    try {
      result = needsSigner ? await devices.usePreacceptReceiptSigner({
        profileId: receiver.profileId, deviceId: receiver.deviceId,
        signal, requireCurrent: () => live(deadline), work: commit,
      }) : await commit(null);
    } finally { staged?.ciphertext?.fill(0); }
    if (result?.status === 'committed' || result?.status === 'duplicate') {
      if (!await confirmStoredGenesis(address, expiresAtMs)) return 'deferred';
      if ((result.status === 'committed' || (result.status === 'duplicate' && mailbox.supportsDecisionHead)) &&
          !['withdrawn', 'expired'].includes(result.decision) && onCommitted) {
        try { await onCommitted(); } catch { /* A failed notice cannot undo a durable commit. */ }
      }
      return settle(address, createHash('sha256').update(ciphertext).digest('hex'), expiresAtMs, result.status);
    }
    if (!result || result.status === 'authority-expired' || result.status === 'signal-session-unavailable') return 'deferred';
    return 'rejected';
  }

  async function settle(address, digest, expiresAtMs, outcome) {
    counts[outcome]++;
    try {
      const withSend = start => handoff(work => underLocal(expiresAtMs, requireAuthority => storage.transaction(async tx => {
        const current = await readFirstContactReceiptFromTransaction(tx, receiptInput(address));
        if (current?.digest !== digest || !requireAuthority()) return false;
        return work(requireAuthority);
      })), start);
      await mailbox.acknowledgeFriendRequest({ ...address, digest }, { signal, withSend });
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
