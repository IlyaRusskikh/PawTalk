'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { contactCardLifetimeMs } = require('./friends-contact-exchange.cjs');
const { verifyPrivateContactCard } = require('./friends-contact-card.cjs');
const { verifyPrivateFriendRequest } = require('./friends-request-proof.cjs');
const { verifyVersionedRequest } = require('./friends-request-versioned.cjs');
const { openRelayMailbox } = require('./dm-relay-mailbox.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { stageOutgoingFriendProof, readOutgoingFriendPacket, readOutgoingFriendPacketFromTransaction } = require('./friends-proof-outbox.cjs');
const { createFirstContactSignalSealer } = require('./friends-first-contact-signal.cjs');
const { readSignedRosterDevice } = require('./dm-roster-reader.cjs');
const { saveFirstContactReturnFromTransaction } = require('./friends-first-contact-return.cjs');
const { saveFriendsRelationshipRequestFromTransaction } = require('./friends-relationship-proof.cjs');
const { readCrossedRequestDeadline } = require('./friends-crossed-request-authority.cjs');
const { saveFirstContactIntent, loadFirstContactIntent, clearFirstContactIntent, readFirstContactIntentFromTransaction } =
  require('./friends-first-contact-intent.cjs');

const id = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const requestSubmitScope = 1;

async function verifyIntent(intent, nowMs) {
  const { proof, peerCard, localProfileId, peerProfileId, admissionExpiresAtMs, issuedNotBeforeMs } = intent ?? {};
  if (!time(nowMs) || !time(admissionExpiresAtMs) || !time(issuedNotBeforeMs) || !time(peerCard?.expiresAtMs) ||
      !time(proof?.expiresAtMs) || !time(proof?.issuedAtMs) || proof.issuedAtMs < issuedNotBeforeMs ||
      issuedNotBeforeMs >= admissionExpiresAtMs) return { status: 'invalid-intent' };
  const expiresAtMs = Math.min(proof.expiresAtMs, admissionExpiresAtMs, peerCard.expiresAtMs);
  if (nowMs >= expiresAtMs) return { status: 'intent-expired' };
  if (proof.version === 2) {
    if (proof.decisionFloor !== 'decision-epoch-v2' || proof.senderProfileId !== localProfileId ||
        proof.recipientProfileId !== peerProfileId || proof.requestId !== intent.proof.requestId ||
        proof.senderRoot !== intent.proof.senderRoot) return { status: 'invalid-intent' };
  } else {
    const verified = await verifyPrivateFriendRequest({ proof, expectedSenderProfileId: localProfileId,
      expectedRecipientProfileId: peerProfileId, pinnedSenderRoot: proof.senderRoot, nowMs });
    if (verified.status !== 'verified') return { status: 'invalid-intent' };
  }
  const card = verifyPrivateContactCard({ card: peerCard, expectedProfileId: peerProfileId,
    pinnedRoot: null, nowMs, maxLifetimeMs: contactCardLifetimeMs });
  if (card.status !== 'verified-card' || card.identity.purpose !== 'friend-request') {
    return { status: 'invalid-contact-card' };
  }
  if (intent.temporaryRoom) return card.identity.routes.length === 0
    ? { status: 'valid', pinnedRoot: card.identity.profileRoot, expiresAtMs }
    : { status: 'invalid-contact-card' };
  const route = card.identity.routes.find(item => item.relayId === intent.relayId && item.generationId === intent.generationId);
  return route ? { status: 'valid', route, pinnedRoot: card.identity.profileRoot, expiresAtMs } : { status: 'route-unavailable' };
}

// Persist a signed request before directory access or claiming remote keys.
// Only main receives the bearer or the resulting protected intent.
async function queueFirstContactRequest({ storage, intent, now = Date.now }) {
  const snapshot = structuredClone(intent);
  const checked = await verifyIntent(snapshot, now());
  if (checked.status !== 'valid') return { status: checked.status };
  return saveFirstContactIntent({ storage, intent: snapshot, now });
}

function bindRoute(intent, route, localRosterHead, device, signedProof = intent.proof) {
  const temporary = intent.temporaryRoom;
  return createHash('sha256').update(signatureFrame('pawtalk-friends-first-contact-outbox-route-v1',
    intent.localDeviceId, intent.peerDeviceId, route.relayId, route.generationId, route.origin,
    route.tlsFingerprint, localRosterHead, device.rosterHead, device.deviceKey, signedProof.signature,
    String(intent.issuedNotBeforeMs), String(intent.admissionExpiresAtMs),
    createHash('sha256').update(intent.friendCode).digest('hex'),
    ...(temporary ? [temporary.serverId, temporary.endpointId, temporary.authorityId] : []))).digest('hex');
}

function staleAuthority() {
  return Object.assign(new Error('First-contact authorization expired'), { code: 'FRIENDS_FIRST_CONTACT_STALE' });
}

// Main supplies a current local route lease and fetches signed roster proofs
// through an authorized directory. acquireRoute returns {rosterHead,
// expiresAtMs, requireCurrent, signChallenge, release}. verifyPending may
// only inspect local authorization while the roster lock is held.
function createFirstContactRequestWorker({ api, local, storage, rosters, acquireRoute, acquireTemporaryRoute, readRosterProof,
  readSenderCard, readSenderSignalProof, issueRequestV2, issueRequestCommitment,
  policy, maximumRequests, verifyPending, recordLifecycleOrigin, openMailbox = openRelayMailbox,
  createSealer = createFirstContactSignalSealer, readLocalSenderDevice, now = Date.now }) {
  const sender = Object.freeze({ profileId: local.profileId, deviceId: local.deviceId, registrationId: local.registrationId });
  const pairs = new FriendsPairStore({ storage, localProfileId: sender.profileId });
  const running = new Set();

  async function resume({ requestId, signal } = {}) {
    if (!id(requestId)) throw new Error('Invalid first-contact request');
    if (running.has(requestId)) return { status: 'busy' };
    if (running.size >= 32) return { status: 'busy' };
    running.add(requestId);
    let lease;
    let mailbox;
    try {
      signal?.throwIfAborted();
      const intentKey = { localProfileId: sender.profileId, requestId };
      const intent = await loadFirstContactIntent({ storage, ...intentKey });
      if (!intent) return { status: 'intent-unavailable' };
      if (intent.localDeviceId !== sender.deviceId) return { status: 'device-mismatch' };
      const encoded = JSON.stringify(intent);
      const matchesIntent = candidate => candidate !== null && JSON.stringify(candidate) === encoded;
      let lastTime = 0;
      function readTime() {
        signal?.throwIfAborted();
        const ms = now();
        if (!time(ms) || ms < lastTime) throw staleAuthority();
        lastTime = ms;
        return ms;
      }
      const checked = await verifyIntent(intent, readTime());
      if (checked.status !== 'valid') return { status: checked.status };
      const { pinnedRoot, expiresAtMs } = checked;
      const temporary = intent.temporaryRoom;
      const { peerProfileId, peerDeviceId } = intent;
      const scope = { localProfileId: sender.profileId, peerProfileId, type: 'request', requestId };
      const snapshot = await pairs.readPair(sender.profileId, peerProfileId);
      if (snapshot?.pair.blocked || (snapshot && snapshot.peerRoot !== pinnedRoot)) return { status: 'pair-unavailable' };
      let expectedPairRevision = intent.expectedPairRevision;
      const pair = snapshot?.pair;
      // Exactly one newly received, still pending request may have raced this
      // intent. The protected writer must still verify that request and route.
      if (!temporary && pair?.revision === expectedPairRevision + 1 && pair.friendSinceMs === null &&
          pair.closedThroughMs < intent.proof.issuedAtMs && pair.requests.some(row => row.status === 'pending' &&
            row.senderProfileId === peerProfileId && row.expiresAtMs > readTime())) {
        expectedPairRevision = pair.revision;
      }

      if (temporary) {
        const { serverId, endpointId, authorityId } = temporary;
        const expected = { endpointId, authorityId, relayId: intent.relayId, generationId: intent.generationId };
        lease = await acquireTemporaryRoute?.({ serverId, expected, local: sender, peerProfileId, signal });
        if (lease?.authorityId !== authorityId || lease.endpointId !== endpointId || lease.route?.relayId !== intent.relayId ||
            lease.route.generationId !== intent.generationId || typeof lease.withAuthority !== 'function' ||
            typeof lease.openTLS !== 'function') return { status: 'route-unavailable' };
      } else {
        lease = await acquireRoute({ route: checked.route, local: sender, peerProfileId, signal });
      }
      const route = temporary ? lease.route : checked.route;
      if (!id(lease?.rosterHead) || !time(lease.expiresAtMs) ||
          typeof lease.requireCurrent !== 'function' || typeof lease.signChallenge !== 'function' ||
          (lease.withCurrent !== undefined && typeof lease.withCurrent !== 'function') ||
          typeof lease.release !== 'function') return { status: 'route-unavailable' };
      const localRosterHead = lease.rosterHead;
      const localProof = recordLifecycleOrigin ? await rosters.readStoredProof({ localProfileId: sender.profileId,
        pinnedRoot: intent.proof.senderRoot, nowMs: readTime() }).catch(() => null) : null;
      let localDevice = readSignedRosterDevice({ pinnedRoot: intent.proof.senderRoot,
        proof: localProof, deviceId: sender.deviceId, nowMs: readTime() });
      if (intent.proof.version === 2) {
        const selected = readLocalSenderDevice ? await readLocalSenderDevice({ localProfileId: sender.profileId,
          senderRoot: intent.proof.senderRoot, deviceId: sender.deviceId,
          rosterHead: localRosterHead, nowMs: readTime() }) : localDevice ??
          readSignedRosterDevice({ pinnedRoot: intent.proof.senderRoot,
            proof: await rosters.readStoredProof({ localProfileId: sender.profileId,
              pinnedRoot: intent.proof.senderRoot, nowMs: readTime() }),
            deviceId: sender.deviceId, nowMs: readTime() });
        if (selected?.authoritative === false || selected?.deviceId !== sender.deviceId ||
            selected.rosterHead !== localRosterHead || typeof selected.deviceKey !== 'string') {
          return { status: 'sender-roster-unavailable' };
        }
        localDevice = selected;
      }
      const captureOrigin = localDevice?.rosterHead === localRosterHead && recordLifecycleOrigin
        ? (tx, input) => recordLifecycleOrigin(tx, { ...input, rosterProof: localProof,
          expectedRosterHead: localRosterHead }) : undefined;
      const routeDeadline = Math.min(expiresAtMs, lease.expiresAtMs);
      const live = deadline => readTime() < deadline && lease.requireCurrent() === true;
      function withLocal(deadline, work) {
        if (!live(deadline)) return null;
        const authorized = requireAuthority => {
          if (typeof requireAuthority !== 'function') return null;
          const current = () => live(deadline) && requireAuthority() === true;
          return current() ? work(current) : null;
        };
        if (temporary) return lease.withAuthority(authorized);
        return lease.withCurrent ? lease.withCurrent(authorized) : authorized(() => true);
      }
      const withRoute = work => withLocal(routeDeadline, work);
      async function expectedPair(tx, revision) {
        const pair = await pairs.readPairFromTransaction(tx, sender.profileId, peerProfileId);
        return !pair?.pair.blocked && (!pair || pair.peerRoot === pinnedRoot) && (pair?.pair.revision ?? 0) === revision;
      }
      async function handoff(fence, start, check) {
        const valid = await fence(requireAuthority => storage.transaction(async tx => {
          if (!matchesIntent(await readFirstContactIntentFromTransaction(tx, intentKey)) ||
              !(await check(tx)) || !requireAuthority()) return false;
          start();
          return true;
        }));
        if (valid !== true) throw staleAuthority();
      }
      const beforeLookup = start => handoff(withRoute, start, tx => expectedPair(tx, snapshot?.pair.revision ?? 0));
      if (!live(routeDeadline)) return { status: 'authority-expired' };
      mailbox = await openMailbox({ origin: route.origin, expected: {
        relayId: route.relayId, generationId: route.generationId, fingerprint: route.tlsFingerprint,
        profileId: sender.profileId, deviceId: sender.deviceId, rosterHead: localRosterHead, scopes: requestSubmitScope,
      }, async signChallenge(input) {
        if (!live(routeDeadline)) throw staleAuthority();
        const signed = await lease.signChallenge(input);
        if (!live(routeDeadline)) throw staleAuthority();
        return signed;
      }, ...((temporary || lease.withCurrent) && { withHandshakeSend: beforeLookup }),
      ...(temporary && { openTLS: lease.openTLS }),
      signal: temporary ? lease.signal : lease.policySignal ? AbortSignal.any([signal, lease.policySignal]) : signal });
      if (!live(routeDeadline)) return { status: 'authority-expired' };

      const record = await readRosterProof({ route, mailbox, pinnedRoot, localProfileId: sender.profileId, peerProfileId, peerDeviceId,
        requestId, friendCode: intent.friendCode, issuedNotBeforeMs: intent.issuedNotBeforeMs, signal, withSend: beforeLookup });
      if (!record?.proof || (record.chain !== undefined && !Array.isArray(record.chain)) ||
          (record.expiresAtMs !== undefined && !time(record.expiresAtMs)) || !live(routeDeadline)) return { status: 'roster-unavailable' };
      const lookupDeadline = Math.min(routeDeadline, record.expiresAtMs ?? Infinity);
      if (!live(lookupDeadline)) return { status: 'authority-expired' };
      const rosterInput = { localProfileId: sender.profileId, pinnedRoot, proof: record.proof, deviceId: peerDeviceId };
      const observe = (nowMs, withCommit) => record.chain?.length
        ? rosters.observeChain({ ...rosterInput, chain: record.chain, nowMs, ...(withCommit && { withCommit }) })
        : rosters.observe({ ...rosterInput, headProof: record.headProof, predecessorProof: record.predecessorProof,
          nowMs, ...(withCommit && { withCommit }) });
      const observed = temporary ? await withLocal(lookupDeadline, current => current()
        ? observe(readTime(), commit => current() ? commit() : false) : null)
        : await observe(readTime());
      if (!['accepted', 'unchanged'].includes(observed?.decision)) return { status: 'roster-unavailable' };
      const device = await rosters.readCurrentDevice({ ...rosterInput, nowMs: readTime() });
      if (!device || device.deviceId !== peerDeviceId) {
        return { status: 'device-unavailable' };
      }
      const deadline = Math.min(lookupDeadline, device.expiresAtMs);
      let signedProof = intent.proof;
      if (signedProof.version === 2) {
        if (typeof issueRequestV2 !== 'function') return { status: 'issuer-unavailable' };
        const issued = await withLocal(deadline, current => issueRequestV2({ recipientProfileId: peerProfileId,
          senderDeviceId: sender.deviceId, senderDeviceKey: localDevice.deviceKey,
          senderRosterHead: localRosterHead,
          recipientDeviceId: device.deviceId, recipientDeviceKey: device.deviceKey,
          requestId, issuedAtMs: signedProof.issuedAtMs, expiresAtMs: signedProof.expiresAtMs,
          requireCurrent: current }));
        if (issued?.status !== 'issued-request') return { status: 'issuer-unavailable' };
        const checkedV2 = await verifyVersionedRequest({ proof: issued.proof,
          expectedSenderProfileId: sender.profileId, expectedRecipientProfileId: peerProfileId,
          pinnedSenderRoot: intent.proof.senderRoot, nowMs: readTime(),
          verifySenderDevice: () => ({ authoritative: true,
            deviceId: sender.deviceId, deviceKey: localDevice.deviceKey,
            rosterHead: localRosterHead }),
          verifyRecipientDevice: () => ({ authoritative: true,
            deviceId: device.deviceId, deviceKey: device.deviceKey }) });
        if (checkedV2.status !== 'verified' || issued.proof.requestId !== requestId) return { status: 'issuer-unavailable' };
        signedProof = issued.proof;
      }
      const routeBinding = bindRoute(intent, route, localRosterHead, device, signedProof);
      const packetArgs = { storage, scope, envelopeId: requestId, routeBinding, now: readTime };

      const sameDevice = current => current?.deviceId === device.deviceId && current.deviceKey === device.deviceKey && current.rosterHead === device.rosterHead;
      function withPeer(work) {
        return withLocal(deadline, requireLocal => rosters.useCurrentDevice({ ...rosterInput, nowMs: readTime() }, current => {
          const requireBoth = () => requireLocal() && readTime() < current.expiresAtMs;
          return sameDevice(current) && requireBoth() ? work(requireBoth) : null;
        }));
      }

      let packet = await readOutgoingFriendPacket(packetArgs);
      if (!packet) {
        const beforeClaim = start => handoff(withPeer, start, tx => expectedPair(tx, expectedPairRevision));
        let preKeyProof;
        try {
          preKeyProof = await mailbox.claimSignalPreKey({ recipientId: peerProfileId,
            recipientDeviceId: peerDeviceId, requestId, friendCode: intent.friendCode }, { withSend: beforeClaim, signal });
        } catch (error) {
          if (error?.code !== 'DM_RELAY_MAILBOX_BUSY') throw error;
          return live(deadline) ? { status: 'retry', requestId, phase: 'prekey-claim' } : { status: 'authority-expired' };
        }
        if (!live(deadline)) return { status: 'authority-expired' };
        if (preKeyProof === null) return { status: 'waiting-for-prekeys', requestId };
        const senderCard = await readSenderCard({ local: sender, signal });
        if (!live(deadline)) return { status: 'authority-expired' };
        const sealer = createSealer({ api, local: sender,
          senderDeviceKey: localDevice?.deviceKey, senderRosterHead: localRosterHead,
          device: { ...device, peerProfileId },
          route, preKeyProof, senderCard, nowMs: readTime() });
        if (!sealer) return { status: 'prekey-proof-unavailable' };
        const commitDeadline = Math.min(deadline, preKeyProof.expiresAtMs, senderCard.expiresAtMs);
        // The proof planner can make higher-level local calls. Hold both
        // rosters only for its protected reads and the actual staging writer.
        const protectedStorage = { async transaction(work, beforeCommit) {
          const guarded = await withPeer(async requireAuthority => {
            const fence = () => {
              if (!requireAuthority() || !live(commitDeadline)) throw staleAuthority();
            };
            const result = await storage.transaction(async tx => {
              fence();
              if (!matchesIntent(await readFirstContactIntentFromTransaction(tx, intentKey))) throw staleAuthority();
              const result = await work(tx);
              fence();
              return result;
            }, () => { fence(); beforeCommit?.(); });
            return { result };
          });
          if (!guarded) throw staleAuthority();
          return guarded.result;
        } };
        const prepared = await stageOutgoingFriendProof({ ...packetArgs, storage: protectedStorage,
          recordLifecycleOrigin: captureOrigin,
          expectedPairRevision, authorityExpiresAtMs: commitDeadline,
          readPendingDeadline: temporary || verifyPending ? undefined : (tx, pending) => readCrossedRequestDeadline(tx, {
            localProfileId: sender.profileId, localDeviceId: sender.deviceId, peerProfileId, peerDeviceId, peerRoot: pinnedRoot,
            peerSignalPublicKey: sealer.peerSignalPublicKey, direction: 'incoming', pending, readTime,
          }),
          requireCurrent: () => live(commitDeadline), async sealPacket(info) {
            const ciphertext = await sealer(info);
            const saved = await saveFirstContactReturnFromTransaction(info.tx, {
              direction: 'outgoing', localProfileId: sender.profileId, localDeviceId: sender.deviceId,
              peerProfileId, peerDeviceId, peerRoot: pinnedRoot, peerSignalPublicKey: sealer.peerSignalPublicKey,
              ...(temporary ? { temporaryRoom: { serverId: temporary.serverId, authorityId: temporary.authorityId,
                relayId: route.relayId, generationId: route.generationId } } : { route }),
              requestId, requestDigest: info.requestDigest, expiresAtMs: info.expiresAtMs,
            });
            if (!saved) throw new Error('Conflicting first-contact response route');
            const stagedPair = await pairs.readPairFromTransaction(info.tx, sender.profileId, peerProfileId);
            if (!await saveFriendsRelationshipRequestFromTransaction(info.tx, { localProfileId: sender.profileId,
              peerProfileId, pair: stagedPair?.pair, proof: info.proof, nowMs: readTime() })) {
              throw new Error('Conflicting first-contact relationship proof');
            }
            return ciphertext;
          }, input: {
            ...scope, localRoot: intent.proof.senderRoot, peerCard: intent.peerCard, proof: signedProof,
            verifyRecipientDevice: () => ({ authoritative: true,
              deviceId: device.deviceId, deviceKey: device.deviceKey }),
            verifySenderDevice: signedProof.version === 2 ? () => ({ authoritative: true,
              deviceId: sender.deviceId, deviceKey: localDevice.deviceKey,
              rosterHead: localRosterHead }) : undefined,
            maxCardLifetimeMs: contactCardLifetimeMs, policy, maximumRequests, authorizePending: temporary ? undefined : verifyPending,
            admission: { proofKind: 'targeted-friend-code', senderProfileId: sender.profileId,
              recipientProfileId: peerProfileId, issuedNotBeforeMs: intent.issuedNotBeforeMs,
              expiresAtMs: intent.admissionExpiresAtMs },
          } });
        if (!['staged', 'already-staged'].includes(prepared.status)) return { status: prepared.status };
        packet = await readOutgoingFriendPacket(packetArgs);
        if (!packet) return { status: 'outbox-unavailable' };
      }
      const beforeSend = start => handoff(withPeer, start, async tx => {
        const current = await readOutgoingFriendPacketFromTransaction(tx, packetArgs);
        return current !== null && current.expiresAtMs === packet.expiresAtMs &&
          current.ciphertext.equals(packet.ciphertext);
      });
      const senderProof = await readSenderSignalProof({ local: sender, rosterHead: localRosterHead, signal });
      if (!senderProof || senderProof.profileId !== sender.profileId || senderProof.deviceId !== sender.deviceId ||
          senderProof.rosterHead !== localRosterHead) return { status: 'sender-proof-unavailable' };
      let requestCommitment;
      if (mailbox.supportsDecisionHead) {
        if (signedProof.version !== 2 || typeof issueRequestCommitment !== 'function') {
          return { status: 'decision-head-required' };
        }
        requestCommitment = await issueRequestCommitment({ request: signedProof,
          relayId: route.relayId, generationId: route.generationId,
          recipientDeviceId: peerDeviceId, expiresAtMs: packet.expiresAtMs,
          requireCurrent: () => live(Math.min(deadline, packet.expiresAtMs)) });
        if (!requestCommitment) return { status: 'decision-head-required' };
      }
      let result;
      try {
        result = await mailbox.submitDeviceFriendRequest({ recipientId: peerProfileId,
          recipientDeviceId: peerDeviceId, requestId, senderProof,
          ...(requestCommitment && { requestCommitment }),
          friendCode: intent.friendCode, expiresAtMs: packet.expiresAtMs, ciphertext: packet.ciphertext }, { withSend: beforeSend, signal });
      } catch (error) {
        if (error?.code !== 'DM_RELAY_MAILBOX_BUSY') throw error;
        return live(Math.min(deadline, packet.expiresAtMs))
          ? { status: 'retry', requestId, phase: 'request-submit' } : { status: 'authority-expired' };
      }
      await clearFirstContactIntent({ storage, intent });
      return { status: 'relay-accepted', requestId, expiresAtMs: result.expiresAtMs };
    } catch (error) {
      if (error?.code === 'FRIENDS_FIRST_CONTACT_STALE') return { status: 'authority-expired' };
      throw error;
    } finally {
      try {
        try {
          mailbox?.close();
        } finally {
          if (typeof lease?.release === 'function') await lease.release();
        }
      } finally {
        running.delete(requestId);
      }
    }
  }

  return Object.freeze({ resume });
}

module.exports = { createFirstContactRequestWorker, queueFirstContactRequest };
