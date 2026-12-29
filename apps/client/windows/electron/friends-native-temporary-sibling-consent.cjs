'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { openRelayMailbox, readAuthenticatedDirectMailboxRoute, readAuthenticatedDirectMailboxStorage } = require('./dm-relay-mailbox.cjs');
const { readSignedRosterDevice } = require('./dm-roster-reader.cjs');
const { readTemporaryIncomingRoom } = require('./friends-first-contact-inbox.cjs');
const { acquireTemporaryRoomRoute } = require('./friends-local-relay-route.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { readOwnDeviceSyncAuthority } = require('./friends-own-device-sync-authority.cjs');
const { readFriendsRelationshipEvidenceFromTransaction, readStagedFriendsRelationshipEvidenceFromTransaction,
  withCurrentStagedFriendsRelationship } = require('./friends-relationship-proof.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { verifyFriendsSignalIdentityProof } = require('./friends-signal-identity.cjs');

const namespace = 'friends-temp-sibling-consent';
const maximumJournalEntries = 16;
const directScopes = 4 | 8;
const approvedRoutes = new WeakMap();
const routeFields = ['origin', 'tlsFingerprint', 'relayId', 'generationId'];
const id = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const equal = (left, right) => JSON.stringify(left) === JSON.stringify(right);

// No additional HTTP fields are needed. Both endpoints independently derive
// this opaque operation ID from the same signed relationship and roster heads.
function temporarySiblingAttemptId(episodeId, room, contact, original, siblingDeviceId) {
  const fields = [episodeId, room?.relayId, room?.generationId, contact?.profileId, contact?.deviceId,
    contact?.rosterHead, original?.profileId, original?.deviceId, original?.rosterHead, siblingDeviceId];
  if (!fields.every(id) || contact.profileId === original.profileId || original.deviceId === siblingDeviceId) return null;
  return createHash('sha256').update(signatureFrame('pawtalk-temporary-sibling-consent-attempt-v1', ...fields)).digest('hex');
}

function authenticatedRoomMailbox(mailbox, route, profileId, deviceId) {
  const observed = readAuthenticatedDirectMailboxRoute(mailbox, profileId, deviceId, 'send');
  readAuthenticatedDirectMailboxRoute(mailbox, profileId, deviceId, 'receive');
  return routeFields.every(field => route[field] === observed[field]) && mailbox.supportsTemporarySiblingRoster &&
    readAuthenticatedDirectMailboxStorage(mailbox, profileId, deviceId) === 'volatile';
}

function selectionClock(clock, signal, requireCurrent) {
  let observedAt = 0;
  return () => {
    const now = clock();
    if (signal.aborted || requireCurrent() !== true || !time(now) || now < observedAt) return null;
    observedAt = now;
    return now;
  };
}

function scopeInput({ storage, signal, requireCurrent, temporaryRoom } = {}) {
  return typeof storage?.transaction === 'function' && signal instanceof AbortSignal && typeof requireCurrent === 'function'
    ? readTemporaryIncomingRoom(temporaryRoom) : null;
}

function readReady(reply, peerProfileId, peerDeviceId) {
  if (reply?.state !== 'ready' || reply.peerProfileId !== peerProfileId || reply.peerDeviceId !== peerDeviceId ||
      !id(reply.digest) || !time(reply.challengeExpiresAtMs) || !time(reply.routeExpiresAtMs) ||
      reply.challengeExpiresAtMs >= reply.routeExpiresAtMs) return null;
  const { digest, challengeExpiresAtMs, routeExpiresAtMs } = reply;
  return Object.freeze({ digest, challengeExpiresAtMs, routeExpiresAtMs });
}

function bindingFrom(offer, result, at) {
  if (result?.active !== true || !time(result.sendRevision) || !time(result.receiveRevision) ||
      !time(result.expiresAtMs) || result.expiresAtMs > offer.routeExpiresAtMs || result.expiresAtMs <= at) return null;
  return Object.freeze({ digest: offer.digest, sendRevision: result.sendRevision, receiveRevision: result.receiveRevision,
    expiresAtMs: result.expiresAtMs });
}

function readJournal(input) {
  const { episodeId, context, room, notice, expiresAtMs, offer, peerRosterHead, approved } = input ?? {};
  const temporaryRoom = readTemporaryIncomingRoom(room);
  if (!id(episodeId) || !id(context?.senderDeviceId) || !id(context?.recipientDeviceId) || !id(context?.rosterHead) ||
      !time(context.routeRevision) || !temporaryRoom || !time(expiresAtMs) || !time(notice?.expiresAtMs) ||
      ![notice.attemptId, notice.ticket, notice.peerProfileId, notice.peerDeviceId].every(id) ||
      (offer !== undefined && (!id(offer?.digest) || !time(offer.challengeExpiresAtMs) || !time(offer.routeExpiresAtMs) ||
        offer.challengeExpiresAtMs >= offer.routeExpiresAtMs)) ||
      (peerRosterHead !== undefined && (!id(peerRosterHead) || offer === undefined)) ||
      (approved !== undefined && (approved !== true || peerRosterHead === undefined))) return null;
  const { senderDeviceId, recipientDeviceId, rosterHead, routeRevision } = context;
  return Object.freeze({ episodeId, context: { senderDeviceId, recipientDeviceId, rosterHead, routeRevision }, room: temporaryRoom,
    notice: { attemptId: notice.attemptId, ticket: notice.ticket, peerProfileId: notice.peerProfileId,
      peerDeviceId: notice.peerDeviceId, expiresAtMs: notice.expiresAtMs }, expiresAtMs,
    ...(offer !== undefined && { offer: { digest: offer.digest, challengeExpiresAtMs: offer.challengeExpiresAtMs, routeExpiresAtMs: offer.routeExpiresAtMs } }),
    ...(peerRosterHead !== undefined && { peerRosterHead }), ...(approved !== undefined && { approved }) });
}

async function loadJournals(tx, key) {
  const raw = await tx.getState(namespace, key);
  if (raw === null) return [];
  try {
    const body = raw.length <= maximumJournalEntries * 2048 && JSON.parse(raw.toString('utf8'));
    const journals = Array.isArray(body?.journals) && body.journals.length <= maximumJournalEntries && body.journals.map(readJournal);
    if (!journals || journals.some((item, index) => !item || (index && journals[index - 1]?.notice.peerProfileId >= item.notice.peerProfileId)) ||
        raw.toString('utf8') !== JSON.stringify({ version: 1, journals })) throw new Error('Invalid temporary sibling consent journal');
    return journals;
  } finally { raw.fill(0); }
}

async function saveJournals(tx, key, journals) {
  const bytes = Buffer.from(JSON.stringify({ version: 1, journals }));
  try { await tx.putState(namespace, key, bytes); } finally { bytes.fill(0); }
}

function readNativeTemporarySiblingConsent(candidate) {
  const scope = approvedRoutes.get(candidate);
  return scope?.requireCurrent() === true ? scope : null;
}

function verifiedCandidate({ provenance, binding, pin, current, release, revalidate }) {
  let released = false;
  const requireCurrent = () => !released && current();
  const candidate = Object.freeze({ status: 'active', release() { if (!released) { released = true; release(); } },
    async revalidate() { return requireCurrent() && await revalidate() && requireCurrent(); } });
  approvedRoutes.set(candidate, Object.freeze({ ...provenance, ...binding, pin, requireCurrent }));
  return candidate;
}

function createNativeTemporarySiblingConsent({ identity, devices, rosters, membership, temporaryDirect, api, openTLS,
  clock = Date.now, acquireRoom = acquireTemporaryRoomRoute, openMailbox = openRelayMailbox }) {
  async function publishLocalSignalIdentity({ storage, profileId, deviceId, localRoot, rosterHead, readTime, current, mailbox, guard }) {
    const nowMs = readTime();
    if (nowMs === null || !current() || friendsProfileIdForRoot(localRoot) !== profileId) return false;
    const rosterProof = await rosters.readStoredProof({ localProfileId: profileId, pinnedRoot: localRoot, nowMs });
    if (!rosterProof || !current()) return false;
    const proof = await devices.issueSignalIdentityProof({ profileId, deviceId, rosterProof, rosters,
      storage, api, clock, signal: guard.signal });
    if (proof?.profileId !== profileId || proof.deviceId !== deviceId || proof.rosterHead !== rosterHead || !current()) return false;
    await mailbox.publishSignalIdentity(proof, guard);
    return current();
  }

  async function request(input) {
    const room = scopeInput(input);
    if (!room || typeof temporaryDirect?.acquireRoute !== 'function') return null;
    const { storage, signal, requireCurrent, localProfileId, peerProfileId, peerRoot, anchorPeerDeviceId, siblingDeviceId } = input;
    if (![localProfileId, peerProfileId, anchorPeerDeviceId, siblingDeviceId].every(id) || anchorPeerDeviceId === siblingDeviceId ||
        friendsProfileIdForRoot(peerRoot) !== peerProfileId) return null;
    const readTime = selectionClock(clock, signal, requireCurrent);
    const pairs = new FriendsPairStore({ storage, localProfileId });
    async function readEpisode(tx) {
      const nowMs = readTime();
      if (nowMs === null) return null;
      const stored = await pairs.readPairFromTransaction(tx, localProfileId, peerProfileId);
      if (stored?.peerRoot !== peerRoot) return null;
      const evidence = await readFriendsRelationshipEvidenceFromTransaction(tx, { localProfileId, peerProfileId, pair: stored.pair, nowMs });
      return evidence && { episodeId: evidence.episodeId, revision: stored.pair.revision };
    }
    let lease;
    let handedOff = false;
    try {
      const episode = await storage.transaction(readEpisode);
      if (!episode) return null;
      lease = await temporaryDirect.acquireRoute({ storage, profileId: localProfileId, peerId: peerProfileId,
        peerDeviceId: anchorPeerDeviceId, temporaryRoom: room, signal, requireCurrent: () => readTime() !== null });
      if (!lease || lease.context?.pairRevision !== episode.revision || !equal(room, lease.temporaryRoom) ||
          !authenticatedRoomMailbox(lease.mailbox, lease.route, localProfileId, lease.context.localDeviceId)) return null;
      const { localRosterHead, peerRosterHead } = lease.rosterHeads;
      const { localDeviceId } = lease.context;
      const nowMs = readTime();
      if (nowMs === null) return null;
      const roster = await rosters.readStoredProof({ localProfileId, pinnedRoot: peerRoot, nowMs });
      const sibling = readSignedRosterDevice({ pinnedRoot: peerRoot, proof: roster, deviceId: siblingDeviceId, nowMs });
      if (sibling?.rosterHead !== peerRosterHead) return null;
      const attemptId = temporarySiblingAttemptId(episode.episodeId, room,
        { profileId: localProfileId, deviceId: localDeviceId, rosterHead: localRosterHead },
        { profileId: peerProfileId, deviceId: anchorPeerDeviceId, rosterHead: peerRosterHead }, siblingDeviceId);
      const anchorDigest = lease.routeBinding.digest;
      const current = () => readTime() !== null && lease.requireCurrent() === true;
      const guard = { signal: lease.signal, withSend: start => lease.withCurrent(async current => {
        if (current() && equal(await storage.transaction(readEpisode), episode) && current()) {
          if (typeof lease.withHandoff === 'function') await lease.withHandoff(start);
          else start();
        }
      }) };
      const local = await identity.get();
      if (local?.profileId !== localProfileId || !await publishLocalSignalIdentity({ storage, profileId: localProfileId,
        deviceId: localDeviceId, localRoot: local.profileKey, rosterHead: localRosterHead, readTime, current, mailbox: lease.mailbox, guard })) return null;
      const offer = await lease.mailbox.requestSiblingConsent({ anchorDigest, attemptId, siblingDeviceId, replaceDigest: '' }, guard);
      if (offer.state === 'pending') {
        const at = readTime();
        return at !== null && offer.expiresAtMs > at ? { status: 'pending', attemptId } : null;
      }
      const ready = readReady(offer, peerProfileId, siblingDeviceId);
      if (!ready || ready.digest === anchorDigest) return null;
      const binding = await observeConsent(lease.mailbox, ready, guard, readTime);
      if (!binding) return current() ? { status: 'waiting', attemptId } : null;
      const proof = await lease.mailbox.fetchConsentSignalIdentity({ digest: ready.digest, peerProfileId, peerDeviceId: siblingDeviceId,
        peerRosterHead }, guard);
      const key = verifyFriendsSignalIdentityProof({ api, proof, device: { ...sibling, peerProfileId }, peerProfileId, nowMs: readTime() });
      if (!key || !current()) return null;
      const pin = Buffer.from(key.publicKey.serialize()).toString('base64url');
      const provenance = Object.freeze({ episodeId: episode.episodeId, peerRoot, peerProfileId, peerDeviceId: siblingDeviceId,
        localProfileId, localDeviceId, temporaryRoom: room, rosterHeads: Object.freeze({ localRosterHead, peerRosterHead }), attemptId,
        siblingRole: 'initiator' });
      handedOff = true;
      return verifiedCandidate({ provenance, binding, pin, current: () => {
        const at = readTime();
        return at !== null && at < binding.expiresAtMs && current();
      }, release: lease.release, async revalidate() {
        try {
          const found = await lease.mailbox.lookupDirectConsent({ digest: ready.digest }, guard);
          const at = readTime();
          return at !== null && equal(bindingFrom(ready, found, at), binding);
        } catch { return false; }
      } });
    } catch { return null; }
    finally { if (!handedOff) lease?.release(); }
  }

  async function observeConsent(mailbox, offer, guard, readTime) {
    let result = await mailbox.lookupDirectConsent({ digest: offer.digest }, guard);
    const at = readTime();
    if (at === null) return null;
    if (result.active !== true && at < offer.challengeExpiresAtMs) {
      await mailbox.confirmDirectConsent({ digest: offer.digest }, guard);
      result = await mailbox.lookupDirectConsent({ digest: offer.digest }, guard);
    }
    const verifiedAt = readTime();
    return verifiedAt === null ? null : bindingFrom(offer, result, verifiedAt);
  }

  async function collect(input, approve) {
    const room = scopeInput(input);
    const { storage, capability, localRoot, peerRoot, peerDeviceId: wantedPeer, signal, requireCurrent, withOwnSelection } = input ?? {};
    const authority = readOwnDeviceSyncAuthority(capability);
    const scope = capability?.context;
    const profileId = scope?.profileId;
    const deviceId = scope?.recipientDeviceId;
    const peerProfileId = friendsProfileIdForRoot(peerRoot);
    if (!room || !authority || typeof withOwnSelection !== 'function' || capability.role !== 'recipient' ||
        friendsProfileIdForRoot(localRoot) !== profileId ||
        !peerProfileId || peerProfileId === profileId || (wantedPeer !== undefined && !id(wantedPeer)) ||
        scope.temporaryRoom?.relayId !== room.relayId || scope.temporaryRoom.generationId !== room.generationId) return null;
    const context = { ...scope.temporaryRoom, senderDeviceId: scope.senderDeviceId, recipientDeviceId: deviceId,
      rosterHead: scope.rosterHead, routeRevision: scope.routeRevision };
    const journalKey = [profileId, deviceId].join('.');
    const readTime = selectionClock(clock, signal, () => requireCurrent() === true && authority.current() === true);
    const stagedInput = { storage, capability, localRoot, peerRoot, signal, requireCurrent, clock };
    let lease;
    let mailbox;
    let handedOff = false;
    let stage;
    let journal;
    let peer;
    let peerScope;
    let peerDeviceId;
    function current() {
      const nowMs = readTime();
      return nowMs !== null && nowMs < stage.expiresAtMs && (!peer || nowMs < peer.expiresAtMs) &&
        !lease.signal.aborted && lease.requireCurrent() === true;
    }
    async function sameStage(tx) {
      const nowMs = readTime();
      if (nowMs === null) return false;
      const retained = await readStagedFriendsRelationshipEvidenceFromTransaction(tx, { storage, localProfileId: profileId,
        peerProfileId, localRoot, peerRoot, context, nowMs });
      return equal(retained, stage);
    }
    function underAuthority(work) {
      if (!current()) return null;
      return withOwnSelection(() => lease.withAuthority(local => {
        const nowMs = readTime();
        const held = () => local() && current();
        if (nowMs === null || !held()) return null;
        const proceed = () => storage.transaction(async tx => {
          if (!held() || !await sameStage(tx) || !held()) return null;
          return work(tx, held);
        }, () => {
          if (!held()) throw new Error('Temporary sibling consent authority changed before commit');
        });
        return peer ? rosters.useCurrentDevice({ ...peerScope, nowMs }, stored =>
          stored.deviceKey === peer.deviceKey && stored.rosterHead === peer.rosterHead ? proceed() : null) : proceed();
      }));
    }
    const samePeer = entry => entry.notice.peerProfileId === peerProfileId;
    const loadJournal = async tx => (await loadJournals(tx, journalKey)).find(samePeer) ?? null;
    const guard = { get signal() { return lease.signal; }, withSend: start => underAuthority(async (tx, allowed) => {
      if (equal(await loadJournal(tx), journal) && allowed()) start();
    }) };
    async function open() {
      if (await underAuthority(() => true) !== true) return null;
      const result = await openMailbox({ origin: lease.route.origin, expected: { profileId, deviceId, relayId: room.relayId,
        generationId: room.generationId, fingerprint: lease.route.tlsFingerprint, rosterHead: lease.rosterHead, scopes: directScopes },
      signal: lease.signal, openTLS: lease.openTLS, signChallenge: lease.signChallenge, withHandshakeSend: guard.withSend });
      if (!authenticatedRoomMailbox(result, lease.route, profileId, deviceId)) { result.close(); return null; }
      return result;
    }
    const write = next => underAuthority(async (tx, allowed) => {
      if (!next || !allowed()) return false;
      const journals = await loadJournals(tx, journalKey);
      const nowMs = readTime();
      if (nowMs === null || !equal(journals.find(samePeer) ?? null, journal) || !allowed()) return false;
      const remaining = journals.filter(entry => !samePeer(entry) && entry.expiresAtMs > nowMs);
      if (remaining.length >= maximumJournalEntries) return false;
      remaining.push(next);
      remaining.sort((left, right) => left.notice.peerProfileId < right.notice.peerProfileId ? -1 : 1);
      await saveJournals(tx, journalKey, remaining);
      return true;
    });
    function expectedAttempt(knownPeerHead) {
      return temporarySiblingAttemptId(stage.evidence.episodeId, room,
        { profileId: peerProfileId, deviceId: peerDeviceId, rosterHead: knownPeerHead },
        { profileId, deviceId: context.senderDeviceId, rosterHead: context.rosterHead }, deviceId);
    }
    async function readPeer() {
      const nowMs = readTime();
      if (nowMs === null || !peerDeviceId) return null;
      const pinnedRoot = peerRoot;
      const proof = await rosters.readStoredProof({ localProfileId: profileId, pinnedRoot, nowMs });
      if (!proof) return null;
      peerScope = { localProfileId: profileId, pinnedRoot, proof, deviceId: peerDeviceId };
      return rosters.readCurrentDevice({ ...peerScope, nowMs });
    }

    try {
      stage = await withCurrentStagedFriendsRelationship(stagedInput, (_tx, evidence) => evidence);
      if (!stage) return null;
      lease = await acquireRoom({ serverId: room.serverId, expected: room, profileId, deviceId, identity, devices, rosters, membership,
        storage, clock, openTLS, signal, expectedRosterHead: context.rosterHead, ownDevicePeerId: context.senderDeviceId,
        requireCurrent: () => { const at = readTime(); return at !== null && at < stage.expiresAtMs; } });
      if (!lease || lease.authorityId !== room.authorityId || lease.route?.relayId !== room.relayId ||
          lease.route.generationId !== room.generationId || lease.rosterHead !== context.rosterHead ||
          lease.scope?.profileId !== profileId || lease.scope.deviceId !== deviceId ||
          lease.scope.origin !== lease.route.origin || lease.scope.fingerprint !== lease.route.tlsFingerprint ||
          lease.ownDevicePeer?.deviceId !== context.senderDeviceId || lease.ownDevicePeer.rosterHead !== context.rosterHead) return null;
      journal = await underAuthority(loadJournal);
      const started = readTime();
      if (started === null) return null;
      if (journal && journal.expiresAtMs > started && (!equal(journal.room, room) ||
          journal.episodeId !== stage.evidence.episodeId || !equal(journal.context, {
            senderDeviceId: context.senderDeviceId, recipientDeviceId: deviceId, rosterHead: context.rosterHead, routeRevision: context.routeRevision,
          }) || (wantedPeer !== undefined && journal.notice.peerDeviceId !== wantedPeer))) return null;
      mailbox = await open();
      if (!mailbox) return null;
      const needsNotice = !journal || journal.expiresAtMs <= started;
      const needsNewTicket = !needsNotice && (journal.offer?.challengeExpiresAtMs ?? journal.notice.expiresAtMs) <= started;
      if (needsNotice || needsNewTicket) {
        const { items } = await mailbox.listSiblingConsentRequests(guard);
        const matches = items.filter(item => item.peerProfileId === peerProfileId &&
          (wantedPeer === undefined || item.peerDeviceId === wantedPeer) && item.expiresAtMs > started &&
          (!needsNewTicket || (item.peerDeviceId === journal.notice.peerDeviceId && item.attemptId === journal.notice.attemptId &&
            item.ticket !== journal.notice.ticket)));
        if (matches.length > 1 || (needsNotice && matches.length !== 1)) return null;
        if (matches.length === 1) {
          const [notice] = matches;
          const next = readJournal({ episodeId: stage.evidence.episodeId, context, room, notice, expiresAtMs: stage.expiresAtMs });
          if (!await write(next)) return null;
          journal = next;
        }
      }
      const { notice } = journal;
      peerDeviceId = notice.peerDeviceId;
      peer = await readPeer();
      if (peer && expectedAttempt(peer.rosterHead) !== notice.attemptId) peer = null;
      if (!journal.offer) {
        const nowMs = readTime();
        if (nowMs === null || nowMs >= notice.expiresAtMs) return null;
        const received = await mailbox.acceptSiblingConsent({ attemptId: notice.attemptId, ticket: notice.ticket }, guard);
        const offer = readReady(received, peerProfileId, peerDeviceId);
        if (!offer) return null;
        const next = readJournal({ ...journal, offer });
        if (!await write(next)) return null;
        journal = next;
      }
      const { offer } = journal;
      if (!peer) {
        const peerIdentity = { localProfileId: profileId, pinnedRoot: peerRoot };
        const checkpoint = await rosters.readCheckpoint(peerIdentity);
        if (checkpoint?.quarantined || (checkpoint && (!time(checkpoint.head?.revision) || !id(checkpoint.head.digest)))) return null;
        const known = checkpoint ? { knownRevision: checkpoint.head.revision, knownHead: checkpoint.head.digest }
          : { knownRevision: 0, knownHead: '' };
        const discovered = await mailbox.getTemporarySiblingConsentRoster({ digest: offer.digest, ...known }, guard);
        const nowMs = readTime();
        if (nowMs === null) return null;
        const checked = readSignedRosterDevice({ pinnedRoot: peerRoot, proof: discovered.roster, deviceId: peerDeviceId, nowMs });
        if (!checked || expectedAttempt(checked.rosterHead) !== notice.attemptId) return null;
        const request = { ...peerIdentity, proof: discovered.roster, nowMs,
          withCommit: persist => underAuthority((_tx, allowed) => allowed() ? persist() : false) };
        let observed;
        if (checkpoint) {
          const previousProof = await rosters.readStoredProof({ ...peerIdentity, nowMs, allowExpired: true });
          const retainedDevice = readSignedRosterDevice({ pinnedRoot: peerRoot, proof: previousProof, deviceId: peerDeviceId, nowMs }, true);
          if (discovered.chain.length === 0 || !previousProof ||
              (retainedDevice && (retainedDevice.rosterHead !== known.knownHead || retainedDevice.deviceKey !== checked.deviceKey))) return null;
          observed = await rosters.observeChain({ ...request, chain: discovered.chain,
            ...(retainedDevice && { retainedDevice: { deviceId: peerDeviceId, deviceKey: retainedDevice.deviceKey } }) });
        } else {
          if (discovered.chain.length !== 0) return null;
          observed = await rosters.observe(request);
        }
        if (observed.decision !== 'accepted') return null;
        peer = await readPeer();
      }
      if (!peer || expectedAttempt(peer.rosterHead) !== notice.attemptId ||
          (journal.peerRosterHead !== undefined && journal.peerRosterHead !== peer.rosterHead)) return null;
      const rosterHeads = Object.freeze({ localRosterHead: lease.rosterHead, peerRosterHead: peer.rosterHead });
      const provenance = Object.freeze({ episodeId: journal.episodeId, peerRoot, peerProfileId, peerDeviceId, rosterHeads,
        localProfileId: profileId, localDeviceId: deviceId, temporaryRoom: room, attemptId: notice.attemptId, siblingRole: 'receiver' });
      if (!journal.approved) {
        mailbox.close();
        mailbox = null;
        const mayApprove = () => { const at = readTime(); return at !== null && at < offer.challengeExpiresAtMs && current(); };
        if (typeof approve !== 'function' || !mayApprove() || await approve(provenance) !== true || !mayApprove()) return null;
        const next = readJournal({ ...journal, peerRosterHead: peer.rosterHead, approved: true });
        if (!await write(next)) return null;
        journal = next;
        mailbox = await open();
        if (!mailbox) return null;
      }
      if (!await publishLocalSignalIdentity({ storage, profileId, deviceId, localRoot, rosterHead: lease.rosterHead,
        readTime, current, mailbox, guard })) return null;
      const binding = await observeConsent(mailbox, offer, guard, readTime);
      if (!binding) return current() ? Object.freeze({ status: 'waiting' }) : null;
      const proof = await mailbox.fetchConsentSignalIdentity({ digest: offer.digest, peerProfileId, peerDeviceId,
        peerRosterHead: peer.rosterHead }, guard);
      const verified = verifyFriendsSignalIdentityProof({ api, proof, device: { ...peer, peerProfileId }, peerProfileId, nowMs: readTime() });
      if (!verified || !current()) return null;
      const pin = Buffer.from(verified.publicKey.serialize()).toString('base64url');
      const liveBrand = () => {
        const at = readTime();
        return at !== null && at < binding.expiresAtMs && current();
      };
      const candidate = verifiedCandidate({ provenance, binding, pin, current: liveBrand, release: lease.release, async revalidate() {
        let fresh;
        try {
          fresh = await open();
          if (!fresh) return false;
          const found = await fresh.lookupDirectConsent({ digest: offer.digest }, guard);
          const at = readTime();
          return at !== null && equal(bindingFrom(offer, found, at), binding) && liveBrand();
        } catch { return false; }
        finally { fresh?.close(); }
      } });
      handedOff = true;
      return candidate;
    } catch { return null; }
    finally {
      try { mailbox?.close(); } finally { if (!handedOff) lease?.release(); }
    }
  }

  return Object.freeze({ request, collect });
}

module.exports = { createNativeTemporarySiblingConsent, readNativeTemporarySiblingConsent, temporarySiblingAttemptId };
