'use strict';

const { isValidDMFriendshipState } = require('../../../../shared/dm-friendship.mjs');
const { acceptedFriendsEpisode, digestAcceptedFriendsRequests } = require('./friends-accepted-episode.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { readFriendsClosureImportGuardFromTransaction } = require('./friends-relationship-closure.cjs');
const { readOwnDeviceSyncAuthority } = require('./friends-own-device-sync-authority.cjs');
const { permitsEstablishedOwnDeviceSync } = require('./dm-own-device-bootstrap.cjs');
const { saveTemporarySiblingRouteFromTransaction } = require('./friends-temporary-sibling-route-store.cjs');
const { ensureSiblingLocalLifecycleOrigin } = require('./friends-lifecycle-origin-provider.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { verifyPrivateFriendRequest, verifyPrivateFriendResolution } = require('./friends-request-proof.cjs');
const { snapshotVersionedRequestProof, verifyVersionedRequest } = require('./friends-request-versioned.cjs');

const namespace = 'friends-relationship-proof';
const stagingNamespace = 'friends-relationship-staging';
const maximumStagedPeers = 16;
const acceptanceFields = ['kind', 'actorProfileId', 'actorRoot', 'requestId', 'requestDigest', 'issuedAtMs', 'signature'];
const isId = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => new Error('Invalid protected Friends relationship proof');
class InvalidStagedRelationship extends Error {}
class StagedRelationshipScopeLost extends Error {}

function scopeKey(localProfileId, peerProfileId) {
  if (!isId(localProfileId) || !isId(peerProfileId) || localProfileId === peerProfileId) throw invalid();
  return localProfileId + '.' + peerProfileId;
}

function exact(input, fields) {
  return input && typeof input === 'object' && !Array.isArray(input) &&
    Reflect.ownKeys(input).length === fields.length && fields.every(field => Object.hasOwn(input, field));
}

function snapshot(input, fields) {
  if (!exact(input, fields)) return null;
  const proof = Object.fromEntries(fields.map(field => [field, input[field]]));
  if (Object.values(proof).some(value => typeof value !== 'string' && !isTime(value)) ||
      !isId(proof.requestId) || typeof proof.signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(proof.signature)) return null;
  return Object.freeze(proof);
}

function encode(entries) {
  return Buffer.from(JSON.stringify({ version: 1, entries }));
}

async function readEntries(tx, key) {
  const raw = await tx.getState(namespace, key);
  if (raw === null) return [];
  let canonical;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > 4096) throw invalid();
    const record = JSON.parse(raw.toString('utf8'));
    if (!Array.isArray(record?.entries) || record.entries.length < 1 || record.entries.length > 2) throw invalid();
    const entries = record.entries.map(entry => {
      const request = snapshotVersionedRequestProof(entry.request);
      const acceptance = entry.acceptance === undefined ? undefined : snapshot(entry.acceptance, acceptanceFields);
      if (!request || acceptance === null || (acceptance &&
          (acceptance.kind !== 'accept' || acceptance.requestId !== request.requestId))) throw invalid();
      return Object.freeze({ request, ...(acceptance && { acceptance }) });
    });
    canonical = encode(entries);
    if (!raw.equals(canonical) || (entries.length === 2 && entries[0].request.requestId >= entries[1].request.requestId)) throw invalid();
    return entries;
  } catch {
    throw invalid();
  } finally {
    if (Buffer.isBuffer(raw)) raw.fill(0);
    canonical?.fill(0);
  }
}

async function writeEntries(tx, key, entries) {
  const bytes = encode(entries);
  try { await tx.putState(namespace, key, bytes); }
  finally { bytes.fill(0); }
}

const equal = (left, right) => JSON.stringify(left) === JSON.stringify(right);

function liveRows(pair, localProfileId, peerProfileId, nowMs) {
  if (!isTime(nowMs) || !isValidDMFriendshipState(pair, localProfileId, peerProfileId) ||
      pair.blocked || nowMs < pair.changedAtMs) return null;
  return pair.requests.filter(row => row.status === 'accepted' || (row.status === 'pending' && row.expiresAtMs > nowMs));
}

async function matchesRequest(proof, row, at) {
  if (!proof || !row || proof.requestId !== row.requestId || proof.issuedAtMs !== row.issuedAtMs ||
      proof.expiresAtMs < row.expiresAtMs || at >= row.expiresAtMs) return false;
  const verified = await verifyVersionedRequest({ proof, expectedSenderProfileId: row.senderProfileId,
    expectedRecipientProfileId: row.recipientProfileId, pinnedSenderRoot: proof.senderRoot, nowMs: at,
    verifySenderDevice: proof.version === 2 && row.decisionFloor === 'decision-epoch-v2' &&
      row.senderDeviceId === proof.senderDeviceId &&
      row.senderRosterHead === proof.senderRosterHead ? () => ({ authoritative: true,
        deviceId: row.senderDeviceId, deviceKey: proof.senderDeviceKey,
        rosterHead: row.senderRosterHead }) : undefined,
    verifyRecipientDevice: proof.version === 2 && row.decisionFloor === 'decision-epoch-v2' &&
      row.recipientDeviceId === proof.recipientDeviceId ? () => ({ authoritative: true,
        deviceId: row.recipientDeviceId, deviceKey: proof.recipientDeviceKey }) : undefined });
  return verified.status === 'verified' && verified.request.requestDigest === row.requestDigest;
}

async function matchesAcceptance(proof, row, nowMs) {
  if (proof?.kind !== 'accept' || !row || row.decisionFloor === 'decision-epoch-v2' ||
      row.status !== 'accepted' || proof.issuedAtMs > nowMs) return false;
  const verified = await verifyPrivateFriendResolution({ proof, request: row, pinnedActorRoot: proof.actorRoot, nowMs: proof.issuedAtMs });
  return verified.status === 'verified';
}

// Keep only live request rows in this private, per-contact record. Recording
// proof does not authorize a new device or make an accepted episode current.
async function saveFriendsRelationshipRequestFromTransaction(tx, { localProfileId, peerProfileId, pair, proof, nowMs }) {
  const key = scopeKey(localProfileId, peerProfileId);
  const rows = liveRows(pair, localProfileId, peerProfileId, nowMs);
  const request = snapshotVersionedRequestProof(proof);
  if (!request || !rows || !await matchesRequest(request, rows.find(row => row.requestId === request.requestId), nowMs)) return false;
  const entries = (await readEntries(tx, key)).filter(entry => rows.some(row => row.requestId === entry.request.requestId));
  const existing = entries.find(entry => entry.request.requestId === request.requestId);
  if (existing) return equal(existing.request, request);
  entries.push({ request });
  entries.sort((left, right) => left.request.requestId < right.request.requestId ? -1 : 1);
  await writeEntries(tx, key, entries);
  return true;
}

async function saveFriendsRelationshipAcceptanceFromTransaction(tx, { localProfileId, peerProfileId, pair, proof, nowMs }) {
  const key = scopeKey(localProfileId, peerProfileId);
  const rows = liveRows(pair, localProfileId, peerProfileId, nowMs);
  const acceptance = snapshot(proof, acceptanceFields);
  const row = rows?.find(candidate => candidate.requestId === acceptance?.requestId);
  if (!acceptance || !await matchesAcceptance(acceptance, row, nowMs)) return false;
  const entries = (await readEntries(tx, key)).filter(entry => rows.some(row => row.requestId === entry.request.requestId));
  const index = entries.findIndex(entry => entry.request.requestId === acceptance.requestId);
  if (index < 0) return null;
  const existing = entries[index];
  if (!await matchesRequest(existing.request, row, pair.friendSinceMs)) return false;
  if (existing.acceptance) return equal(existing.acceptance, acceptance);
  entries[index] = { request: existing.request, acceptance };
  await writeEntries(tx, key, entries);
  return true;
}

async function readFriendsRelationshipRequestFromTransaction(tx, { localProfileId, peerProfileId, requestId }) {
  return (await readEntries(tx, scopeKey(localProfileId, peerProfileId)))
    .find(entry => entry.request.requestId === requestId)?.request ?? null;
}

async function readFriendsRelationshipEvidenceFromTransaction(tx, { localProfileId, peerProfileId, pair, nowMs }) {
  const episodeId = acceptedFriendsEpisode(pair, localProfileId, peerProfileId);
  const rows = liveRows(pair, localProfileId, peerProfileId, nowMs);
  if (!episodeId || !rows) return null;
  const entries = await readEntries(tx, scopeKey(localProfileId, peerProfileId));
  const requests = [];
  for (const row of rows) {
    const entry = entries.find(record => record.request.requestId === row.requestId);
    if (!entry || !await matchesRequest(entry.request, row, pair.friendSinceMs) ||
        (entry.acceptance && !await matchesAcceptance(entry.acceptance, row, nowMs))) return null;
    requests.push(entry);
  }
  if (requests.length === 1 && !requests[0].acceptance) return null;
  return Object.freeze({ episodeId, requests: Object.freeze(requests) });
}

function readStagingContext(input) {
  if (!exact(input, ['relayId', 'generationId', 'rosterHead', 'routeRevision', 'senderDeviceId', 'recipientDeviceId'])) return null;
  const { relayId, generationId, rosterHead, routeRevision, senderDeviceId, recipientDeviceId } = input;
  if (![relayId, generationId, rosterHead, senderDeviceId, recipientDeviceId].every(isId) || !isTime(routeRevision) ||
      senderDeviceId === recipientDeviceId) return null;
  return Object.freeze({ relayId, generationId, rosterHead, routeRevision, senderDeviceId, recipientDeviceId });
}

function readEvidenceShape(input) {
  if (!exact(input, ['episodeId', 'requests']) || !isId(input.episodeId) || !Array.isArray(input.requests) ||
      input.requests.length < 1 || input.requests.length > 2) return null;
  const requests = [];
  for (const entry of input.requests) {
    const hasAcceptance = Boolean(entry && Object.hasOwn(entry, 'acceptance'));
    if (!exact(entry, hasAcceptance ? ['request', 'acceptance'] : ['request'])) return null;
    const request = snapshotVersionedRequestProof(entry.request);
    const acceptance = hasAcceptance ? snapshot(entry.acceptance, acceptanceFields) : undefined;
    if (!request || (request.version === 2 && hasAcceptance) ||
        (hasAcceptance && acceptance?.kind !== 'accept') ||
        (requests.length && requests[0].request.requestId >= request.requestId)) return null;
    requests.push(Object.freeze({ request, ...(acceptance && { acceptance }) }));
  }
  if (requests.length === 1 && !requests[0].acceptance) return null;
  return Object.freeze({ episodeId: input.episodeId, requests: Object.freeze(requests) });
}

async function authenticEvidence(evidence, { localProfileId, peerProfileId, localRoot, peerRoot, nowMs }) {
  const [first, second] = evidence.requests;
  if (second && first.request.senderProfileId === second.request.senderProfileId) return false;
  const acceptedAt = second ? Math.max(first.request.issuedAtMs, second.request.issuedAtMs) : first.acceptance.issuedAtMs;
  if (!isTime(acceptedAt) || acceptedAt > nowMs) return false;
  const rows = [];
  for (const { request, acceptance } of evidence.requests) {
    const outgoing = request.senderProfileId === localProfileId;
    const senderRoot = outgoing ? localRoot : peerRoot;
    const actorRoot = outgoing ? peerRoot : localRoot;
    const verified = await verifyPrivateFriendRequest({ proof: request, pinnedSenderRoot: senderRoot,
      expectedSenderProfileId: outgoing ? localProfileId : peerProfileId,
      expectedRecipientProfileId: outgoing ? peerProfileId : localProfileId, nowMs: acceptedAt });
    if (verified.status !== 'verified') return false;
    const row = { ...verified.request, expiresAtMs: request.expiresAtMs };
    if (acceptance) {
      if (!isTime(acceptance.issuedAtMs) || acceptance.issuedAtMs > nowMs) return false;
      const result = await verifyPrivateFriendResolution({ proof: acceptance, request: row, pinnedActorRoot: actorRoot,
        nowMs: acceptance.issuedAtMs });
      if (result.status !== 'verified') return false;
    }
    rows.push(row);
  }
  if (evidence.episodeId !== digestAcceptedFriendsRequests(localProfileId, peerProfileId, rows)) return null;
  const requests = rows.map(({ requestId, requestDigest, senderProfileId, recipientProfileId, issuedAtMs, expiresAtMs }) =>
    Object.freeze({ requestId, requestDigest, senderProfileId, recipientProfileId, issuedAtMs, expiresAtMs, status: 'accepted' }));
  return Object.freeze({ acceptedAt, requests: Object.freeze(requests) });
}

function readStagedEntry(entry, localProfileId) {
  if (!exact(entry, ['peerProfileId', 'localRoot', 'peerRoot', 'context', 'evidence', 'stagedAtMs', 'expiresAtMs'])) return null;
  const { peerProfileId, localRoot, peerRoot, stagedAtMs, expiresAtMs } = entry;
  const context = readStagingContext(entry.context);
  const evidence = readEvidenceShape(entry.evidence);
  if (!isId(peerProfileId) || localProfileId === peerProfileId || friendsProfileIdForRoot(localRoot) !== localProfileId ||
      friendsProfileIdForRoot(peerRoot) !== peerProfileId || !context || !evidence ||
      !isTime(stagedAtMs) || !isTime(expiresAtMs) || stagedAtMs >= expiresAtMs) return null;
  return Object.freeze({ peerProfileId, localRoot, peerRoot, context, evidence, stagedAtMs, expiresAtMs });
}

function encodeStaging(entries, observedAtMs) {
  return Buffer.from(JSON.stringify({ version: 1, observedAtMs, entries }));
}

async function readStaging(tx, localProfileId) {
  const raw = await tx.getState(stagingNamespace, localProfileId);
  if (raw === null) return { entries: [], observedAtMs: 0 };
  let canonical;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > maximumStagedPeers * 4096 + 512) throw invalid();
    const { entries, observedAtMs } = JSON.parse(raw.toString('utf8'));
    if (!Array.isArray(entries) || entries.length > maximumStagedPeers || !isTime(observedAtMs)) throw invalid();
    const normalized = entries.map((entry, index) => {
      const value = readStagedEntry(entry, localProfileId);
      if (!value || value.stagedAtMs > observedAtMs || (index && entries[index - 1].peerProfileId >= value.peerProfileId)) throw invalid();
      return value;
    });
    canonical = encodeStaging(normalized, observedAtMs);
    if (!raw.equals(canonical)) throw invalid();
    return { entries: normalized, observedAtMs };
  } catch {
    throw new InvalidStagedRelationship('Invalid protected Friends relationship staging');
  } finally {
    if (Buffer.isBuffer(raw)) raw.fill(0);
    canonical?.fill(0);
  }
}

async function writeStaging(tx, localProfileId, entries, observedAtMs) {
  const bytes = encodeStaging(entries, observedAtMs);
  try { await tx.putState(stagingNamespace, localProfileId, bytes); }
  finally { bytes.fill(0); }
}

async function liveStagedEntries(tx, localProfileId, nowMs) {
  const { entries, observedAtMs } = await readStaging(tx, localProfileId);
  if (nowMs < observedAtMs) return null;
  const current = entries.filter(entry => entry.expiresAtMs > nowMs);
  if (current.length !== entries.length) await writeStaging(tx, localProfileId, current, nowMs);
  return current;
}

function validStagingInput(storage, localProfileId, peerProfileId, localRoot, peerRoot, nowMs) {
  return typeof storage?.transaction === 'function' && [localProfileId, peerProfileId].every(isId) &&
    localProfileId !== peerProfileId && friendsProfileIdForRoot(localRoot) === localProfileId &&
    friendsProfileIdForRoot(peerRoot) === peerProfileId && isTime(nowMs);
}

// Only a caller that holds the current authenticated own-device capability and
// its protected decrypt writer supplies context and the exact envelope deadline.
// Signature history can justify staging, never friendship or route authority.
async function stageFriendsRelationshipEvidenceFromTransaction(tx, { storage, localProfileId, peerProfileId, localRoot,
  peerRoot, context: inputContext, evidence: inputEvidence, nowMs, expiresAtMs }) {
  const unavailable = { status: 'unavailable' };
  if (!validStagingInput(storage, localProfileId, peerProfileId, localRoot, peerRoot, nowMs)) return unavailable;
  const candidate = readStagedEntry({ peerProfileId, localRoot, peerRoot, context: inputContext,
    evidence: inputEvidence, stagedAtMs: nowMs, expiresAtMs }, localProfileId);
  if (!candidate || !await authenticEvidence(candidate.evidence, { localProfileId, peerProfileId, localRoot, peerRoot, nowMs })) return unavailable;
  const pair = await new FriendsPairStore({ storage, localProfileId }).readPairFromTransaction(tx, localProfileId, peerProfileId);
  if (pair) return pair.peerRoot === peerRoot && pair.pair.changedAtMs <= nowMs &&
    acceptedFriendsEpisode(pair.pair, localProfileId, peerProfileId) === candidate.evidence.episodeId
    ? { status: 'already-current' } : unavailable;
  const allowsImport = await readFriendsClosureImportGuardFromTransaction(tx, { localProfileId });
  if (!allowsImport({ peerProfileId, episodeId: candidate.evidence.episodeId })) return unavailable;
  const live = await liveStagedEntries(tx, localProfileId, nowMs);
  if (!live) return unavailable;
  const entries = live.filter(entry => allowsImport({ peerProfileId: entry.peerProfileId, episodeId: entry.evidence.episodeId }));
  const existing = entries.find(entry => entry.peerProfileId === peerProfileId);
  if (existing) return existing.peerRoot === peerRoot && equal(existing.context, candidate.context) &&
    equal(existing.evidence, candidate.evidence) ? { status: 'duplicate' } : unavailable;
  if (entries.length >= maximumStagedPeers) return unavailable;
  entries.push(candidate);
  entries.sort((left, right) => left.peerProfileId < right.peerProfileId ? -1 : 1);
  await writeStaging(tx, localProfileId, entries, nowMs);
  return { status: 'staged' };
}

async function readStagedFriendsRelationshipEvidenceFromTransaction(tx, { storage, localProfileId, peerProfileId,
  localRoot, peerRoot, context: inputContext, nowMs }) {
  if (!validStagingInput(storage, localProfileId, peerProfileId, localRoot, peerRoot, nowMs)) return null;
  const context = readStagingContext(inputContext);
  if (!context) return null;
  const entries = await liveStagedEntries(tx, localProfileId, nowMs);
  const entry = entries?.find(candidate => candidate.peerProfileId === peerProfileId);
  if (!entry || entry.peerRoot !== peerRoot || !equal(entry.context, context)) return null;
  const pair = await new FriendsPairStore({ storage, localProfileId }).readPairFromTransaction(tx, localProfileId, peerProfileId);
  if (pair) return null;
  const allowsImport = await readFriendsClosureImportGuardFromTransaction(tx, { localProfileId });
  if (!allowsImport({ peerProfileId, episodeId: entry.evidence.episodeId }) ||
      !await authenticEvidence(entry.evidence, { localProfileId, peerProfileId, localRoot, peerRoot, nowMs })) return null;
  return entry;
}

// For worker consumers that did not just decrypt the evidence. A stored room
// tuple is insufficient once the enrollment, local choice or roster changes.
async function withStagedRoom({ storage, capability, localRoot, signal, requireCurrent, clock = Date.now }, work) {
  const authority = readOwnDeviceSyncAuthority(capability);
  const context = capability?.context;
  if (!authority || capability.role !== 'recipient' || !context.temporaryRoom || !signal ||
      typeof requireCurrent !== 'function' || typeof work !== 'function' || typeof storage?.transaction !== 'function') return null;
  const { profileId: localProfileId, senderDeviceId, recipientDeviceId, rosterHead, routeRevision, expiresAtMs } = context;
  if (friendsProfileIdForRoot(localRoot) !== localProfileId) return null;
  let observedAt = 0;
  let deadline = expiresAtMs;
  const current = () => {
    const now = clock();
    if (signal.aborted || requireCurrent() !== true || authority.current() !== true ||
        !isTime(now) || now < observedAt || now >= deadline) return false;
    observedAt = now;
    return true;
  };
  if (!current()) return null;
  const staging = readStagingContext({ ...context.temporaryRoom, senderDeviceId, recipientDeviceId, rosterHead, routeRevision });
  if (!staging) return null;
  try {
    return await authority.withCurrent(() => storage.transaction(async tx => {
      if (!current() || !await permitsEstablishedOwnDeviceSync(tx, context, authority.publicKey, authority.consentBinding)) return null;
      return work(tx, { storage, localProfileId, localRoot, context: staging, nowMs: observedAt }, current, expires => {
        deadline = Math.min(deadline, expires);
      });
    }, () => { if (!current()) throw new StagedRelationshipScopeLost(); }));
  } catch (error) {
    if (error instanceof StagedRelationshipScopeLost) return null;
    throw error;
  }
}

async function withCurrentStagedFriendsRelationship(access, work) {
  const { peerRoot } = access;
  const peerProfileId = friendsProfileIdForRoot(peerRoot);
  if (!peerProfileId || peerProfileId === access.capability?.context?.profileId || typeof work !== 'function') return null;
  return withStagedRoom(access, async (tx, scope, current, limit) => {
    const evidence = await readStagedFriendsRelationshipEvidenceFromTransaction(tx, { ...scope, peerProfileId, peerRoot });
    if (!evidence) return null;
    limit(evidence.expiresAtMs);
    return current() ? work(tx, evidence, current) : null;
  });
}

function listCurrentStagedFriendsRelationships(access) {
  return withStagedRoom(access, async (tx, scope, current) => {
    const { storage, localProfileId, nowMs, context } = scope;
    const entries = await liveStagedEntries(tx, localProfileId, nowMs);
    const allowsImport = await readFriendsClosureImportGuardFromTransaction(tx, { localProfileId });
    const pairs = new FriendsPairStore({ storage, localProfileId });
    const results = [];
    for (const entry of entries ?? []) {
      if (!current()) return null;
      if (!equal(entry.context, context) || !allowsImport({ peerProfileId: entry.peerProfileId, episodeId: entry.evidence.episodeId }) ||
          await pairs.readPairFromTransaction(tx, localProfileId, entry.peerProfileId)) continue;
      if (await authenticEvidence(entry.evidence, { ...entry, localProfileId, nowMs })) results.push(entry);
    }
    return results;
  });
}

// Installation is called only from the sibling route writer after an exact
// local confirmation and a freshly checked, bilateral device route. It reuses
// the original signed acceptance time and leaves delivery keys to the new route.
async function installStagedRelationshipFromTransaction(tx, { storage, localProfileId,
  peerProfileId, localRoot, peerRoot, evidence, episodeId, nowMs }) {
  if (!validStagingInput(storage, localProfileId, peerProfileId, localRoot, peerRoot, nowMs)) return null;
  const staged = readStagedEntry(evidence, localProfileId);
  if (staged?.peerProfileId !== peerProfileId || staged?.peerRoot !== peerRoot || staged.localRoot !== localRoot ||
      staged.evidence.episodeId !== episodeId || staged.expiresAtMs <= nowMs) return null;
  const stored = await readStagedFriendsRelationshipEvidenceFromTransaction(tx, { storage, localProfileId, peerProfileId,
    localRoot, peerRoot, context: staged.context, nowMs });
  if (!stored || !equal(stored, staged)) return null;
  const verified = await authenticEvidence(stored.evidence, { localProfileId, peerProfileId, localRoot, peerRoot, nowMs });
  if (!verified) return null;
  const { acceptedAt: friendSinceMs, requests } = verified;
  const pair = { localProfileId, peerProfileId, blocked: false, closedThroughMs: 0,
    revision: 1, changedAtMs: nowMs, friendSinceMs, requests };
  if (acceptedFriendsEpisode(pair, localProfileId, peerProfileId) !== episodeId) return null;
  const pairs = new FriendsPairStore({ storage, localProfileId });
  if (!await pairs.compareAndSetPairFromTransaction(tx, localProfileId, peerProfileId, null, { peerRoot, peerTrust: 'tofu', pair })) return null;
  await writeEntries(tx, scopeKey(localProfileId, peerProfileId), stored.evidence.requests);
  const { entries, observedAtMs } = await readStaging(tx, localProfileId);
  await writeStaging(tx, localProfileId, entries.filter(entry => entry.peerProfileId !== peerProfileId), Math.max(observedAtMs, nowMs));
  return Object.freeze({ friendSinceMs, pairRevision: pair.revision });
}

async function installVerifiedTemporarySiblingRelationship({ storage, candidate, ownDevice, localRoot, signal,
  requireCurrent, clock = Date.now, lifecycleOrigin }) {
  if (!candidate || !(signal instanceof AbortSignal) || typeof requireCurrent !== 'function' || typeof storage?.transaction !== 'function') return null;
  // Keep the staging store independent of the network worker during startup.
  const { readNativeTemporarySiblingConsent } = require('./friends-native-temporary-sibling-consent.cjs');
  const route = readNativeTemporarySiblingConsent(candidate);
  if (!route || friendsProfileIdForRoot(localRoot) !== route.localProfileId) return null;
  const { localProfileId, peerProfileId, peerRoot, episodeId } = route;
  let observedAt = 0;
  const current = () => {
    const now = clock();
    if (signal.aborted || requireCurrent() !== true || route.requireCurrent() !== true ||
        !isTime(now) || now < observedAt || now >= route.expiresAtMs) return false;
    observedAt = now;
    return true;
  };
  if (!current() || await candidate.revalidate() !== true || !current()) return null;
  async function finish(result) {
    if (result?.status === 'installed' && lifecycleOrigin && current()) {
      try {
        await ensureSiblingLocalLifecycleOrigin({ storage, ...lifecycleOrigin,
          profileId: localProfileId, deviceId: route.localDeviceId, peerId: peerProfileId,
          episodeId, rosterHead: route.rosterHeads.localRosterHead, requireCurrent: current, clock });
      } catch {
        // The signed origin remains pending. A later current route poll retries it.
      }
    }
    return result;
  }
  try {
    const existing = await storage.transaction(async tx => {
      if (!current()) return null;
      const store = new FriendsPairStore({ storage, localProfileId });
      const snapshot = await store.readPairFromTransaction(tx, localProfileId, peerProfileId);
      if (!snapshot) return null;
      const pair = snapshot.pair;
      if (snapshot.peerRoot !== peerRoot || pair.changedAtMs > observedAt ||
          acceptedFriendsEpisode(pair, localProfileId, peerProfileId) !== episodeId) return { status: 'unavailable' };
      const saved = await saveTemporarySiblingRouteFromTransaction(tx, { storage, verified: route,
        pair: { friendSinceMs: pair.friendSinceMs, pairRevision: pair.revision }, nowMs: observedAt });
      return { status: saved ? 'installed' : 'unavailable' };
    }, () => { if (!current()) throw new StagedRelationshipScopeLost(); });
    if (existing || route.siblingRole !== 'receiver' || !ownDevice || !current()) return finish(existing);
    const ownContext = ownDevice.context;
    if (!ownContext?.temporaryRoom || ownContext.profileId !== localProfileId || ownContext.recipientDeviceId !== route.localDeviceId ||
        ownContext.rosterHead !== route.rosterHeads.localRosterHead || ownContext.temporaryRoom.relayId !== route.temporaryRoom.relayId ||
        ownContext.temporaryRoom.generationId !== route.temporaryRoom.generationId) return null;
    return await finish(await withCurrentStagedFriendsRelationship({ storage, capability: ownDevice, localRoot, peerRoot, signal, requireCurrent: current, clock },
      async (tx, evidence, stillCurrent) => {
        const pair = await installStagedRelationshipFromTransaction(tx, { storage, localProfileId, peerProfileId,
          localRoot, peerRoot, evidence, episodeId, nowMs: observedAt });
        if (!pair) return null;
        if (!stillCurrent() || !await saveTemporarySiblingRouteFromTransaction(tx, { storage, verified: route, pair, nowMs: observedAt })) {
          throw new StagedRelationshipScopeLost();
        }
        return { status: 'installed' };
      }));
  } catch (error) {
    if (error instanceof StagedRelationshipScopeLost) return null;
    throw error;
  }
}

async function clearFriendsRelationshipProofFromTransaction(tx, { localProfileId, peerProfileId }) {
  await tx.removeState(namespace, scopeKey(localProfileId, peerProfileId));
  let staging;
  try { staging = await readStaging(tx, localProfileId); }
  catch (error) {
    // A corrupt pending import must not prevent the user from closing a pair.
    if (!(error instanceof InvalidStagedRelationship)) throw error;
    await tx.removeState(stagingNamespace, localProfileId);
    return;
  }
  const { entries, observedAtMs } = staging;
  const remaining = entries.filter(entry => entry.peerProfileId !== peerProfileId);
  if (remaining.length !== entries.length) await writeStaging(tx, localProfileId, remaining, observedAtMs);
}

module.exports = { saveFriendsRelationshipRequestFromTransaction, saveFriendsRelationshipAcceptanceFromTransaction,
  readFriendsRelationshipRequestFromTransaction, readFriendsRelationshipEvidenceFromTransaction,
  stageFriendsRelationshipEvidenceFromTransaction, readStagedFriendsRelationshipEvidenceFromTransaction,
  withCurrentStagedFriendsRelationship, listCurrentStagedFriendsRelationships,
  installVerifiedTemporarySiblingRelationship, clearFriendsRelationshipProofFromTransaction };
