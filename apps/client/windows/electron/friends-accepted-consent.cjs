'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { firstContactReturnBinding, readFirstContactReturnFromTransaction } = require('./friends-first-contact-return.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { readFriendsRelaySelectionFromTransaction, selectFirstAcceptedRelayFromTransaction } = require('./friends-relay-selections.cjs');
const { listFriendsDirectRoutesFromTransaction } = require('./friends-consent-revocations.cjs');
const { readCrossedConsent } = require('./friends-crossed-consent.cjs');
const { namespace, maxRecordBytes, siblingKind, readDirectConsentRoute, readSiblingScope, readSiblingJobs,
  readSiblingOffer, saveSiblingJobs, matchesSiblingConsent } = require('./friends-sibling-consent-intent-store.cjs');

const maxPending = 64;
const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;

function readJob(input, localProfileId) {
  const { peerProfileId, localDeviceId, peerDeviceId, requestId, requestDigest, acceptanceDigest, returnBinding,
    pairRevision, friendSinceMs, expiresAtMs, direction, selectionRevision, episodeId } = input ?? {};
  const route = readDirectConsentRoute(input?.route);
  if (![peerProfileId, localDeviceId, peerDeviceId, requestId, requestDigest, acceptanceDigest, returnBinding].every(isId) ||
      localProfileId === peerProfileId || ![pairRevision, friendSinceMs, expiresAtMs].every(isTime) ||
      (selectionRevision !== undefined && !isTime(selectionRevision)) ||
      (episodeId !== undefined && (!isId(episodeId) || !isTime(selectionRevision))) ||
      expiresAtMs <= friendSinceMs || !route || !['incoming', 'outgoing'].includes(direction)) {
    throw new Error('Invalid protected Friends consent job');
  }
  return Object.freeze({ peerProfileId, localDeviceId, peerDeviceId, requestId, requestDigest, acceptanceDigest, returnBinding,
    pairRevision, friendSinceMs, expiresAtMs, direction, route, ...(selectionRevision !== undefined && { selectionRevision }),
    ...(episodeId !== undefined && { episodeId }) });
}

function encode(jobs) {
  return Buffer.from(JSON.stringify({ version: 1, jobs }));
}

async function readJobs(tx, localProfileId) {
  if (!isId(localProfileId)) throw new Error('Invalid Friends consent scope');
  const raw = await tx.getState(namespace, localProfileId);
  if (raw === null) return [];
  let canonical;
  try {
    if (raw.length > maxRecordBytes) throw new Error('Invalid protected Friends consent index');
    const index = JSON.parse(raw.toString('utf8'));
    if (!Array.isArray(index?.jobs) || index.jobs.length === 0 || index.jobs.length > maxPending) {
      throw new Error('Invalid protected Friends consent index');
    }
    const jobs = index.jobs.map(job => readJob(job, localProfileId));
    canonical = encode(jobs);
    if (!raw.equals(canonical) || jobs.some((job, i) => i > 0 && jobs[i - 1].peerProfileId >= job.peerProfileId)) {
      throw new Error('Invalid protected Friends consent index');
    }
    return jobs;
  } catch {
    throw new Error('Invalid protected Friends consent index');
  } finally {
    raw.fill(0);
    canonical?.fill(0);
  }
}

// Call only inside the authenticated acceptance transaction.
async function stageAcceptedConsentFromTransaction(tx, {
  selectedRoute, requireSelectedConsentRoute = false, allowInitialReturnSelection = false, locator, proof, pair, nowMs, expiresAtMs, episodeId,
}) {
  const isCrossed = episodeId !== undefined;
  const unavailable = isCrossed ? false : undefined;
  if (!locator ||
      proof.kind !== 'accept' || proof.requestId !== locator.requestId || proof.requestDigest !== locator.requestDigest ||
      proof.actorProfileId !== (locator.direction === 'incoming' ? locator.localProfileId : locator.peerProfileId) ||
      pair.blocked || pair.friendSinceMs === null || pair.localProfileId !== locator.localProfileId ||
      pair.peerProfileId !== locator.peerProfileId) return unavailable;
  const accepted = pair.requests.find(request => request.requestId === locator.requestId && request.requestDigest === locator.requestDigest &&
    request.status === 'accepted' && request.recipientProfileId === proof.actorProfileId);
  if (!accepted || !isTime(nowMs)) return unavailable;
  const crossed = isCrossed ? await readCrossedConsent(tx, { pair, locator, nowMs }) : null;
  if (isCrossed && (!isId(episodeId) || crossed?.episodeId !== episodeId)) return unavailable;
  const deadline = Math.min(expiresAtMs, locator.expiresAtMs, accepted.expiresAtMs, crossed?.expiresAtMs ?? Infinity);
  if (!isTime(deadline) || nowMs < pair.friendSinceMs || nowMs >= deadline) return unavailable;
  const selection = !isCrossed && requireSelectedConsentRoute ? await readFriendsRelaySelectionFromTransaction(tx, locator) : null;
  const first = !isCrossed && allowInitialReturnSelection === true && locator.direction === 'incoming' && selection?.revision === 0;
  const route = isCrossed || first ? locator.route : requireSelectedConsentRoute ? selection?.route : selectedRoute;
  if (!route || route.relayId !== locator.route.relayId || route.generationId !== locator.route.generationId ||
      route.origin !== locator.route.origin || route.tlsFingerprint !== locator.route.tlsFingerprint ||
      (requireSelectedConsentRoute && !isCrossed && !first && !isTime(selection.revision))) return unavailable;
  const job = readJob({ ...locator, acceptanceDigest: createHash('sha256').update(JSON.stringify(proof)).digest('hex'),
    returnBinding: firstContactReturnBinding(locator), pairRevision: pair.revision, friendSinceMs: pair.friendSinceMs,
    expiresAtMs: deadline, ...(selection && { selectionRevision: first ? 1 : selection.revision }),
    ...(crossed && { episodeId, selectionRevision: crossed.selectionRevision }) }, locator.localProfileId);
  const jobs = (await readJobs(tx, locator.localProfileId)).filter(previous => previous.expiresAtMs > nowMs);
  const existing = jobs.findIndex(previous => previous.peerProfileId === job.peerProfileId);
  if (existing !== -1) {
    if (jobs[existing].pairRevision >= job.pairRevision) {
      return isCrossed ? JSON.stringify(jobs[existing]) === JSON.stringify(job) : unavailable;
    }
    jobs[existing] = job;
  } else {
    if (jobs.length === maxPending) return unavailable;
    jobs.push(job);
  }
  jobs.sort((left, right) => left.peerProfileId < right.peerProfileId ? -1 : 1);
  const raw = encode(jobs);
  try {
    if (raw.length > maxRecordBytes) return unavailable;
    if (first && !await selectFirstAcceptedRelayFromTransaction(tx, { ...locator, nowMs })) return unavailable;
    await tx.putState(namespace, locator.localProfileId, raw);
    return isCrossed ? true : undefined;
  } finally {
    raw.fill(0);
  }
}

// This private snapshot is provenance. Any worker must also revalidate current
// user opt-in, active devices and authenticated Relay at handoff.
async function listPendingAcceptedConsentsFromTransaction(tx, { storage, localProfileId, nowMs, peerProfileId }) {
  if (!isTime(nowMs) || (peerProfileId !== undefined && !isId(peerProfileId))) {
    throw new Error('Invalid Friends consent query');
  }
  const pairs = new FriendsPairStore({ storage, localProfileId });
  const jobs = [];
  for (const job of await readJobs(tx, localProfileId)) {
    if (peerProfileId !== undefined && job.peerProfileId !== peerProfileId) continue;
    if (nowMs < job.friendSinceMs || nowMs >= job.expiresAtMs) continue;
    const pair = (await pairs.readPairFromTransaction(tx, localProfileId, job.peerProfileId))?.pair;
    if (!pair || pair.blocked || pair.revision !== job.pairRevision || pair.friendSinceMs !== job.friendSinceMs ||
        !pair.requests.some(request => request.requestId === job.requestId && request.requestDigest === job.requestDigest &&
          request.status === 'accepted')) continue;
    const locator = await readFirstContactReturnFromTransaction(tx, { ...job, localProfileId }, nowMs);
    if (!locator || firstContactReturnBinding(locator) !== job.returnBinding) continue;
    if (job.episodeId !== undefined) {
      const crossed = await readCrossedConsent(tx, { pair, locator, nowMs });
      if (crossed?.episodeId !== job.episodeId || crossed.selectionRevision !== job.selectionRevision ||
          crossed.expiresAtMs < job.expiresAtMs) continue;
    }
    jobs.push(job);
  }
  return jobs;
}

async function missingSiblingDevices(tx, scope, nowMs) {
  const active = await listFriendsDirectRoutesFromTransaction(tx, { localProfileId: scope.localProfileId, nowMs });
  const devices = new Set(active.filter(entry => entry.active && matchesSiblingConsent(scope, entry))
    .map(entry => entry.peerDeviceId));
  return scope.deviceIds.filter(deviceId => !devices.has(deviceId));
}

// The caller holds current selection, grant and both signed roster checkpoints
// and supplies the same-writer pair verification from that authority. These
// jobs describe missing device consent. They grant no Signal or Relay authority.
async function heldSiblingScope(tx, { localProfileId, peerProfileId, roster, nowMs }) {
  if (!isTime(nowMs) || !isTime(roster?.expiresAtMs) || nowMs < roster.friendSinceMs || nowMs >= roster.expiresAtMs ||
      roster.rosterHead !== roster.authority?.peerRosterHead || roster.deviceIds?.length < 2 ||
      !roster.requireCurrent() || !await roster.verifyPair(tx)) return null;
  return readSiblingScope({ ...roster, localProfileId, peerProfileId });
}

function pendingSiblingJobs(scope, jobs, expiresAtMs) {
  return jobs.map(job => Object.freeze({ kind: siblingKind, scope, ...job, expiresAtMs }));
}

async function readPendingSiblingConsentIntentsFromTransaction(tx, input) {
  const scope = await heldSiblingScope(tx, input);
  if (!scope) return [];
  const { roster, nowMs } = input;
  const stored = await readSiblingJobs(tx, scope);
  if (!stored || nowMs < stored.createdAtMs || nowMs >= stored.expiresAtMs ||
      JSON.stringify(stored.scope) !== JSON.stringify(scope)) return [];
  const missing = await missingSiblingDevices(tx, scope, nowMs);
  return roster.requireCurrent() ? pendingSiblingJobs(scope, stored.jobs.filter(job => missing.includes(job.peerDeviceId)),
    Math.min(stored.expiresAtMs, roster.expiresAtMs)) : [];
}

async function reconcileSiblingConsentIntentsFromTransaction(tx, input) {
  const scope = await heldSiblingScope(tx, input);
  if (!scope) return [];
  const { roster, nowMs } = input;
  const stored = await readSiblingJobs(tx, scope);
  if (stored && nowMs < stored.createdAtMs) return [];
  const missing = await missingSiblingDevices(tx, scope, nowMs);
  if (!roster.requireCurrent()) return [];
  const same = stored && nowMs < stored.expiresAtMs && JSON.stringify(stored.scope) === JSON.stringify(scope);
  const previous = same ? new Map(stored.jobs.map(job => [job.peerDeviceId, job])) : new Map();
  const jobs = missing.map(peerDeviceId => previous.get(peerDeviceId) ??
    { peerDeviceId, operationId: randomBytes(32).toString('hex') });
  if (!jobs.length) {
    if (stored) await saveSiblingJobs(tx, stored, []);
    return [];
  }
  const record = { version: 1, kind: siblingKind, scope, createdAtMs: same ? stored.createdAtMs : nowMs,
    expiresAtMs: same ? Math.min(stored.expiresAtMs, roster.expiresAtMs) : roster.expiresAtMs, jobs };
  if (!same || JSON.stringify(stored) !== JSON.stringify(record)) {
    await saveSiblingJobs(tx, record, jobs);
  }
  return pendingSiblingJobs(scope, jobs, record.expiresAtMs);
}

async function activeSiblingPlanFromTransaction(tx, scope, stored, job, nowMs) {
  if (!stored || !job || nowMs < stored.createdAtMs || nowMs >= stored.expiresAtMs ||
      JSON.stringify(stored.scope) !== JSON.stringify(scope)) return null;
  const consents = (await listFriendsDirectRoutesFromTransaction(tx, { localProfileId: scope.localProfileId, nowMs }))
    .filter(entry => entry.active && matchesSiblingConsent(scope, entry));
  if (consents.some(entry => entry.peerDeviceId === job.peerDeviceId)) return null;
  // An already-sent operation never switches anchors after expiry or loss.
  const anchor = job.anchorDigest ? consents.find(entry => entry.digest === job.anchorDigest) : consents[0];
  return anchor ? Object.freeze({ scope, job: Object.freeze({ ...job, anchorDigest: anchor.digest }), anchor,
    expiresAtMs: Math.min(stored.expiresAtMs, anchor.active.expiresAtMs) }) : null;
}

async function prepareSiblingConsentRequestFromTransaction(tx, input) {
  const scope = await heldSiblingScope(tx, input);
  if (!scope || !isId(input.operationId)) return null;
  const stored = await readSiblingJobs(tx, scope);
  const job = stored?.jobs.find(item => item.operationId === input.operationId);
  const plan = await activeSiblingPlanFromTransaction(tx, scope, stored, job, input.nowMs);
  if (!plan || !input.roster.requireCurrent()) return null;
  if (!job.anchorDigest) await saveSiblingJobs(tx, stored, stored.jobs.map(item => item === job ? plan.job : item));
  return plan;
}

// Called by the existing guarded anchor lease in the SQL handoff. The lease
// checks the signed rosters and selected grant. The same writer protects the
// exact operation before sending and when recording a returned offer.
async function recheckSiblingConsentRequestFromTransaction(tx, { storage, plan, nowMs, offer, expectedDigest }) {
  const { scope } = plan;
  if (!isTime(nowMs) || nowMs >= plan.expiresAtMs) return false;
  const pairs = new FriendsPairStore({ storage, localProfileId: scope.localProfileId });
  const pair = (await pairs.readPairFromTransaction(tx, scope.localProfileId, scope.peerProfileId))?.pair;
  if (!pair || pair.blocked || pair.revision !== scope.pairRevision || pair.friendSinceMs !== scope.friendSinceMs ||
      pair.changedAtMs > nowMs) return false;
  const stored = await readSiblingJobs(tx, scope);
  const job = stored?.jobs.find(item => item.operationId === plan.job.operationId && item.peerDeviceId === plan.job.peerDeviceId &&
    item.anchorDigest === plan.job.anchorDigest);
  const current = await activeSiblingPlanFromTransaction(tx, scope, stored, job, nowMs);
  const matches = current && current.anchor.direct.binding === plan.anchor.direct.binding &&
    current.anchor.active.sendRevision === plan.anchor.active.sendRevision &&
    current.anchor.active.receiveRevision === plan.anchor.active.receiveRevision && current.expiresAtMs >= plan.expiresAtMs;
  if (!matches) return false;
  if (expectedDigest !== undefined && (job.offer?.digest !== expectedDigest || job.offer.routeExpiresAtMs <= nowMs)) return false;
  if (!offer) return true;
  const ready = readSiblingOffer(offer);
  if (ready.challengeExpiresAtMs <= nowMs) return false;
  const earlier = job.offer;
  if (earlier?.digest === ready.digest) {
    return earlier.challengeExpiresAtMs === ready.challengeExpiresAtMs && earlier.routeExpiresAtMs === ready.routeExpiresAtMs;
  }
  if (earlier?.challengeExpiresAtMs > nowMs) return false;
  await saveSiblingJobs(tx, stored, stored.jobs.map(item => item === job ? { ...job, offer: ready } : item));
  return true;
}

module.exports = { readDirectConsentRoute, stageAcceptedConsentFromTransaction, listPendingAcceptedConsentsFromTransaction,
  reconcileSiblingConsentIntentsFromTransaction, readPendingSiblingConsentIntentsFromTransaction,
  prepareSiblingConsentRequestFromTransaction, recheckSiblingConsentRequestFromTransaction };
