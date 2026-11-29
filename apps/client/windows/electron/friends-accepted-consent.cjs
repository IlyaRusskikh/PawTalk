'use strict';

const { createHash } = require('node:crypto');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { firstContactReturnBinding, readFirstContactReturnFromTransaction } = require('./friends-first-contact-return.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { readFriendsRelaySelectionFromTransaction } = require('./friends-relay-selections.cjs');

const namespace = 'friends-accepted-consent';
const maxPending = 64;
const maxRecordBytes = 64 * 1024;
const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;

function readDirectConsentRoute(input) {
  const route = readPrivateContactCardRoutes([input])?.[0];
  return route && isId(route.generationId) ? route : null;
}

function readJob(input, localProfileId) {
  const { peerProfileId, localDeviceId, peerDeviceId, requestId, requestDigest, acceptanceDigest, returnBinding,
    pairRevision, friendSinceMs, expiresAtMs, direction, selectionRevision } = input ?? {};
  const route = readDirectConsentRoute(input?.route);
  if (![peerProfileId, localDeviceId, peerDeviceId, requestId, requestDigest, acceptanceDigest, returnBinding].every(isId) ||
      localProfileId === peerProfileId || ![pairRevision, friendSinceMs, expiresAtMs].every(isTime) ||
      (selectionRevision !== undefined && !isTime(selectionRevision)) ||
      expiresAtMs <= friendSinceMs || !route || !['incoming', 'outgoing'].includes(direction)) {
    throw new Error('Invalid protected Friends consent job');
  }
  return Object.freeze({ peerProfileId, localDeviceId, peerDeviceId, requestId, requestDigest, acceptanceDigest, returnBinding,
    pairRevision, friendSinceMs, expiresAtMs, direction, route, ...(selectionRevision !== undefined && { selectionRevision }) });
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

// Call only inside the authenticated acceptance transaction. A return locator
// records a usable path, and the trusted opt-in must independently select it.
async function stageAcceptedConsentFromTransaction(tx, {
  selectedRoute, requireSelectedConsentRoute = false, locator, proof, pair, nowMs, expiresAtMs,
}) {
  if (!locator ||
      proof.kind !== 'accept' || proof.requestId !== locator.requestId || proof.requestDigest !== locator.requestDigest ||
      proof.actorProfileId !== (locator.direction === 'incoming' ? locator.localProfileId : locator.peerProfileId) ||
      pair.blocked || pair.friendSinceMs === null || pair.localProfileId !== locator.localProfileId ||
      pair.peerProfileId !== locator.peerProfileId) return;
  const accepted = pair.requests.find(request => request.requestId === locator.requestId && request.requestDigest === locator.requestDigest &&
    request.status === 'accepted' && request.recipientProfileId === proof.actorProfileId);
  if (!accepted) return;
  const deadline = Math.min(expiresAtMs, locator.expiresAtMs, accepted.expiresAtMs);
  if (!isTime(nowMs) || !isTime(deadline) || nowMs < pair.friendSinceMs || nowMs >= deadline) return;
  const selection = requireSelectedConsentRoute ? await readFriendsRelaySelectionFromTransaction(tx, locator) : null;
  const route = requireSelectedConsentRoute ? selection?.route : selectedRoute;
  if (!route || route.relayId !== locator.route.relayId || route.generationId !== locator.route.generationId ||
      route.origin !== locator.route.origin || route.tlsFingerprint !== locator.route.tlsFingerprint ||
      (requireSelectedConsentRoute && !isTime(selection.revision))) return;
  const job = readJob({ ...locator, acceptanceDigest: createHash('sha256').update(JSON.stringify(proof)).digest('hex'),
    returnBinding: firstContactReturnBinding(locator), pairRevision: pair.revision, friendSinceMs: pair.friendSinceMs,
    expiresAtMs: deadline, ...(selection && { selectionRevision: selection.revision }) }, locator.localProfileId);
  const jobs = (await readJobs(tx, locator.localProfileId)).filter(previous => previous.expiresAtMs > nowMs);
  const existing = jobs.findIndex(previous => previous.peerProfileId === job.peerProfileId);
  if (existing !== -1) {
    if (jobs[existing].pairRevision >= job.pairRevision) return;
    jobs[existing] = job;
  } else {
    if (jobs.length === maxPending) return;
    jobs.push(job);
  }
  jobs.sort((left, right) => left.peerProfileId < right.peerProfileId ? -1 : 1);
  const raw = encode(jobs);
  try {
    if (raw.length > maxRecordBytes) return;
    await tx.putState(namespace, locator.localProfileId, raw);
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
    if (locator && firstContactReturnBinding(locator) === job.returnBinding) jobs.push(job);
  }
  return jobs;
}

module.exports = { readDirectConsentRoute, stageAcceptedConsentFromTransaction, listPendingAcceptedConsentsFromTransaction };
