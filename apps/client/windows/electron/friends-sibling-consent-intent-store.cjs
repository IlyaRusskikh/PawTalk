'use strict';

const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { validRelayPublicationGrant } = require('./dm-relay-session.cjs');

const namespace = 'friends-accepted-consent';
const maxRecordBytes = 64 * 1024;
const siblingKind = 'existing-friend-device';
const maximumRosterDevices = 10;
const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => new Error('Invalid protected Friends device consent intent');

function readDirectConsentRoute(input) {
  const route = readPrivateContactCardRoutes([input])?.[0];
  return route && isId(route.generationId) ? route : null;
}

function readSiblingScope(input) {
  const { localProfileId, localDeviceId, peerProfileId, pairRevision, friendSinceMs, selectionRevision, deviceIds } = input ?? {};
  const { grantId, grantRevision, localRosterHead, peerRosterHead } = input?.authority ?? {};
  const route = readDirectConsentRoute(input?.route);
  if (![localProfileId, localDeviceId, peerProfileId, localRosterHead, peerRosterHead].every(isId) || localProfileId === peerProfileId ||
      ![pairRevision, friendSinceMs, selectionRevision, grantRevision].every(isTime) || !validRelayPublicationGrant(grantId) || !route ||
      !Array.isArray(deviceIds) || deviceIds.length < 2 || deviceIds.length > maximumRosterDevices ||
      deviceIds.some((id, i) => !isId(id) || (i > 0 && id <= deviceIds[i - 1]))) throw invalid();
  const authority = Object.freeze({ grantId, grantRevision, localRosterHead, peerRosterHead });
  return Object.freeze({ localProfileId, localDeviceId, peerProfileId, pairRevision, friendSinceMs, selectionRevision,
    route, authority, deviceIds: Object.freeze([...deviceIds]) });
}

function siblingKey({ localProfileId, localDeviceId, peerProfileId }) {
  return [localProfileId, localDeviceId, peerProfileId].join('.');
}

function readSiblingOffer({ digest, challengeExpiresAtMs, routeExpiresAtMs } = {}) {
  if (!isId(digest) || !isTime(challengeExpiresAtMs) || !isTime(routeExpiresAtMs) ||
      challengeExpiresAtMs >= routeExpiresAtMs) throw invalid();
  return Object.freeze({ digest, challengeExpiresAtMs, routeExpiresAtMs });
}

async function readSiblingJobs(tx, scopeKey) {
  const raw = await tx.getState(namespace, siblingKey(scopeKey));
  if (raw === null) return null;
  let canonical;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > maxRecordBytes) throw invalid();
    const input = JSON.parse(raw.toString('utf8'));
    const scope = readSiblingScope(input?.scope);
    const { jobs, expiresAtMs, createdAtMs } = input;
    if (siblingKey(scopeKey) !== siblingKey(scope) || !isTime(createdAtMs) || !isTime(expiresAtMs) ||
        createdAtMs < scope.friendSinceMs || createdAtMs >= expiresAtMs ||
        !Array.isArray(jobs) || !jobs.length || jobs.length > scope.deviceIds.length) throw invalid();
    const parsed = jobs.map(({ peerDeviceId, operationId, anchorDigest, offer }, index) => {
      if (!isId(operationId) || (anchorDigest !== undefined && !isId(anchorDigest)) || !scope.deviceIds.includes(peerDeviceId) ||
          (offer !== undefined && anchorDigest === undefined) || (index > 0 && peerDeviceId <= jobs[index - 1].peerDeviceId)) {
        throw invalid();
      }
      return Object.freeze({ peerDeviceId, operationId, ...(anchorDigest !== undefined && { anchorDigest }),
        ...(offer !== undefined && { offer: readSiblingOffer(offer) }) });
    });
    if (new Set(parsed.map(job => job.operationId)).size !== parsed.length) throw invalid();
    const record = { version: 1, kind: siblingKind, scope, createdAtMs, expiresAtMs, jobs: parsed };
    canonical = Buffer.from(JSON.stringify(record));
    if (!raw.equals(canonical)) throw invalid();
    return record;
  } catch {
    throw invalid();
  } finally {
    if (Buffer.isBuffer(raw)) raw.fill(0);
    canonical?.fill(0);
  }
}

async function saveSiblingJobs(tx, { scope, createdAtMs, expiresAtMs }, jobs) {
  const key = siblingKey(scope);
  if (!jobs.length) {
    await tx.removeState(namespace, key);
    return;
  }
  const raw = Buffer.from(JSON.stringify({ version: 1, kind: siblingKind, scope, createdAtMs, expiresAtMs, jobs }));
  try {
    await tx.putState(namespace, key, raw);
  } finally {
    raw.fill(0);
  }
}

function matchesSiblingConsent(scope, entry) {
  const { context, authority } = entry.direct;
  return context.localProfileId === scope.localProfileId && context.localDeviceId === scope.localDeviceId &&
    context.peerProfileId === scope.peerProfileId && scope.deviceIds.includes(entry.peerDeviceId) &&
    context.pairRevision === scope.pairRevision && context.friendSinceMs === scope.friendSinceMs &&
    context.selectionRevision === scope.selectionRevision && JSON.stringify(context.route) === JSON.stringify(scope.route) &&
    JSON.stringify(authority) === JSON.stringify(scope.authority);
}

// Completing an exact sibling route consumes its operation in the transaction
// that persists the positive Relay observation. No foreground checkpoint gate
// is acquired here: the caller already validated and owns the route writer.
async function consumeSiblingIntentFromTransaction(tx, entry, observation) {
  const { observedAtMs } = observation;
  const { context } = entry.direct;
  const stored = await readSiblingJobs(tx, context);
  if (!stored || observedAtMs < stored.createdAtMs || !matchesSiblingConsent(stored.scope, entry)) return;
  const jobs = stored.jobs.filter(job => job.peerDeviceId !== entry.peerDeviceId ||
    (context.kind === 'sibling' && job.operationId !== context.requestId));
  if (jobs.length !== stored.jobs.length) await saveSiblingJobs(tx, stored, jobs);
}

module.exports = { namespace, maxRecordBytes, siblingKind, readDirectConsentRoute, readSiblingScope,
  readSiblingOffer, readSiblingJobs, saveSiblingJobs, matchesSiblingConsent, consumeSiblingIntentFromTransaction };
