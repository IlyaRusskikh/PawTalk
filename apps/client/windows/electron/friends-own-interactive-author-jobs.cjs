'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { readOwnTransferApproval, listCurrentOwnTransferJobsFromTransaction,
  listOwnTransferJobsForAuthorFromTransaction } = require('./friends-own-transfer-jobs.cjs');
const { readTemporaryOwnDeviceSelectionFromTransaction } = require('./friends-temporary-own-device-choice.cjs');

const namespace = 'friends-own-interactive-jobs';
const maxJobs = 32;
const maxBytes = 160 * 1024;
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const exact = (value, fields) => value !== null && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const invalid = () => Object.assign(new Error('Invalid protected own-device interactive author job'),
  { code: 'DM_OWN_INTERACTIVE_JOB_INVALID' });
const digest = value => createHash('sha256').update(value).digest('hex');
const categoryOf = event => typeof event?.type === 'string' && event.type.startsWith('poll.') ? 'poll'
  : typeof event?.type === 'string' && event.type.startsWith('checklist.') ? 'checklist' : null;

function operationId(approval, peerId, episodeId, eventId) {
  return digest(signatureFrame('pawtalk-friends-own-interactive-author-job-v1', approval.profileId,
    approval.deviceId, approval.peerDeviceId, approval.category, approval.consentDigest, approval.rosterHead,
    approval.relayId, approval.generationId, peerId, episodeId, eventId)).slice(0, 32);
}

function readJob(value, profileId, deviceId) {
  if (!exact(value, ['approval', 'peerId', 'episodeId', 'scope', 'body', 'originAuthorization',
    'definitionDigest', 'pairRevision', 'friendSinceMs', 'bodyDigest', 'operationId', 'createdAtMs',
    'expiresAtMs']) || !id(value.peerId) || !id(value.episodeId) || !id(value.originAuthorization) ||
      !id(value.definitionDigest) || !id(value.bodyDigest) || !time(value.pairRevision) ||
      !time(value.friendSinceMs) || !time(value.createdAtMs) || !time(value.expiresAtMs)) throw invalid();
  const approval = readOwnTransferApproval(value.approval);
  const { scope, body } = value;
  if (approval.profileId !== profileId || approval.deviceId !== deviceId ||
      approval.category !== categoryOf(body?.event) || value.peerId === profileId ||
      !exact(scope, ['profileId', 'peerId', 'objectId', 'rootMessageId', 'rootEventId', 'authorProfileId']) ||
      ![scope.objectId, scope.rootMessageId, scope.rootEventId].every(id) ||
      scope.profileId !== profileId || scope.authorProfileId !== profileId || scope.peerId !== value.peerId ||
      body?.objectId !== scope.objectId || body.rootMessageId !== scope.rootMessageId ||
      body.rootEventId !== scope.rootEventId || body.authorProfileId !== profileId || !id(body.event?.id) ||
      body.event.actorProfileId !== profileId || !time(body.writerSequence) ||
      (body.writerSequence === 1 ? body.previousWriterEventId !== null : !id(body.previousWriterEventId)) ||
      digest(JSON.stringify(body)) !== value.bodyDigest ||
      value.operationId !== operationId(approval, value.peerId, value.episodeId, body.event.id) ||
      value.createdAtMs < value.friendSinceMs || value.expiresAtMs <= value.createdAtMs ||
      value.expiresAtMs > approval.expiresAtMs) throw invalid();
  return Object.freeze({ ...value, approval });
}

const keyFor = (profileId, deviceId) => `${profileId}.${deviceId}`;

async function load(tx, profileId, deviceId) {
  await tx.readInboxActivityHead({ profileId });
  const raw = await tx.getState(namespace, keyFor(profileId, deviceId));
  if (raw === null) return [];
  let canonical;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > maxBytes) throw invalid();
    const parsed = JSON.parse(raw.toString('utf8'));
    if (!exact(parsed, ['version', 'jobs']) || parsed.version !== 1 || !Array.isArray(parsed.jobs) ||
        !parsed.jobs.length || parsed.jobs.length > maxJobs) throw invalid();
    const jobs = parsed.jobs.map(job => readJob(job, profileId, deviceId));
    canonical = Buffer.from(JSON.stringify({ version: 1, jobs }));
    if (!raw.equals(canonical) || jobs.some((job, index) => index > 0 && jobs[index - 1].operationId >= job.operationId)) throw invalid();
    return jobs;
  } catch { throw invalid(); }
  finally { raw.fill(0); canonical?.fill(0); }
}

async function save(tx, profileId, deviceId, jobs) {
  const bytes = Buffer.from(JSON.stringify({ version: 1, jobs }));
  try {
    if (jobs.length > maxJobs || bytes.length > maxBytes) throw invalid();
    await tx.putState(namespace, keyFor(profileId, deviceId), bytes);
  } finally { bytes.fill(0); }
}

// Invoke only from the original authoring transaction, after the peer event
// has been authenticated and before its commit. A missing current category
// consent/job leaves the ordinary peer operation untouched. Lifecycle
// freshness is checked later at capture, retry, import and Relay handoff.
async function enqueueOwnInteractiveAuthorJobFromTransaction(tx, { storage, approval: input, scope, body,
  episodeId, originAuthorization, definitionDigest, pairRevision, friendSinceMs, nowMs, requireConsent }) {
  const approval = readOwnTransferApproval(input);
  if (!['poll', 'checklist'].includes(approval.category) || approval.category !== categoryOf(body?.event) ||
      typeof requireConsent !== 'function' || !time(nowMs) || nowMs >= approval.expiresAtMs ||
      await requireConsent(tx, approval) !== true) return null;
  const allowed = await listCurrentOwnTransferJobsFromTransaction(tx, { storage, approval, nowMs });
  const selected = allowed.find(job => job.role === 'sender' && job.peerId === scope?.peerId &&
    job.episodeId === episodeId && job.pairRevision === pairRevision && job.friendSinceMs === friendSinceMs);
  if (!selected) return null;
  const wanted = operationId(approval, scope.peerId, episodeId, body.event.id);
  const value = readJob({ approval, peerId: scope.peerId, episodeId, scope, body, originAuthorization,
    definitionDigest, pairRevision, friendSinceMs, bodyDigest: digest(JSON.stringify(body)), operationId: wanted,
    createdAtMs: nowMs, expiresAtMs: selected.expiresAtMs }, approval.profileId, approval.deviceId);
  const jobs = await load(tx, approval.profileId, approval.deviceId);
  const previous = jobs.find(job => job.operationId === wanted);
  if (previous) {
    if (JSON.stringify(previous) !== JSON.stringify(value)) throw invalid();
    return previous;
  }
  const active = jobs.filter(job => job.expiresAtMs > nowMs);
  // Once the current category consent and exact sender dialogue job have been
  // observed, an original event requires this durable sibling job in the same
  // transaction. Capacity or a late consent change must roll back the peer E.
  if (active.length >= maxJobs || await requireConsent(tx, approval) !== true) throw invalid();
  active.push(value);
  active.sort((left, right) => left.operationId < right.operationId ? -1 : 1);
  await save(tx, approval.profileId, approval.deviceId, active);
  if (await requireConsent(tx, approval) !== true) throw invalid();
  return value;
}

async function listOwnInteractiveAuthorJobsFromTransaction(tx, { profileId, deviceId, nowMs }) {
  if (![profileId, deviceId].every(id) || !time(nowMs)) throw invalid();
  return (await load(tx, profileId, deviceId)).filter(job => job.expiresAtMs > nowMs);
}

async function queueCurrentOwnInteractiveAuthorEventFromTransaction(tx, { storage, profileId, deviceId,
  original, nowMs }) {
  const { scope, body, episodeId, originAuthorization, definitionDigest, pairRevision, friendSinceMs } = original ?? {};
  if (![profileId, deviceId, episodeId].every(id) || scope?.profileId !== profileId ||
      !time(nowMs) || !categoryOf(body?.event)) return [];
  const candidates = (await listOwnTransferJobsForAuthorFromTransaction(tx, { profileId, nowMs }))
    .filter(job => job.approval.deviceId === deviceId && job.approval.category === categoryOf(body.event) &&
      job.peerId === scope.peerId && job.episodeId === episodeId);
  const queued = [];
  for (const candidate of candidates) {
    const approval = candidate.approval;
    const requireConsent = async currentTx => {
      const selected = await readTemporaryOwnDeviceSelectionFromTransaction(currentTx,
        { profileId, deviceId, peerDeviceId: approval.peerDeviceId });
      const choice = selected?.choice;
      return choice?.status === 'active' && choice.digest === approval.consentDigest &&
        choice.approval?.category === approval.category && choice.approval.rosterHead === approval.rosterHead &&
        choice.approval.permissionExpiresAtMs >= candidate.expiresAtMs &&
        selected.temporaryRoom.relayId === approval.relayId &&
        selected.temporaryRoom.generationId === approval.generationId;
    };
    const result = await enqueueOwnInteractiveAuthorJobFromTransaction(tx, { storage, approval, scope, body,
      episodeId, originAuthorization, definitionDigest, pairRevision, friendSinceMs, nowMs, requireConsent });
    if (result) queued.push(result);
  }
  return queued;
}

module.exports = { enqueueOwnInteractiveAuthorJobFromTransaction, listOwnInteractiveAuthorJobsFromTransaction,
  queueCurrentOwnInteractiveAuthorEventFromTransaction, readOwnInteractiveAuthorJob: readJob,
  ownInteractiveAuthorOperationId: operationId };
