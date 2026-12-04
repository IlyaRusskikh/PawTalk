'use strict';

const { createHash } = require('node:crypto');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');

const namespace = 'friends-own-shared-unpin-jobs';
const maxJobs = 64;
const maxBytes = maxJobs * 1450 + 512;
const isId = value => typeof value === 'string' && value.length === 64 && /^[0-9a-f]{64}$/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const exact = (input, fields) => input && typeof input === 'object' &&
  Reflect.ownKeys(input).length === fields.length && fields.every(field => Object.hasOwn(input, field));
const invalid = () => Object.assign(new Error('Invalid protected own-device shared-unpin jobs'), {
  code: 'DM_OWN_SHARED_UNPIN_JOBS_INVALID',
});

const approvalFields = ['category', 'profileId', 'senderDeviceId', 'recipientDeviceId', 'relayId', 'generationId',
  'rosterHead', 'approvalRevision', 'sendRevision', 'receiveRevision', 'expiresAtMs'];

function readApproval(input) {
  if (!exact(input, approvalFields)) return null;
  const { category, profileId, senderDeviceId, recipientDeviceId, relayId, generationId, rosterHead,
    approvalRevision, sendRevision, receiveRevision, expiresAtMs } = input;
  if (category !== 'shared-unpin' || senderDeviceId === recipientDeviceId ||
      ![profileId, senderDeviceId, recipientDeviceId, relayId, generationId, rosterHead].every(isId) ||
      ![approvalRevision, sendRevision, receiveRevision, expiresAtMs].every(isTime)) return null;
  return Object.freeze({ category, profileId, senderDeviceId, recipientDeviceId, relayId, generationId, rosterHead,
    approvalRevision, sendRevision, receiveRevision, expiresAtMs });
}

function readCurrentOwnSharedUnpinApproval(input, { profileId, senderDeviceId, rosterHead, nowMs }) {
  const approval = readApproval(input);
  return approval && approval.profileId === profileId && approval.senderDeviceId === senderDeviceId &&
    approval.rosterHead === rosterHead && isTime(nowMs) && nowMs < approval.expiresAtMs ? approval : null;
}

function operationId(approval, eventId) {
  return createHash('sha256').update('pawtalk-friends-own-shared-unpin-job-v1\0')
    .update(JSON.stringify([approval, eventId])).digest('hex').slice(0, 32);
}

function readJob(input, profileId) {
  const expectedReceipt = input?.expectedReceipt;
  if (!exact(input, ['approval', 'peerId', 'episodeId', 'friendSinceMs', 'pairRevision', 'authorProfileId', 'messageId',
    'eventId', 'operationId', 'createdAtMs', 'expiresAtMs', ...(expectedReceipt !== undefined ? ['expectedReceipt'] : [])])) throw invalid();
  const approval = readApproval(input.approval);
  const { peerId, episodeId, friendSinceMs, pairRevision, authorProfileId, messageId, eventId, createdAtMs, expiresAtMs } = input;
  if (approval?.profileId !== profileId || peerId === profileId || ![peerId, episodeId, messageId, eventId].every(isId) ||
      ![profileId, peerId].includes(authorProfileId) || ![friendSinceMs, pairRevision, createdAtMs, expiresAtMs].every(isTime) ||
      createdAtMs < friendSinceMs || expiresAtMs <= createdAtMs || expiresAtMs > approval.expiresAtMs ||
      input.operationId !== operationId(approval, eventId) || (expectedReceipt !== undefined &&
        (!exact(expectedReceipt, ['envelopeId', 'ciphertextDigest', 'expiresAtMs']) ||
          ![expectedReceipt.envelopeId, expectedReceipt.ciphertextDigest].every(isId) || !isTime(expectedReceipt.expiresAtMs) ||
          expectedReceipt.expiresAtMs <= createdAtMs || expectedReceipt.expiresAtMs > expiresAtMs))) throw invalid();
  return Object.freeze({ approval, peerId, episodeId, friendSinceMs, pairRevision, authorProfileId, messageId, eventId,
    operationId: input.operationId, createdAtMs, expiresAtMs, ...(expectedReceipt !== undefined && { expectedReceipt: Object.freeze({
      envelopeId: expectedReceipt.envelopeId, ciphertextDigest: expectedReceipt.ciphertextDigest, expiresAtMs: expectedReceipt.expiresAtMs,
    }) }) });
}

function encode(jobs) {
  return Buffer.from(JSON.stringify({ version: 1, jobs }));
}

async function writeJobs(tx, profileId, jobs) {
  if (!jobs.length) return tx.removeState(namespace, profileId);
  const bytes = encode(jobs);
  try {
    if (bytes.length > maxBytes) throw invalid();
    await tx.putState(namespace, profileId, bytes);
  } finally { bytes.fill(0); }
}

async function readJobs(tx, profileId) {
  await tx.readInboxActivityHead({ profileId });
  const raw = await tx.getState(namespace, profileId);
  if (raw === null) return [];
  let canonical;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > maxBytes) throw invalid();
    const parsed = JSON.parse(raw.toString('utf8'));
    if (!Array.isArray(parsed?.jobs) || !parsed.jobs.length || parsed.jobs.length > maxJobs) throw invalid();
    const jobs = parsed.jobs.map(job => readJob(job, profileId));
    canonical = encode(jobs);
    if (!raw.equals(canonical) || jobs.some((job, index) => index > 0 && jobs[index - 1].operationId >= job.operationId)) throw invalid();
    return jobs;
  } catch {
    throw invalid();
  } finally {
    if (Buffer.isBuffer(raw)) raw.fill(0);
    canonical?.fill(0);
  }
}

// Called only for a new unpin inside the peer outbox writer.
// The lease supplies current approval from protected state in this transaction.
async function enqueueOwnSharedUnpinJobFromTransaction(tx, { approval: input, profileId, senderDeviceId, rosterHead,
  peerId, pair, event, nowMs, deadline }) {
  const approval = readCurrentOwnSharedUnpinApproval(input, { profileId, senderDeviceId, rosterHead, nowMs });
  if (!approval) throw invalid();
  const episodeId = acceptedFriendsEpisode(pair, profileId, peerId);
  if (!episodeId || event?.pinned !== false || event.actorProfileId !== profileId || event.actorDeviceId !== senderDeviceId) throw invalid();
  const job = readJob({ approval, peerId, episodeId, friendSinceMs: pair.friendSinceMs, pairRevision: pair.revision,
    authorProfileId: event.authorProfileId, messageId: event.messageId, eventId: event.eventId,
    operationId: operationId(approval, event.eventId), createdAtMs: nowMs, expiresAtMs: Math.min(deadline, approval.expiresAtMs) }, profileId);
  const saved = await readJobs(tx, profileId);
  const previous = saved.find(item => item.operationId === job.operationId);
  if (previous) {
    if (JSON.stringify(previous.approval) !== JSON.stringify(approval) ||
        previous.peerId !== peerId || previous.episodeId !== episodeId || previous.friendSinceMs !== pair.friendSinceMs ||
        previous.pairRevision !== pair.revision ||
        previous.authorProfileId !== job.authorProfileId || previous.messageId !== job.messageId || previous.createdAtMs > nowMs ||
        previous.expiresAtMs <= nowMs) throw invalid();
    return previous;
  }
  const active = saved.filter(item => item.expiresAtMs > nowMs);
  if (active.length >= maxJobs) throw Object.assign(new Error('Protected own-device shared-unpin queue is full'), {
    code: 'DM_OWN_SHARED_UNPIN_JOBS_CAPACITY',
  });
  active.push(job);
  active.sort((left, right) => left.operationId < right.operationId ? -1 : 1);
  await writeJobs(tx, profileId, active);
  return job;
}

async function pinOwnSharedUnpinReceiptFromTransaction(tx, { job, envelopeId, ciphertextDigest, expiresAtMs }) {
  const { profileId } = job.approval;
  const saved = await readJobs(tx, profileId);
  const index = saved.findIndex(item => item.operationId === job.operationId);
  if (index < 0 || JSON.stringify(saved[index]) !== JSON.stringify(job)) throw invalid();
  const next = readJob({ ...job, expectedReceipt: { envelopeId, ciphertextDigest, expiresAtMs } }, profileId);
  if (job.expectedReceipt && JSON.stringify(job) !== JSON.stringify(next)) throw invalid();
  if (!job.expectedReceipt) {
    saved[index] = next;
    await writeJobs(tx, profileId, saved);
  }
}

async function completeOwnSharedUnpinJobFromTransaction(tx, { approval: input, operationId: operation,
  envelopeId, ciphertextDigest, eventId, expiresAtMs, nowMs, verifyCurrent }) {
  const approval = readApproval(input);
  if (!approval || !isTime(nowMs) || typeof verifyCurrent !== 'function' || approval.expiresAtMs <= nowMs) return false;
  const jobs = await readJobs(tx, approval.profileId);
  const index = jobs.findIndex(job => job.operationId === operation);
  const job = jobs[index];
  if (!job?.expectedReceipt || JSON.stringify(job.approval) !== JSON.stringify(approval) ||
      job.createdAtMs > nowMs || job.expiresAtMs <= nowMs || job.eventId !== eventId ||
      job.expectedReceipt.envelopeId !== envelopeId || job.expectedReceipt.ciphertextDigest !== ciphertextDigest ||
      job.expectedReceipt.expiresAtMs !== expiresAtMs || expiresAtMs <= nowMs || !await verifyCurrent(job)) return false;
  jobs.splice(index, 1);
  await writeJobs(tx, approval.profileId, jobs);
  return true;
}

// The caller must acquire the current approved pair before discovery and
// revalidate the local relationship before staging. These rows grant no access
// and survive Relay acceptance until an application-level terminal outcome.
async function listOwnSharedUnpinJobsFromTransaction(tx, { approval: input, nowMs }) {
  const approval = readApproval(input);
  if (!approval || !isTime(nowMs) || approval.expiresAtMs <= nowMs) return [];
  const binding = JSON.stringify(approval);
  const saved = await readJobs(tx, approval.profileId);
  return saved.filter(job => job.createdAtMs <= nowMs && nowMs < job.expiresAtMs && JSON.stringify(job.approval) === binding);
}

module.exports = { readCurrentOwnSharedUnpinApproval, enqueueOwnSharedUnpinJobFromTransaction, listOwnSharedUnpinJobsFromTransaction,
  pinOwnSharedUnpinReceiptFromTransaction, completeOwnSharedUnpinJobFromTransaction };
