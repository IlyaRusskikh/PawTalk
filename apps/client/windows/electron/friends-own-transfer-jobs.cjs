'use strict';

const { createHash } = require('node:crypto');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');
const { readFriendsHistoryTextReview } = require('./friends-history-transfer.cjs');

const namespace = 'friends-own-transfer-jobs';
const offers = 'friends-own-transfer-offers';
const maxJobs = 24;
const maxBytes = 96 * 1024;
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const operation = value => typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const exact = (value, fields) => value !== null && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const invalid = () => Object.assign(new Error('Invalid protected own-device transfer job'), { code: 'DM_OWN_TRANSFER_JOB_INVALID' });
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const interactive = category => category === 'poll' || category === 'checklist';

// The category consent and its Relay room are separate from the dialogue grant.
// A caller must supply the *current* protected consent, never a renderer claim.
function readApproval(input) {
  const fields = ['profileId', 'deviceId', 'peerDeviceId', 'category', 'consentDigest', 'rosterHead',
    'relayId', 'generationId', 'expiresAtMs'];
  if (!exact(input, fields) || !['text-history', 'thumbnail', 'poll', 'checklist'].includes(input.category) ||
      ![input.profileId, input.deviceId, input.peerDeviceId, input.consentDigest, input.rosterHead,
        input.relayId, input.generationId].every(id) || input.deviceId === input.peerDeviceId ||
      !time(input.expiresAtMs)) throw invalid();
  return Object.freeze(Object.fromEntries(fields.map(field => [field, input[field]])));
}

function jobId(approval, peerId, episodeId, messageId) {
  return digest(['pawtalk-own-transfer-job-v1', approval, peerId, episodeId, messageId ?? null]).slice(0, 32);
}

function readJob(value, profileId) {
  const hasMessage = Object.hasOwn(value ?? {}, 'messageId');
  const hasReview = Object.hasOwn(value ?? {}, 'reviewedText');
  if (!exact(value, ['approval', 'role', 'peerId', 'episodeId', 'friendSinceMs', 'pairRevision', 'operationId',
    'createdAtMs', 'expiresAtMs', ...(hasMessage ? ['messageId'] : []), ...(hasReview ? ['reviewedText'] : [])])) throw invalid();
  const approval = readApproval(value.approval);
  const { peerId, episodeId, friendSinceMs, pairRevision, operationId, createdAtMs, expiresAtMs, messageId } = value;
  const text = approval.category === 'text-history';
  const thumbnail = approval.category === 'thumbnail';
  if (approval.profileId !== profileId || !['sender', 'recipient'].includes(value.role) ||
      ![peerId, episodeId].every(id) || peerId === profileId ||
      ![friendSinceMs, pairRevision, createdAtMs, expiresAtMs].every(time) || createdAtMs < friendSinceMs ||
      expiresAtMs <= createdAtMs || expiresAtMs > approval.expiresAtMs ||
      (thumbnail ? value.role === 'sender' && !id(messageId) || hasMessage && !id(messageId) : hasMessage) ||
      (text ? hasReview !== (value.role === 'sender') : hasReview) ||
      (interactive(approval.category) && hasMessage) || !operation(operationId) ||
      operationId !== jobId(approval, peerId, episodeId, messageId)) throw invalid();
  const reviewedText = hasReview && readFriendsHistoryTextReview(value.reviewedText,
    { sender: true, deadline: expiresAtMs });
  if (hasReview && (!reviewedText || reviewedText.review.expiresAtMs !== expiresAtMs)) throw invalid();
  return Object.freeze({ approval, role: value.role, peerId, episodeId, friendSinceMs, pairRevision, operationId, createdAtMs,
    expiresAtMs, ...(thumbnail && { messageId }), ...(hasReview && { reviewedText: Object.freeze({
      ...reviewedText.review, selectedKeys: reviewedText.selectedKeys,
    }) }) });
}

async function readJobs(tx, profileId) {
  if (!id(profileId)) throw invalid();
  await tx.readInboxActivityHead({ profileId });
  const raw = await tx.getState(namespace, profileId);
  if (raw === null) return [];
  let canonical;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > maxBytes) throw invalid();
    const parsed = JSON.parse(raw.toString('utf8'));
    if (!exact(parsed, ['version', 'jobs']) || parsed.version !== 1 || !Array.isArray(parsed.jobs) ||
        parsed.jobs.length < 1 || parsed.jobs.length > maxJobs) throw invalid();
    const jobs = parsed.jobs.map(job => readJob(job, profileId));
    canonical = Buffer.from(JSON.stringify({ version: 1, jobs }));
    if (!raw.equals(canonical) || jobs.some((job, index) => index > 0 && jobs[index - 1].operationId >= job.operationId)) throw invalid();
    return jobs;
  } catch { throw invalid(); }
  finally { raw.fill(0); canonical?.fill(0); }
}

async function writeJobs(tx, profileId, jobs) {
  if (!jobs.length) return tx.removeState(namespace, profileId);
  const bytes = Buffer.from(JSON.stringify({ version: 1, jobs }));
  try {
    if (jobs.length > maxJobs || bytes.length > maxBytes) throw invalid();
    await tx.putState(namespace, profileId, bytes);
  } finally { bytes.fill(0); }
}

async function currentPair(tx, storage, profileId, peerId, at) {
  const snapshot = await new FriendsPairStore({ storage, localProfileId: profileId })
    .readPairFromTransaction(tx, profileId, peerId);
  const pair = snapshot?.pair;
  const episodeId = pair && acceptedFriendsEpisode(pair, profileId, peerId);
  return episodeId && pair.changedAtMs <= at ? { pair, episodeId } : null;
}

async function enqueueOwnTransferJobFromTransaction(tx, { storage, approval: input, role, peerId, expectedEpisodeId, messageId,
  reviewedText, nowMs, expiresAtMs }) {
  const approval = readApproval(input);
  if (!id(peerId) || peerId === approval.profileId || !time(nowMs) || nowMs >= approval.expiresAtMs ||
      !time(expiresAtMs) || expiresAtMs > approval.expiresAtMs || expiresAtMs <= nowMs) throw invalid();
  const scope = await currentPair(tx, storage, approval.profileId, peerId, nowMs);
  if (!scope || expectedEpisodeId !== undefined && scope.episodeId !== expectedEpisodeId) return null;
  const job = readJob({ approval, role, peerId, episodeId: scope.episodeId, friendSinceMs: scope.pair.friendSinceMs,
    pairRevision: scope.pair.revision, operationId: jobId(approval, peerId, scope.episodeId, messageId),
    createdAtMs: nowMs, expiresAtMs, ...(messageId && { messageId }), ...(reviewedText && { reviewedText }) }, approval.profileId);
  const jobs = await readJobs(tx, approval.profileId);
  const previous = jobs.find(item => item.operationId === job.operationId);
  if (previous) return JSON.stringify(previous) === JSON.stringify(job) ? previous : null;
  // Expiry is the only safe global pruning rule here. A new consent must not
  // erase another still-live category or device pair's protected job.
  const active = jobs.filter(item => item.expiresAtMs > nowMs);
  if (active.some(item => item.role === role && JSON.stringify(item.approval) === JSON.stringify(approval))) return null;
  active.push(job);
  active.sort((left, right) => left.operationId < right.operationId ? -1 : 1);
  await writeJobs(tx, approval.profileId, active);
  return job;
}

// Recheck on stage, Relay retry and recipient import. The caller also holds
// the live category capability for the exact sender/recipient pair.
async function listCurrentOwnTransferJobsFromTransaction(tx, { storage, approval: input, nowMs }) {
  const approval = readApproval(input);
  if (!time(nowMs) || nowMs >= approval.expiresAtMs) return [];
  const jobs = await readJobs(tx, approval.profileId);
  const current = [];
  for (const job of jobs) {
    if (JSON.stringify(job.approval) !== JSON.stringify(approval) || job.createdAtMs > nowMs || job.expiresAtMs <= nowMs) continue;
    const scope = await currentPair(tx, storage, approval.profileId, job.peerId, nowMs);
    if (scope?.episodeId === job.episodeId && scope.pair.friendSinceMs === job.friendSinceMs &&
        scope.pair.revision === job.pairRevision && !scope.pair.blocked) current.push(job);
  }
  return current;
}

// Discovery only. A caller must still check the exact current protected
// category choice and Relay permission before treating a job as authority.
async function listOwnTransferJobsForAuthorFromTransaction(tx, { profileId, nowMs }) {
  if (!id(profileId) || !time(nowMs)) throw invalid();
  return (await readJobs(tx, profileId)).filter(job => job.role === 'sender' &&
    ['poll', 'checklist'].includes(job.approval.category) && job.createdAtMs <= nowMs && job.expiresAtMs > nowMs);
}

function offerKey(job) {
  return digest(['pawtalk-own-transfer-offer-state-v1', job.approval, job.peerId, job.episodeId]);
}

function readOffer(value) {
  const thumbnail = value?.category === 'thumbnail';
  const event = interactive(value?.category);
  if (!exact(value, ['category', 'peerId', 'episodeId', 'transferId',
    ...(thumbnail ? ['messageId'] : event ? ['eventId'] : ['snapshotDigest', 'rowCount'])]) ||
      !['text-history', 'thumbnail', 'poll', 'checklist'].includes(value.category) || ![value.peerId, value.episodeId].every(id) ||
      !operation(value.transferId) || (thumbnail ? !id(value.messageId) : event ? !id(value.eventId) :
        !id(value.snapshotDigest) || !time(value.rowCount) || value.rowCount > 800)) throw invalid();
  return Object.freeze({ category: value.category, peerId: value.peerId, episodeId: value.episodeId,
    transferId: value.transferId, ...(thumbnail ? { messageId: value.messageId } :
      event ? { eventId: value.eventId } : { snapshotDigest: value.snapshotDigest, rowCount: value.rowCount }) });
}

function ownTransferOfferFromJob(job, revision, eventId) {
  if (job?.role !== 'sender' || !['text-history', 'thumbnail', 'poll', 'checklist'].includes(job.approval.category) ||
      !time(revision) || revision > 24) throw invalid();
  if (interactive(job.approval.category) && !id(eventId)) throw invalid();
  return readOffer({ category: job.approval.category, peerId: job.peerId, episodeId: job.episodeId,
    transferId: digest(['pawtalk-own-transfer-offer-revision-v1', job.operationId, revision,
      ...(eventId ? [eventId] : [])]).slice(0, 32),
    ...(job.approval.category === 'thumbnail' ? { messageId: job.messageId } :
      interactive(job.approval.category) ? { eventId } :
        { snapshotDigest: job.reviewedText.snapshotDigest, rowCount: job.reviewedText.rowCount }) });
}

async function acceptOwnTransferOfferFromTransaction(tx, { storage, approval: input, offer: inputOffer,
  expiresAtMs, revision, nowMs }) {
  const approval = readApproval(input);
  const offer = readOffer(inputOffer);
  if (approval.category !== offer.category || !time(nowMs) || !time(expiresAtMs) ||
      !time(revision) || revision > 24 ||
      nowMs >= expiresAtMs || expiresAtMs > approval.expiresAtMs) return null;
  const jobs = await listCurrentOwnTransferJobsFromTransaction(tx, { storage, approval, nowMs });
  const job = jobs.find(item => item.role === 'recipient' && item.peerId === offer.peerId &&
    item.episodeId === offer.episodeId && item.expiresAtMs >= expiresAtMs &&
    (approval.category !== 'thumbnail' || !item.messageId || item.messageId === offer.messageId));
  if (!job) return null;
  const key = offerKey(job);
  const record = { version: 1, jobId: job.operationId, offer, expiresAtMs, revision };
  const raw = await tx.getState(offers, key);
  if (raw !== null) {
    try {
      if (!Buffer.isBuffer(raw) || raw.length > 1024) throw invalid();
      const previous = JSON.parse(raw.toString('utf8'));
      if (!exact(previous, ['version', 'jobId', 'offer', 'expiresAtMs', 'revision']) || previous.version !== 1 ||
          previous.jobId !== job.operationId || !time(previous.revision) || previous.revision > 24 ||
          !time(previous.expiresAtMs) || previous.expiresAtMs > job.expiresAtMs ||
          JSON.stringify(readOffer(previous.offer)) !== JSON.stringify(previous.offer) ||
          !raw.equals(Buffer.from(JSON.stringify(previous)))) throw invalid();
      if (revision <= previous.revision) return revision === previous.revision &&
        raw.equals(Buffer.from(JSON.stringify(record))) ? 'duplicate' : null;
      if (revision !== previous.revision + 1) return null;
      await tx.putState(offers, key, Buffer.from(JSON.stringify(record)));
      return 'applied';
    }
    finally { raw.fill(0); }
  }
  const bytes = Buffer.from(JSON.stringify(record));
  try { await tx.insertState(offers, key, bytes); }
  finally { bytes.fill(0); }
  return 'applied';
}

async function readAcceptedOwnTransferOfferFromTransaction(tx, { storage, approval: input, peerId, nowMs,
  allowExpiredCompletion = false }) {
  const approval = readApproval(input);
  if (typeof allowExpiredCompletion !== 'boolean' || allowExpiredCompletion && !interactive(approval.category)) throw invalid();
  const jobs = await listCurrentOwnTransferJobsFromTransaction(tx, { storage, approval, nowMs });
  const job = jobs.find(item => item.role === 'recipient' && item.peerId === peerId);
  if (!job) return null;
  const raw = await tx.getState(offers, offerKey(job));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > 1024) throw invalid();
    const saved = JSON.parse(raw.toString('utf8'));
    const offer = readOffer(saved?.offer);
    if (!exact(saved, ['version', 'jobId', 'offer', 'expiresAtMs', 'revision']) || saved.version !== 1 ||
        !time(saved.revision) || saved.revision > 24 ||
        saved.jobId !== job.operationId || saved.expiresAtMs > job.expiresAtMs ||
        (!allowExpiredCompletion && saved.expiresAtMs <= nowMs) ||
        offer.category !== approval.category || offer.peerId !== job.peerId || offer.episodeId !== job.episodeId ||
        (approval.category === 'thumbnail' && job.messageId && offer.messageId !== job.messageId) ||
        !raw.equals(Buffer.from(JSON.stringify({ version: 1, jobId: job.operationId, offer,
          expiresAtMs: saved.expiresAtMs, revision: saved.revision })))) throw invalid();
    return Object.freeze({ job, transferId: offer.transferId,
      ...(approval.category === 'thumbnail' ? { messageId: offer.messageId } : interactive(approval.category) ? { eventId: offer.eventId } : { reviewedText: Object.freeze({
        snapshotDigest: offer.snapshotDigest, rowCount: offer.rowCount, expiresAtMs: saved.expiresAtMs,
      }) }) });
  } finally { raw.fill(0); }
}

module.exports = { readOwnTransferApproval: readApproval, enqueueOwnTransferJobFromTransaction,
  listCurrentOwnTransferJobsFromTransaction, listOwnTransferJobsForAuthorFromTransaction, ownTransferOfferFromJob,
  acceptOwnTransferOfferFromTransaction, readAcceptedOwnTransferOfferFromTransaction };
