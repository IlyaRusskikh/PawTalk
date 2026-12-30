'use strict';

const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');
const { readFriendsClosureImportGuardFromTransaction } = require('./friends-relationship-closure.cjs');
const { readOwnInteractiveAuthorJob } = require('./friends-own-interactive-author-jobs.cjs');
const { readOwnTransferApproval } = require('./friends-own-transfer-jobs.cjs');
const { createFriendsInteractiveJournal } = require('./friends-interactive-journal.cjs');
const { admitFriendsInteractiveDefinition, resolveAdmittedFriendsInteractiveObject,
  readFriendsLocalInteractiveEventsFromTimeline } =
  require('./friends-interactive-history.cjs');
const { checkDMInteractiveObject } = require('./dm-interactive-receive.cjs');

const claims = 'friends-own-interactive-claims';
const faults = 'friends-own-interactive-faults';
const maxClaims = 128;
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const operation = value => typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);
const exact = (value, fields) => value !== null && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const invalid = () => Object.assign(new Error('Invalid original-author own-device interactive event'),
  { code: 'DM_OWN_INTERACTIVE_IMPORT_INVALID' });
const objectKey = scope => `${scope.profileId}.${scope.peerId}.${scope.objectId}`;
const scopeFields = ['profileId', 'peerId', 'objectId', 'rootMessageId', 'rootEventId', 'authorProfileId'];
const sameScope = (left, right) => scopeFields.every(field => left?.[field] === right?.[field]);

async function readRecord(tx, namespace, key) {
  const raw = await tx.getState(namespace, key);
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 32 * 1024) throw invalid();
    const parsed = JSON.parse(raw.toString('utf8'));
    if (JSON.stringify(parsed) !== raw.toString('utf8')) throw invalid();
    return parsed;
  } catch { throw invalid(); }
  finally { raw.fill(0); }
}

async function writeRecord(tx, namespace, key, value, insert = false) {
  const bytes = Buffer.from(JSON.stringify(value));
  try {
    if (bytes.length > 32 * 1024) throw invalid();
    if (insert) await tx.insertState(namespace, key, bytes);
    else await tx.putState(namespace, key, bytes);
  } finally { bytes.fill(0); }
}

async function hasOwnInteractiveWriterFork(tx, scope) {
  const saved = await readRecord(tx, faults, objectKey(scope));
  if (saved === null) return false;
  if (!exact(saved, ['version', 'fault']) || saved.version !== 1 || saved.fault !== true) throw invalid();
  return true;
}

function createOwnInteractiveAuthorImporter({ storage, profileId, limits, requireCurrent, resolveObject }) {
  if (!id(profileId) || typeof storage?.transaction !== 'function' ||
      typeof requireCurrent !== 'function' || typeof resolveObject !== 'function') throw invalid();
  const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
  const verified = new WeakMap();
  const journal = createFriendsInteractiveJournal({ profileId, limits, requireCurrent,
    verifyEvent: ({ tx, evidence }) => {
      const proof = verified.get(evidence);
      return proof?.tx === tx ? proof.content : null;
    } });

  async function apply(tx, rawJob, { approval, accepted, authorDeviceId, nowMs, current }) {
    if (typeof current !== 'function' || current() !== true || !id(authorDeviceId) ||
        !Number.isSafeInteger(nowMs) || nowMs <= 0) throw invalid();
    const job = readOwnInteractiveAuthorJob(rawJob, profileId, authorDeviceId);
    const recipientApproval = readOwnTransferApproval(approval);
    const { scope, body, episodeId } = job;
    if (JSON.stringify(recipientApproval) !== JSON.stringify(readOwnTransferApproval(accepted?.job?.approval)) ||
        accepted.eventId !== body.event.id || recipientApproval.profileId !== profileId ||
        recipientApproval.peerDeviceId !== authorDeviceId ||
        job.approval.peerDeviceId !== recipientApproval.deviceId ||
        job.approval.category !== recipientApproval.category ||
        job.approval.rosterHead !== recipientApproval.rosterHead ||
        job.approval.relayId !== recipientApproval.relayId ||
        job.approval.generationId !== recipientApproval.generationId ||
        nowMs >= job.approval.expiresAtMs || nowMs >= recipientApproval.expiresAtMs ||
        accepted?.job?.role !== 'recipient' || accepted.job.peerId !== job.peerId ||
        accepted.job.episodeId !== episodeId || accepted.job.approval.category !== job.approval.category ||
        !operation(accepted.transferId) || nowMs >= job.expiresAtMs ||
        scope.profileId !== profileId || ![profileId, job.peerId].includes(scope.authorProfileId) ||
        scope.peerId !== job.peerId || body.event.actorProfileId !== profileId) throw invalid();
    const ownRoot = scope.authorProfileId === profileId;
    await tx.readInboxActivityHead({ profileId });
    const snapshot = await pairs.readPairFromTransaction(tx, profileId, job.peerId);
    const pair = snapshot?.pair;
    const allowed = await readFriendsClosureImportGuardFromTransaction(tx, { localProfileId: profileId });
    if (!pair || pair.blocked || acceptedFriendsEpisode(pair, profileId, job.peerId) !== episodeId ||
        !allowed({ peerProfileId: job.peerId, episodeId }) || current() !== true) throw invalid();
    if (await hasOwnInteractiveWriterFork(tx, scope)) return 'history-conflict';
    if (await tx.hasOwnInteractiveRootTombstone?.({ profileId, peerId: job.peerId,
      messageId: scope.rootMessageId })) return 'deleted';
    if (ownRoot && body.event.id === scope.rootEventId) {
      if (!body.definition || typeof body.definition.title !== 'string') throw invalid();
      const history = await tx.importOwnInteractiveRootHistory({ profileId, peerId: job.peerId,
        messageId: scope.rootMessageId, title: body.definition.title, sentAtMs: job.createdAtMs,
        requireCurrent: current });
      if (history === 'deleted') return 'deleted';
      if (history === 'conflict') return 'history-conflict';
    } else if (!await tx.hasConversationInteractiveHistory?.({ profileId, peerId: job.peerId,
      messageId: scope.rootMessageId, direction: ownRoot ? 'outgoing' : 'incoming' })) {
      // An incoming root must arrive through the original peer's Signal
      // channel. The sibling's attestation of an action is never proof of
      // what that peer originally authored.
      throw invalid();
    }
    if (!ownRoot) {
      if (body.event.id === scope.rootEventId || body.definition !== undefined ||
          !['poll.vote', 'checklist.mark'].includes(body.event.type)) throw invalid();
      const row = await tx.readConversationInteractiveItem({ profileId, peerId: job.peerId,
        messageId: scope.rootMessageId, direction: 'incoming', nowMs });
      const original = row && await readFriendsLocalInteractiveEventsFromTimeline(tx,
        { profileId, peerId: job.peerId, row: { ...row, direction: 'incoming' }, limits,
          requireCurrent: current, allowPeerRoot: true });
      if (!original || !sameScope(original.scope, scope) ||
          !original.events.some(event => event.id === scope.rootEventId &&
            event.actorProfileId === job.peerId &&
            event.type === (body.event.type === 'poll.vote' ? 'poll.create' : 'checklist.create'))) throw invalid();
    }
    await admitFriendsInteractiveDefinition(tx, scope, body, () => journal.read(tx, scope));
    const definitionDigest = await checkDMInteractiveObject({ tx, scope, event: body.event,
      resolveObject: query => resolveAdmittedFriendsInteractiveObject(query, resolveObject, journal.read),
      check: () => { if (current() !== true) throw invalid(); } });
    if (definitionDigest !== job.definitionDigest) throw invalid();
    const claimKey = `${objectKey(scope)}.${authorDeviceId}.${job.originAuthorization}`;
    const saved = await readRecord(tx, claims, claimKey);
    const prior = saved === null ? [] : saved.claims;
    if (saved !== null && (!exact(saved, ['version', 'claims']) || saved.version !== 1 ||
        !Array.isArray(prior) || prior.length < 1 || prior.length > maxClaims || prior.some((claim, index) =>
          !exact(claim, ['eventId', 'sequence', 'predecessor']) || !id(claim.eventId) ||
          !Number.isSafeInteger(claim.sequence) || claim.sequence < 1 ||
          (claim.sequence === 1 ? claim.predecessor !== null : !id(claim.predecessor)) ||
          index > 0 && prior[index - 1].sequence >= claim.sequence))) throw invalid();
    const claim = { eventId: body.event.id, sequence: body.writerSequence, predecessor: body.previousWriterEventId };
    const old = prior.find(item => item.sequence === claim.sequence);
    if (old && JSON.stringify(old) !== JSON.stringify(claim) ||
        prior.some(item => item.sequence === claim.sequence + 1 && item.predecessor !== claim.eventId) ||
        prior.some(item => item.eventId === claim.predecessor && item.sequence !== claim.sequence - 1)) {
      await writeRecord(tx, faults, objectKey(scope), { version: 1, fault: true });
      return 'history-conflict';
    }
    if (!old && prior.length >= maxClaims) throw invalid();
    const evidence = {};
    verified.set(evidence, { tx, content: { scope, event: body.event } });
    let result;
    try { result = await journal.append(tx, scope, evidence); }
    finally { verified.delete(evidence); }
    if (!['appended', 'replayed'].includes(result.status) || result.projection.status === 'capacity-incomplete') throw invalid();
    if (!old) await writeRecord(tx, claims, claimKey,
      { version: 1, claims: [...prior, claim].sort((a, b) => a.sequence - b.sequence) }, saved === null);
    if (body.event.id !== scope.rootEventId && result.status === 'appended') {
      await tx.markInteractiveHistoryChanged?.({ profileId, peerId: job.peerId,
        messageId: scope.rootMessageId, direction: ownRoot ? 'outgoing' : 'incoming' });
    }
    if (current() !== true) throw invalid();
    // Applied means durable authenticated admission. A causal predecessor may
    // still be pending in the journal; this is not a display-ready assertion.
    return result.status === 'replayed' ? 'duplicate' : 'applied';
  }

  return Object.freeze({ apply });
}

module.exports = { createOwnInteractiveAuthorImporter, hasOwnInteractiveWriterFork };
