'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { validScope, verifyCommonCommunityHostProof } =
  require('./friends-common-community-host-proof.cjs');
const { sharedCommunityConsentFrame, validSharedCommunityConsentAction } =
  require('./friends-common-community-action.cjs');
const { readPreparedLocalSharedCommunityAction, recordAcceptedLocalSharedCommunityAction } =
  require('./friends-common-community-local-action.cjs');
const { replaceExpiredPreparedLocalSharedCommunityAction } =
  require('./friends-common-community-local-action.cjs');

const purpose = 'shared-community-card-v1';
const queryFields = ['version', 'serverId', 'cutoverDigest', 'relayId', 'generationId',
  'ownerFriendsProfileId', 'peerFriendsProfileId', 'communityProfileId', 'purpose',
  'friendsDeviceId', 'friendsRosterHead', 'nonce', 'expiresAtMs'];
const exact = (value, fields) => value !== null && typeof value === 'object' && !Array.isArray(value) &&
  Object.keys(value).sort().join(',') === [...fields].sort().join(',');
const hex64 = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const digest = bytes => createHash('sha256').update(bytes).digest('hex');

function validQuery(query, scope, nowMs) {
  return validScope(scope) && exact(query, queryFields) && query.version === 1 &&
    query.purpose === purpose &&
    ['serverId', 'cutoverDigest', 'relayId', 'generationId'].every(key => query[key] === scope[key]) &&
    ['ownerFriendsProfileId', 'peerFriendsProfileId', 'communityProfileId',
      'friendsDeviceId', 'friendsRosterHead', 'nonce'].every(key => hex64(query[key])) &&
    query.ownerFriendsProfileId !== query.peerFriendsProfileId &&
    Number.isSafeInteger(nowMs) && nowMs > 0 &&
    Number.isSafeInteger(query.expiresAtMs) && query.expiresAtMs > nowMs &&
    query.expiresAtMs <= nowMs + 5000;
}

function createSharedCommunityReadQuery({ scope, ownerFriendsProfileId, peerFriendsProfileId,
  communityProfileId, friendsDeviceId, friendsRosterHead, clock = Date.now }) {
  const nowMs = clock();
  if (!Number.isSafeInteger(nowMs) || nowMs < 1) throw new Error('Invalid Community read time');
  const query = { version: 1, serverId: scope?.serverId, cutoverDigest: scope?.cutoverDigest,
    relayId: scope?.relayId, generationId: scope?.generationId,
    ownerFriendsProfileId, peerFriendsProfileId, communityProfileId, purpose,
    friendsDeviceId, friendsRosterHead, nonce: randomBytes(32).toString('hex'),
    expiresAtMs: nowMs + 5000 };
  if (!validQuery(query, scope, nowMs)) throw new Error('Invalid Community read scope');
  return Object.freeze(query);
}

function sharedCommunityReadQueryDigest(query) {
  if (!exact(query, queryFields) || query.version !== 1 || query.purpose !== purpose ||
      !/^[a-f0-9]{32}$/.test(query.serverId) ||
      ['cutoverDigest', 'relayId', 'generationId', 'ownerFriendsProfileId',
        'peerFriendsProfileId', 'communityProfileId', 'friendsDeviceId',
        'friendsRosterHead', 'nonce'].some(key => !hex64(query[key])) ||
      !Number.isSafeInteger(query.expiresAtMs) || query.expiresAtMs < 1) return null;
  return digest(signatureFrame('pawtalk-shared-community-consent-read-v1',
    '1', query.serverId, query.cutoverDigest, query.relayId, query.generationId,
    query.ownerFriendsProfileId, query.peerFriendsProfileId, query.communityProfileId,
    query.purpose, query.friendsDeviceId, query.friendsRosterHead,
    query.nonce, String(query.expiresAtMs)));
}

function sharedCommunityActionDigest(action) {
  const frame = sharedCommunityConsentFrame(action);
  if (!frame || !validSharedCommunityConsentAction(action)) return null;
  const fields = [Buffer.from('pawtalk-shared-community-consent-action-v1'),
    Buffer.from(frame), Buffer.from(action.friendsSignature), Buffer.from(action.communitySignature)];
  const encoded = fields.map(bytes => {
    const length = Buffer.alloc(4);
    length.writeUInt32BE(bytes.length);
    return Buffer.concat([length, bytes]);
  });
  return digest(Buffer.concat(encoded));
}

// The Host signature commits to the complete row result, including absence.
// A Relay response without that fresh signature is never usable for recovery.
function verifySharedCommunityReadReply({ query, reply, expectedScope, pinnedHostKey,
  clock = Date.now }) {
  const nowMs = clock();
  if (!validQuery(query, expectedScope, nowMs) ||
      !exact(reply, reply?.found ?
        ['found', 'revision', 'state', 'actionDigest', 'authorityHead', 'hostAttestation'] :
        ['found', 'authorityHead', 'hostAttestation']) || typeof reply.found !== 'boolean') return null;
  const queryDigest = sharedCommunityReadQueryDigest(query);
  if (!queryDigest) return null;
  if (reply.found && (!Number.isSafeInteger(reply.revision) || reply.revision < 1 ||
      !['active', 'revoked'].includes(reply.state) || !hex64(reply.actionDigest))) return null;
  const resultDigest = digest(signatureFrame('pawtalk-shared-community-consent-read-result-v1',
    queryDigest, reply.found ? 'present' : 'absent',
    reply.found ? String(reply.revision) : '0',
    reply.found ? reply.state : '-', reply.found ? reply.actionDigest : '-'));
  if (!reply.authorityHead || !reply.hostAttestation ||
      !exact(reply.authorityHead, ['sequence', 'operationId', 'authorityDigest']) ||
      !['sequence', 'operationId', 'authorityDigest'].every(key =>
        reply.authorityHead[key] === reply.hostAttestation.head?.[key]) ||
      !verifyCommonCommunityHostProof({ artifact: reply.hostAttestation,
        pinnedPublicKey: pinnedHostKey, expectedScope,
        expectedRequestDigest: resultDigest, expectedProofNonce: query.nonce,
        proofExpiresAtMs: query.expiresAtMs, nowMs })) return null;
  return Object.freeze(reply.found ? { status: reply.state, revision: reply.revision,
    actionDigest: reply.actionDigest, authorityHead: reply.authorityHead } :
    { status: 'absent', authorityHead: reply.authorityHead });
}

// A verified absence or different row is a closed state, never permission to
// manufacture a new revision. Only the exact protected pending bytes can be
// finalized after an ambiguous write response.
async function reconcileSharedCommunityConsent({ storage, mailbox, consent, scope,
  localDeviceId, peerProfileId, localProfileId, localRosterHead, pinnedHostKey,
  currentEpisode, withCurrent, requireCurrent, renewAction, signal, clock = Date.now }) {
  try {
    if (typeof storage?.transaction !== 'function' ||
        typeof mailbox?.readSharedCommunityConsent !== 'function' ||
        typeof currentEpisode !== 'function' || typeof withCurrent !== 'function' ||
        typeof requireCurrent !== 'function' || requireCurrent() !== true || signal?.aborted ||
        consent.localProfileId !== localProfileId || consent.peerProfileId !== peerProfileId) return { status: 'unavailable' };
    const query = createSharedCommunityReadQuery({ scope,
      ownerFriendsProfileId: localProfileId, peerFriendsProfileId: peerProfileId,
      communityProfileId: consent.communityProfileId, friendsDeviceId: localDeviceId,
      friendsRosterHead: localRosterHead, clock });
    const actionScope = { consent, relayId: scope.relayId,
      generationId: scope.generationId, friendsDeviceId: localDeviceId, currentEpisode };
    const pending = await withCurrent(() => storage.transaction(tx =>
      readPreparedLocalSharedCommunityAction(tx, actionScope)));
    if (!pending || !requireCurrent()) return { status: 'unavailable' };
    const reply = await mailbox.readSharedCommunityConsent(query, { signal,
      withSend: start => withCurrent(() => storage.transaction(async tx => {
        const again = await readPreparedLocalSharedCommunityAction(tx, actionScope);
        if (!again || JSON.stringify(again) !== JSON.stringify(pending) ||
            !requireCurrent() || clock() >= query.expiresAtMs) throw new Error('Community read changed');
        start();
      })) });
    const verified = verifySharedCommunityReadReply({ query, reply, expectedScope: scope,
      pinnedHostKey, clock });
    if (!verified || !requireCurrent() || signal?.aborted) return { status: 'unavailable' };
    if (clock() >= pending.action.expiresAtMs && typeof renewAction === 'function' &&
        ((pending.action.state === 'active' &&
          ((pending.action.revision === 1 && verified.status === 'absent') ||
           (verified.status === 'active' &&
            verified.revision + 1 === pending.action.revision))) ||
         (pending.action.state === 'revoked' && verified.status === 'active' &&
          verified.revision + 1 === pending.action.revision))) {
      const freshAction = await renewAction(pending.action);
      await withCurrent(() => storage.transaction(async tx => {
        const still = verifySharedCommunityReadReply({ query, reply,
          expectedScope: scope, pinnedHostKey, clock });
        if (!still || JSON.stringify(still) !== JSON.stringify(verified) ||
            !requireCurrent() || signal?.aborted) throw new Error('Community read expired');
        await replaceExpiredPreparedLocalSharedCommunityAction(tx, { consent,
          previousAction: pending.action, action: freshAction,
          episodeId: pending.episodeId, currentEpisode, hostResult: verified, nowMs: clock() });
      }));
      return { status: 'renewed', action: freshAction };
    }
    if (verified.status === 'absent') return { status: 'absent' };
    if (verified.revision !== pending.action.revision ||
        verified.status !== pending.action.state ||
        verified.actionDigest !== sharedCommunityActionDigest(pending.action)) return { status: 'diverged' };
    await withCurrent(() => storage.transaction(async tx => {
      const again = await readPreparedLocalSharedCommunityAction(tx, actionScope);
      if (!again || JSON.stringify(again) !== JSON.stringify(pending) ||
          !requireCurrent() || signal?.aborted) throw new Error('Community read changed');
      await recordAcceptedLocalSharedCommunityAction(tx, { consent,
        action: pending.action, episodeId: pending.episodeId,
        relayRevision: verified.revision, currentEpisode });
    }));
    return { status: verified.status === 'revoked' ? 'revoked' : 'active' };
  } catch { return { status: 'unavailable' }; }
}

module.exports = { createSharedCommunityReadQuery, sharedCommunityReadQueryDigest,
  sharedCommunityActionDigest, verifySharedCommunityReadReply,
  reconcileSharedCommunityConsent };
