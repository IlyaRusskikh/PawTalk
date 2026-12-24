'use strict';

const { readFirstContactResolutionStateFromTransaction, readCrossedResolution } = require('./friends-first-contact-resolution-inbox.cjs');
const { findFirstContactReturnFromTransaction } = require('./friends-first-contact-return.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');

const peersPerPage = 8;
const requestRowsPerPage = 64;
const protectedReadsPerPage = 12;
const itemsPerPage = 8;
const isId = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;

class ResolutionScanStale extends Error {}

function checkCursor(cursor, profileId, localDeviceId) {
  return cursor === null || (cursor && typeof cursor === 'object' && Reflect.ownKeys(cursor).length === 4 &&
    cursor.profileId === profileId && cursor.localDeviceId === localDeviceId && isId(cursor.peerProfileId) &&
    cursor.peerProfileId !== profileId && (cursor.afterRequestId === null || cursor.afterRequestId === '' || isId(cursor.afterRequestId)));
}

// Requests in a protected pair are sorted by request ID. A resumed page skips
// the earlier requests without reading an unbounded prefix of that array.
function indexAfter(requests, requestId) {
  let low = 0;
  let high = requests.length;
  while (low < high) {
    const middle = low + Math.floor((high - low) / 2);
    if (requests[middle].requestId > requestId) high = middle;
    else low = middle + 1;
  }
  return low;
}

async function listIncomingFriendResolutions({ store, profileId, localDeviceId, signal, requireCurrent, cursor = null,
  now = Date.now, diagnose }) {
  if (!isId(profileId) || !isId(localDeviceId) || !checkCursor(cursor, profileId, localDeviceId) ||
      typeof requireCurrent !== 'function' || typeof now !== 'function') throw new TypeError('Invalid incoming Friends resolution scope');
  const pairs = new FriendsPairStore({ storage: store, localProfileId: profileId });
  const reasons = new Set();
  const note = reason => { if (diagnose) reasons.add(reason); };
  let lastTime = 0;
  function requireLive() {
    if (signal?.aborted || requireCurrent() !== true) throw new ResolutionScanStale();
    const at = now();
    if (!isTime(at) || at < lastTime) throw new ResolutionScanStale();
    lastTime = at;
    return at;
  }
  const position = (peerProfileId, afterRequestId) => Object.freeze({ profileId, localDeviceId, peerProfileId, afterRequestId });
  try {
    requireLive();
    const result = await store.transaction(async tx => {
      requireLive();
      const before = cursor?.peerProfileId ?? '';
      const prior = await tx.listFriendsPairPeers(profileId, before, peersPerPage + 1);
      const peers = cursor && cursor.afterRequestId !== null ? [before, ...prior] : prior;
      const items = [];
      let rows = 0;
      let reads = 0;
      for (const peerProfileId of peers.slice(0, peersPerPage)) {
        requireLive();
        const snapshot = await pairs.readPairFromTransaction(tx, profileId, peerProfileId);
        if (!snapshot || snapshot.pair.blocked) { note('blocked-or-missing'); continue; }
        let afterRequestId = cursor?.peerProfileId === peerProfileId ? cursor.afterRequestId ?? '' : '';
        const { requests } = snapshot.pair;
        for (let index = indexAfter(requests, afterRequestId); index < requests.length; index++) {
          if (rows >= requestRowsPerPage || reads >= protectedReadsPerPage || items.length >= itemsPerPage) {
            return { items, nextCursor: position(peerProfileId, afterRequestId) };
          }
          const request = requests[index];
          afterRequestId = request.requestId;
          rows++;
          const at = requireLive();
          if (request.senderProfileId !== profileId || request.recipientProfileId !== peerProfileId || request.expiresAtMs <= at ||
              !['pending', 'accepted', 'declined'].includes(request.status)) { note('request-ineligible'); continue; }
          reads++;
          const scope = { localProfileId: profileId, localDeviceId, peerProfileId, requestId: request.requestId };
          const locator = await findFirstContactReturnFromTransaction(tx, { ...scope, direction: 'outgoing' }, at);
          if (!locator) { note('locator-missing'); continue; }
          if (locator.requestDigest !== request.requestDigest || locator.peerRoot !== snapshot.peerRoot) {
            note('locator-mismatch'); continue;
          }
          const receipt = await readFirstContactResolutionStateFromTransaction(tx, { ...scope, peerDeviceId: locator.peerDeviceId,
            envelopeId: request.requestId, ...(locator.temporaryRoom ? { temporaryRoom: locator.temporaryRoom } : { route: locator.route }),
            nowMs: requireLive() });
          if (receipt?.acknowledged) { note('already-acknowledged'); continue; }
          const needsCrossedAuthority = !locator.temporaryRoom && (receipt?.episodeId !== undefined || (!receipt && request.status === 'accepted'));
          const crossing = needsCrossedAuthority && await readCrossedResolution(tx, { pair: snapshot.pair, locator, nowMs: requireLive(),
            episodeId: receipt?.episodeId, selectionRevision: receipt?.selectionRevision });
          if ((needsCrossedAuthority && !crossing) || (!receipt && request.status !== 'pending' && !crossing)) {
            note('crossing-missing'); continue;
          }
          const expiresAtMs = Math.min(request.expiresAtMs, locator.expiresAtMs, receipt?.expiresAtMs ?? Infinity,
            crossing?.expiresAtMs ?? Infinity);
          if (expiresAtMs > requireLive()) items.push({ peerProfileId, requestId: request.requestId, expiresAtMs, pendingAck: !!receipt });
          else note('scope-expired');
        }
      }
      return { items, nextCursor: peers.length > peersPerPage ? position(peers[peersPerPage - 1], null) : null };
    });
    const finalAt = requireLive();
    if (!result.items.length && !reasons.size) note('no-eligible-requests');
    for (const reason of reasons) try { diagnose?.('scan', reason); } catch {}
    return { items: result.items.filter(item => item.expiresAtMs > finalAt), nextCursor: result.nextCursor };
  } catch (error) {
    if (error instanceof ResolutionScanStale || error?.status === 'locked' || signal?.aborted) return { items: [], nextCursor: null };
    throw error;
  }
}

module.exports = { listIncomingFriendResolutions };
