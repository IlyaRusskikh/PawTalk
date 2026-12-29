'use strict';

const { setImmediate: yieldToEventLoop } = require('node:timers/promises');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { isValidDMFriendshipState } = require('../../../../shared/dm-friendship.mjs');

const version = 1;
const namespace = 'friends-pair';
const aliasNamespace = 'friends-contact-alias';
const identityConfirmationNamespace = 'friends-contact-verification';
const favoriteNamespace = 'friends-contact-favorite';
const favoriteRecord = Buffer.from([1]);
const hiddenNamespace = 'friends-contact-hidden';
const hiddenVersion = 1;
const hiddenHeadOffset = 1 + 8;
const hiddenRecordSize = hiddenHeadOffset + 8;
const draftNamespace = 'friends-conversation-draft';
const draftVersion = 1;
const draftHeaderSize = 1 + 8;
const maxDraftUnits = 4096;
const maxRecordBytes = 1024 * 1024;
const maxAliasCodePoints = 64;
const maxAliasInputUnits = 512;
const pairBatchSize = 12;
const badgeCountCap = 100;
const isID = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);

function normalizeContactAlias(value) {
  if (value === null) return null;
  if (typeof value !== 'string' || value.length > maxAliasInputUnits ||
      /[\p{Cc}\p{Cs}\p{Bidi_Control}\u2028\u2029]/u.test(value)) return undefined;
  const alias = value.trim().normalize('NFC');
  if (!alias || alias.length > maxAliasCodePoints * 2 || [...alias].length > maxAliasCodePoints) return undefined;
  return alias;
}

function normalizeFriendsDirectoryQuery(value) {
  if (typeof value !== 'string' || value.length > maxAliasInputUnits) return undefined;
  return normalizeContactAlias(value.toLowerCase()) ?? undefined;
}

function validDraftText(text) {
  return typeof text === 'string' && text.length <= maxDraftUnits && !/\p{Cs}/u.test(text);
}

function readStoredDraft(record) {
  if (!Buffer.isBuffer(record) || record.length <= draftHeaderSize ||
      record.length > draftHeaderSize + maxDraftUnits * 3 || record[0] !== draftVersion) return null;
  const friendSinceMs = Number(record.readBigUInt64BE(1));
  if (!Number.isSafeInteger(friendSinceMs) || friendSinceMs <= 0) return null;
  const body = record.subarray(draftHeaderSize);
  const text = body.toString('utf8');
  return validDraftText(text) && Buffer.from(text, 'utf8').equals(body) ? { friendSinceMs, text } : null;
}

function invalidPair() {
  return Object.assign(new Error('Invalid stored Friends pair'), { code: 'FRIENDS_PAIR_INVALID' });
}

function readAllowed(mayRead) {
  try { return mayRead() === true; } catch { return false; }
}

function validRank(rank) {
  return rank && typeof rank === 'object' && Reflect.ownKeys(rank).length === 3 &&
    typeof rank.favorite === 'boolean' && Number.isSafeInteger(rank.activity) && rank.activity >= 0 && isID(rank.peerId);
}

function compareRank(left, right) {
  if (left.favorite !== right.favorite) return left.favorite ? -1 : 1;
  if (left.activity !== right.activity) return right.activity - left.activity;
  return left.peerId < right.peerId ? -1 : left.peerId > right.peerId ? 1 : 0;
}

function encode(snapshot, local, peer) {
  const { peerRoot, peerTrust, pair } = snapshot ?? {};
  if (peerTrust !== 'tofu' || friendsProfileIdForRoot(peerRoot) !== peer ||
      !isValidDMFriendshipState(pair, local, peer)) throw invalidPair();
  const requests = pair.requests.map(({ requestId, requestDigest, senderProfileId, recipientProfileId,
    issuedAtMs, expiresAtMs, status, version, decisionFloor, recipientDeviceId,
    senderDeviceId, senderRosterHead }) => ({
    requestId, requestDigest, senderProfileId, recipientProfileId, issuedAtMs, expiresAtMs, status,
    ...(decisionFloor === 'decision-epoch-v2' && { version, decisionFloor,
      recipientDeviceId, senderDeviceId, senderRosterHead }),
  })).sort((left, right) => left.requestId < right.requestId ? -1 : 1);
  const record = { version, peerRoot, peerTrust, pair: {
    localProfileId: local, peerProfileId: peer, blocked: pair.blocked,
    closedThroughMs: pair.closedThroughMs, revision: pair.revision, changedAtMs: pair.changedAtMs,
    friendSinceMs: pair.friendSinceMs, requests,
  } };
  const bytes = Buffer.from(JSON.stringify(record), 'utf8');
  if (bytes.length > maxRecordBytes) throw invalidPair();
  return bytes;
}

function decode(bytes, local, peer) {
  if (!Buffer.isBuffer(bytes) || bytes.length === 0 || bytes.length > maxRecordBytes) throw invalidPair();
  let parsed;
  try {
    parsed = JSON.parse(bytes.toString('utf8'));
  } catch {
    throw invalidPair();
  }
  if (parsed?.version !== version || !bytes.equals(encode(parsed, local, peer))) throw invalidPair();
  const { peerRoot, peerTrust, pair } = parsed;
  for (const row of pair.requests) Object.freeze(row);
  Object.freeze(pair.requests);
  return Object.freeze({ peerRoot, peerTrust, pair: Object.freeze(pair) });
}

function requireNext(previous, next) {
  if (next.pair.revision !== (previous?.pair.revision ?? 0) + 1 ||
      (previous && (next.peerRoot !== previous.peerRoot || next.pair.changedAtMs < previous.pair.changedAtMs ||
        next.pair.closedThroughMs < previous.pair.closedThroughMs))) throw invalidPair();
  if (!previous) return;
  const requests = new Map(next.pair.requests.map(row => [row.requestId, row]));
  for (const row of previous.pair.requests) {
    const retained = requests.get(row.requestId);
    if (!retained || (retained.status !== row.status && row.status !== 'pending' &&
        !(row.status === 'accepted' && retained.status === 'closed')) || retained.requestDigest !== row.requestDigest || retained.issuedAtMs !== row.issuedAtMs ||
        retained.expiresAtMs !== row.expiresAtMs || retained.senderProfileId !== row.senderProfileId ||
        retained.recipientProfileId !== row.recipientProfileId) throw invalidPair();
  }
}

// This private store receives the same protected connection owner as the DM
// state. It preserves a first trusted root and the exact local pair revision.
class FriendsPairStore {
  #storage;
  #localProfileId;

  constructor({ storage, localProfileId }) {
    if (!isID(localProfileId) || typeof storage?.transaction !== 'function') throw invalidPair();
    this.#storage = storage;
    this.#localProfileId = localProfileId;
  }

  #key(local, peer) {
    if (local !== this.#localProfileId || !isID(peer) || local === peer) throw invalidPair();
    return local + '.' + peer;
  }

  async readPairFromTransaction(tx, local, peer) {
    const key = this.#key(local, peer);
    const record = await tx.getState(namespace, key);
    return record === null ? null : decode(record, local, peer);
  }

  async readPair(local, peer) {
    return this.#storage.transaction(tx => this.readPairFromTransaction(tx, local, peer));
  }

  async readAliasFromTransaction(tx, local, peer) {
    const record = await tx.getState(aliasNamespace, this.#key(local, peer));
    if (!Buffer.isBuffer(record) || record.length > maxAliasCodePoints * 4) return null;
    const alias = record.toString('utf8');
    if (normalizeContactAlias(alias) !== alias || !Buffer.from(alias, 'utf8').equals(record)) return null;
    return alias;
  }

  async writeAliasFromTransaction(tx, local, peer, alias) {
    const key = this.#key(local, peer);
    if (alias === undefined || normalizeContactAlias(alias) !== alias) throw new Error('Invalid Friends contact alias');
    if (alias === null) await tx.removeState(aliasNamespace, key);
    else await tx.putState(aliasNamespace, key, Buffer.from(alias, 'utf8'));
  }

  async readIdentityConfirmationFromTransaction(tx, local, peer) {
    const record = await tx.getState(identityConfirmationNamespace, this.#key(local, peer));
    return Buffer.isBuffer(record) && record.equals(Buffer.from(peer, 'hex'));
  }

  async writeIdentityConfirmationFromTransaction(tx, local, peer, fingerprint) {
    const key = this.#key(local, peer);
    if (fingerprint === null) await tx.removeState(identityConfirmationNamespace, key);
    else {
      if (fingerprint !== peer) throw invalidPair();
      await tx.putState(identityConfirmationNamespace, key, Buffer.from(fingerprint, 'hex'));
    }
  }

  async readFavoriteFromTransaction(tx, local, peer) {
    const record = await tx.getState(favoriteNamespace, this.#key(local, peer));
    return Buffer.isBuffer(record) && record.equals(favoriteRecord);
  }

  async writeFavoriteFromTransaction(tx, local, peer, favorite) {
    const key = this.#key(local, peer);
    if (typeof favorite !== 'boolean') throw new Error('Invalid Friends contact favorite');
    if (favorite) await tx.putState(favoriteNamespace, key, favoriteRecord);
    else await tx.removeState(favoriteNamespace, key);
  }

  async readHiddenFromTransaction(tx, local, peer, friendSinceMs) {
    const record = await tx.getState(hiddenNamespace, this.#key(local, peer));
    if (!Buffer.isBuffer(record) || record.length !== hiddenRecordSize || record[0] !== hiddenVersion ||
        record.readBigUInt64BE(1) !== BigInt(friendSinceMs)) return false;
    const hideHead = Number(record.readBigUInt64BE(hiddenHeadOffset));
    if (!Number.isSafeInteger(hideHead)) return false;
    const { head } = await tx.readIncomingUnread({ profileId: local, peerId: peer });
    return head <= hideHead;
  }

  async writeHiddenFromTransaction(tx, local, peer, friendSinceMs, hidden) {
    const key = this.#key(local, peer);
    if (typeof hidden !== 'boolean' || !Number.isSafeInteger(friendSinceMs) || friendSinceMs <= 0) {
      throw new Error('Invalid Friends hidden state');
    }
    if (!hidden) {
      await tx.removeState(hiddenNamespace, key);
      return;
    }
    const { head } = await tx.readIncomingUnread({ profileId: local, peerId: peer });
    const record = Buffer.alloc(hiddenRecordSize);
    record[0] = hiddenVersion;
    record.writeBigUInt64BE(BigInt(friendSinceMs), 1);
    record.writeBigUInt64BE(BigInt(head), hiddenHeadOffset);
    await tx.putState(hiddenNamespace, key, record);
  }

  async readDraftFromTransaction(tx, local, peer, friendSinceMs) {
    const saved = readStoredDraft(await tx.getState(draftNamespace, this.#key(local, peer)));
    return saved?.friendSinceMs === friendSinceMs ? saved.text : null;
  }

  async writeDraftFromTransaction(tx, local, peer, friendSinceMs, text, { onlyIfEmpty = false } = {}) {
    const key = this.#key(local, peer);
    if (!Number.isSafeInteger(friendSinceMs) || friendSinceMs <= 0 || !validDraftText(text)) {
      throw new Error('Invalid Friends conversation draft');
    }
    if (onlyIfEmpty) {
      const record = await tx.getState(draftNamespace, key);
      if (record !== null) {
        const saved = readStoredDraft(record);
        if (!saved || saved.friendSinceMs >= friendSinceMs) return false;
      }
    }
    if (text === '') {
      await tx.removeState(draftNamespace, key);
      return;
    }
    const body = Buffer.from(text, 'utf8');
    const record = Buffer.alloc(draftHeaderSize + body.length);
    record[0] = draftVersion;
    record.writeBigUInt64BE(BigInt(friendSinceMs), 1);
    body.copy(record, draftHeaderSize);
    await tx.putState(draftNamespace, key, record);
    return true;
  }

  async #readConfirmedRank(tx, peerId, nowMs, hiddenOnly, query) {
    const local = this.#localProfileId;
    const snapshot = await this.readPairFromTransaction(tx, local, peerId);
    if (!snapshot) throw invalidPair();
    const { pair } = snapshot;
    if (pair.blocked || pair.friendSinceMs === null || pair.changedAtMs > nowMs) return null;
    if (await this.readHiddenFromTransaction(tx, local, peerId, pair.friendSinceMs) !== hiddenOnly) return null;
    if (query && !peerId.includes(query)) {
      const alias = await this.readAliasFromTransaction(tx, local, peerId);
      if (!alias?.toLowerCase().normalize('NFC').includes(query)) return null;
    }
    const favorite = await this.readFavoriteFromTransaction(tx, local, peerId);
    const activity = await tx.readConversationActivity({ profileId: local, peerId });
    if (!Number.isSafeInteger(activity) || activity < 0) throw invalidPair();
    return { favorite, activity, peerId };
  }

  async #listConfirmed({ cursor, limit, nowMs, mayRead, hiddenOnly, query, projectPreview }) {
    const local = this.#localProfileId;
    const ranked = [];
    let before = '';
    while (readAllowed(mayRead)) {
      const next = await this.#storage.transaction(async tx => {
        if (!readAllowed(mayRead)) return null;
        const peers = await tx.listFriendsPairPeers(local, before, pairBatchSize + 1);
        for (const peerId of peers.slice(0, pairBatchSize)) {
          if (!readAllowed(mayRead)) return null;
          const rank = await this.#readConfirmedRank(tx, peerId, nowMs, hiddenOnly, query);
          if (!rank || (cursor && compareRank(rank, cursor) <= 0) ||
              (ranked.length > limit && compareRank(rank, ranked.at(-1)) >= 0)) continue;
          ranked.push(rank);
          ranked.sort(compareRank);
          if (ranked.length > limit + 1) ranked.pop();
        }
        return peers.length > pairBatchSize ? peers[pairBatchSize - 1] : '';
      });
      if (next === null || !readAllowed(mayRead)) return null;
      if (next === '') break;
      before = next;
      await yieldToEventLoop();
    }

    const selected = ranked.slice(0, limit);
    const rows = [];
    for (let offset = 0; offset < selected.length; offset += pairBatchSize) {
      if (!readAllowed(mayRead)) return null;
      await this.#storage.transaction(async tx => {
        for (const rank of selected.slice(offset, offset + pairBatchSize)) {
          if (!readAllowed(mayRead)) break;
          const { peerId } = rank;
          const current = await this.#readConfirmedRank(tx, peerId, nowMs, hiddenOnly, query);
          if (!current || compareRank(current, rank) !== 0) continue;
          const alias = await this.readAliasFromTransaction(tx, local, peerId);
          const { head, readThrough, unread = head - readThrough } = await tx.readIncomingUnread({ profileId: local, peerId });
          const row = { peerId };
          if (rank.favorite) row.favorite = true;
          if (hiddenOnly) row.hidden = true;
          if (alias !== null) row.alias = alias;
          if (unread > 0) row.unread = unread;
          if (projectPreview && typeof tx.readConversationPreview === 'function') {
            if (!readAllowed(mayRead)) break;
            const item = await tx.readConversationPreview({ profileId: local, peerId, nowMs, mayRead });
            if (!readAllowed(mayRead)) break;
            const preview = projectPreview(item);
            if (preview !== null) row.preview = preview;
          }
          rows.push(row);
        }
      });
      if (offset + pairBatchSize < selected.length) await yieldToEventLoop();
    }
    if (!readAllowed(mayRead)) return null;
    return { rows, nextCursor: ranked.length > limit ? ranked[limit - 1] : null };
  }

  async listDirectory({ kind, cursor = null, limit, nowMs, mayRead = () => true, hiddenOnly = false, includeRequestScope = false,
    query = null, projectPreview }) {
    const validCursor = cursor === null || (kind === 'friends' ? validRank(cursor) : isID(cursor));
    if ((kind !== 'friends' && kind !== 'requests' && kind !== 'blocked') || !validCursor ||
        !Number.isInteger(limit) || limit < 1 || limit > 40 || !Number.isSafeInteger(nowMs) || nowMs <= 0 ||
        (query !== null && normalizeFriendsDirectoryQuery(query) !== query) ||
        typeof hiddenOnly !== 'boolean' || (hiddenOnly && kind !== 'friends') ||
        typeof includeRequestScope !== 'boolean' || (includeRequestScope && kind !== 'requests')) {
      throw invalidPair();
    }
    if (kind === 'friends') return this.#listConfirmed({ cursor, limit, nowMs, mayRead, hiddenOnly, query, projectPreview });
    const local = this.#localProfileId;
    const rows = [];
    let after = cursor;
    do {
      const page = await this.#storage.transaction(async tx => {
        if (!readAllowed(mayRead)) return null;
        const peers = await tx.listFriendsPairPeers(local, after ?? '', limit + 1);
        for (const [index, peerId] of peers.slice(0, limit).entries()) {
          if (!readAllowed(mayRead)) return null;
          if (query && !peerId.includes(query)) continue;
          const snapshot = await this.readPairFromTransaction(tx, local, peerId);
          if (!snapshot) throw invalidPair();
          const { pair } = snapshot;
          if (pair.changedAtMs > nowMs) continue;
          if (kind === 'blocked') {
            if (pair.blocked) rows.push({ peerId });
            if (rows.length === limit) return { after: peers[index + 1] ? peerId : null };
            continue;
          }
          if (pair.blocked) continue;
          const request = pair.requests.find(row => row.status === 'pending' && row.expiresAtMs > nowMs);
          if (!request) continue;
          const direction = request.senderProfileId === local ? 'outgoing' : 'incoming';
          const row = { peerId, direction, expiresAtMs: request.expiresAtMs };
          if (includeRequestScope && direction === 'incoming') {
            row.requestScope = { requestId: request.requestId, requestDigest: request.requestDigest, pairRevision: pair.revision };
          }
          rows.push(row);
          if (rows.length === limit) return { after: peers[index + 1] ? peerId : null };
        }
        return { after: peers.length > limit ? peers[limit - 1] : null };
      });
      if (!page || !readAllowed(mayRead)) return null;
      after = page.after;
      if (query && after !== null && rows.length < limit) await yieldToEventLoop();
    } while (query && after !== null && rows.length < limit);
    return { rows, nextCursor: after };
  }

  async readBadgeSnapshot({ mayRead, now = Date.now }) {
    const allowed = () => readAllowed(mayRead);
    if (!allowed()) return null;
    const nowMs = now();
    if (!Number.isSafeInteger(nowMs) || nowMs <= 0) throw invalidPair();
    const local = this.#localProfileId;
    const totals = { unreadMessages: 0, incomingRequests: 0, expiresAtMs: null };
    const saturated = () => totals.unreadMessages === badgeCountCap && totals.incomingRequests === badgeCountCap;
    let before = '';
    for (;;) {
      const next = await this.#storage.transaction(async tx => {
        if (!allowed()) return null;
        const peers = await tx.listFriendsPairPeers(local, before, pairBatchSize + 1);
        for (const peerId of peers.slice(0, pairBatchSize)) {
          if (!allowed()) return null;
          const snapshot = await this.readPairFromTransaction(tx, local, peerId);
          if (!snapshot) throw invalidPair();
          const { pair } = snapshot;
          if (pair.blocked || pair.changedAtMs > nowMs) continue;
          if (pair.friendSinceMs !== null && totals.unreadMessages < badgeCountCap) {
            const { head, readThrough, unread = head - readThrough } = await tx.readIncomingUnread({
              profileId: local, peerId,
            });
            totals.unreadMessages += Math.min(badgeCountCap - totals.unreadMessages, unread);
          } else if (pair.friendSinceMs === null && totals.incomingRequests < badgeCountCap) {
            const request = pair.requests.find(row => row.status === 'pending' && row.recipientProfileId === local &&
              row.expiresAtMs > nowMs);
            if (request) {
              totals.incomingRequests++;
              totals.expiresAtMs = Math.min(totals.expiresAtMs ?? request.expiresAtMs, request.expiresAtMs);
            }
          }
          if (saturated()) break;
        }
        return peers.length > pairBatchSize ? peers[pairBatchSize - 1] : '';
      });
      if (next === null || !allowed()) return null;
      if (next === '' || saturated()) return totals;
      await yieldToEventLoop();
      if (!allowed()) return null;
      before = next;
    }
  }

  async compareAndSetPairFromTransaction(tx, local, peer, previous, next) {
    const key = this.#key(local, peer);
    const expected = previous === null ? null : encode(previous, local, peer);
    const proposed = encode(next, local, peer);
    const current = await tx.getState(namespace, key);
    const snapshot = current === null ? null : decode(current, local, peer);
    if (current === null ? expected !== null : expected === null || !current.equals(expected)) return false;
    requireNext(snapshot, decode(proposed, local, peer));
    if (current === null) await tx.insertState(namespace, key, proposed);
    else await tx.putState(namespace, key, proposed);
    return true;
  }

  async compareAndSetPair(local, peer, previous, next) {
    return this.#storage.transaction(tx => this.compareAndSetPairFromTransaction(tx, local, peer, previous, next));
  }
}

module.exports = { FriendsPairStore, normalizeContactAlias, normalizeFriendsDirectoryQuery, validDraftText };
