'use strict';

const { setImmediate: yieldToEventLoop } = require('node:timers/promises');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { isValidDMFriendshipState } = require('../../../../shared/dm-friendship.mjs');

const version = 1;
const namespace = 'friends-pair';
const aliasNamespace = 'friends-contact-alias';
const maxRecordBytes = 1024 * 1024;
const maxAliasCodePoints = 64;
const maxAliasInputUnits = 512;
const badgeBatchSize = 12;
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

function invalidPair() {
  return Object.assign(new Error('Invalid stored Friends pair'), { code: 'FRIENDS_PAIR_INVALID' });
}

function encode(snapshot, local, peer) {
  const { peerRoot, peerTrust, pair } = snapshot ?? {};
  if (peerTrust !== 'tofu' || friendsProfileIdForRoot(peerRoot) !== peer ||
      !isValidDMFriendshipState(pair, local, peer)) throw invalidPair();
  const requests = pair.requests.map(({ requestId, requestDigest, senderProfileId, recipientProfileId,
    issuedAtMs, expiresAtMs, status }) => ({
    requestId, requestDigest, senderProfileId, recipientProfileId, issuedAtMs, expiresAtMs, status,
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

  async listDirectory({ kind, cursor = null, limit, nowMs }) {
    const local = this.#localProfileId;
    if ((kind !== 'friends' && kind !== 'requests') || (cursor !== null && !isID(cursor)) ||
        !Number.isInteger(limit) || limit < 1 || limit > 40 || !Number.isSafeInteger(nowMs) || nowMs <= 0) {
      throw invalidPair();
    }
    return this.#storage.transaction(async tx => {
      const peers = await tx.listFriendsPairPeers(local, cursor ?? '', limit + 1);
      const rows = [];
      for (const peerId of peers.slice(0, limit)) {
        const snapshot = await this.readPairFromTransaction(tx, local, peerId);
        if (!snapshot) throw invalidPair();
        const { pair } = snapshot;
        if (pair.blocked || pair.changedAtMs > nowMs) continue;
        if (kind === 'friends') {
          if (pair.friendSinceMs !== null) {
            const alias = await this.readAliasFromTransaction(tx, local, peerId);
            const { head, readThrough } = await tx.readIncomingUnread({ profileId: local, peerId });
            const row = { peerId };
            if (alias !== null) row.alias = alias;
            if (head > readThrough) row.unread = head - readThrough;
            rows.push(row);
          }
          continue;
        }
        const request = pair.requests.find(row => row.status === 'pending' && row.expiresAtMs > nowMs);
        if (request) rows.push({ peerId, direction: request.senderProfileId === local ? 'outgoing' : 'incoming',
          expiresAtMs: request.expiresAtMs });
      }
      return { rows, nextCursor: peers.length > limit ? peers[limit - 1] : null };
    });
  }

  async readBadgeSnapshot({ mayRead, now = Date.now }) {
    const allowed = () => {
      try { return mayRead() === true; } catch { return false; }
    };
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
        const peers = await tx.listFriendsPairPeers(local, before, badgeBatchSize + 1);
        for (const peerId of peers.slice(0, badgeBatchSize)) {
          if (!allowed()) return null;
          const snapshot = await this.readPairFromTransaction(tx, local, peerId);
          if (!snapshot) throw invalidPair();
          const { pair } = snapshot;
          if (pair.blocked || pair.changedAtMs > nowMs) continue;
          if (pair.friendSinceMs !== null && totals.unreadMessages < badgeCountCap) {
            const { head, readThrough } = await tx.readIncomingUnread({ profileId: local, peerId });
            totals.unreadMessages += Math.min(badgeCountCap - totals.unreadMessages, head - readThrough);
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
        return peers.length > badgeBatchSize ? peers[badgeBatchSize - 1] : '';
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

module.exports = { FriendsPairStore, normalizeContactAlias };
