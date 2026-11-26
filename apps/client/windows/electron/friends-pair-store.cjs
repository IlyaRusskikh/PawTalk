'use strict';

const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { isValidDMFriendshipState } = require('../../../../shared/dm-friendship.mjs');

const version = 1;
const namespace = 'friends-pair';
const maxRecordBytes = 1024 * 1024;
const isID = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);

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
          if (pair.friendSinceMs !== null) rows.push({ peerId });
          continue;
        }
        const request = pair.requests.find(row => row.status === 'pending' && row.expiresAtMs > nowMs);
        if (request) rows.push({ peerId, direction: request.senderProfileId === local ? 'outgoing' : 'incoming',
          expiresAtMs: request.expiresAtMs });
      }
      return { rows, nextCursor: peers.length > limit ? peers[limit - 1] : null };
    });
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

module.exports = { FriendsPairStore };
