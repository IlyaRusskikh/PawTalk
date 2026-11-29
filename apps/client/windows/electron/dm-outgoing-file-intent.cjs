'use strict';

const { randomBytes } = require('node:crypto');
const { constants } = require('node:fs');
const fs = require('node:fs/promises');
const path = require('node:path');
const { maxFileBytes } = require('./friends-file-crypto.cjs');
const { persistFriendsSealedFile } = require('./friends-sealed-file-store.cjs');
const { projectFileManifest } = require('./dm-history-attachment.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');

const namespace = 'dm-outgoing-file-intent';
const maxIntents = 128;
const maxIntentBytes = 8192;
const maxAttempts = 10;
const isId = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const newId = () => randomBytes(32).toString('hex');
const unavailable = () => Object.assign(new Error('Friends file queue unavailable'), { code: 'DM_FILE_QUEUE_UNAVAILABLE' });

function normalizeAttempt({ deviceId, recipientAuthorization, relayId, generationId, expiresAtMs, envelopeId } = {}) {
  if (![deviceId, recipientAuthorization, relayId, generationId, envelopeId].every(isId) || !positive(expiresAtMs)) throw unavailable();
  return { deviceId, recipientAuthorization, relayId, generationId, expiresAtMs, envelopeId };
}

async function readIntent(tx, profileId, fileId) {
  const raw = await tx.getState(namespace, `${profileId}.${fileId}`);
  if (raw === null) return null;
  if (raw.length > maxIntentBytes) throw unavailable();
  const input = JSON.parse(raw.toString('utf8'));
  const { deviceId, originAuthorization, peerId, pairRevision, messageId, sentAtMs, attempts } = input ?? {};
  if (![deviceId, originAuthorization, peerId, messageId].every(isId) || peerId === profileId ||
      !positive(pairRevision) || !positive(sentAtMs) || !Array.isArray(attempts) || attempts.length > maxAttempts) throw unavailable();
  const intent = { deviceId, originAuthorization, peerId, pairRevision, messageId, sentAtMs, attempts: attempts.map(normalizeAttempt) };
  if (new Set(intent.attempts.map(item => item.envelopeId)).size !== attempts.length ||
      !raw.equals(Buffer.from(JSON.stringify(intent)))) throw unavailable();
  return intent;
}

async function readIndex(tx, profileId) {
  const bytes = await tx.getState(namespace, profileId);
  if (bytes === null) return [];
  if (bytes.length > maxIntents * 67 + 2) throw unavailable();
  const entries = JSON.parse(bytes.toString('utf8'));
  if (!Array.isArray(entries) || entries.length > maxIntents || entries.some((id, index) => !isId(id) ||
      (index > 0 && id <= entries[index - 1])) || !bytes.equals(Buffer.from(JSON.stringify(entries)))) throw unavailable();
  return entries;
}

async function readFileIntentPairState(tx, storage, profileId, peerId, revision, at) {
  const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
  const { pair } = await pairs.readPairFromTransaction(tx, profileId, peerId) ?? {};
  if (!pair || !positive(at) || pair.changedAtMs > at) return 'unavailable';
  return pair.friendSinceMs !== null && !pair.blocked && pair.revision === revision ? 'current' : 'changed';
}

async function isCurrentPair(tx, storage, profileId, peerId, revision, at) {
  return await readFileIntentPairState(tx, storage, profileId, peerId, revision, at) === 'current';
}

// A path originates only in the native app file picker. Open that exact
// regular file, check its identity and make all subsequent reads by handle.
async function queueFriendsFileIntent({ storage, directory, sourcePath, profileId, peerId, deviceId, originAuthorization,
  expectedPairRevision, requireCurrent, signal, now = Date.now }) {
  if (![profileId, peerId, deviceId, originAuthorization].every(isId) || profileId === peerId ||
      !positive(expectedPairRevision) || !path.isAbsolute(directory) || !path.isAbsolute(sourcePath) ||
      typeof requireCurrent !== 'function' || typeof now !== 'function') throw unavailable();
  let observedAt = 0;
  function check() {
    signal?.throwIfAborted();
    const at = now();
    if (!positive(at) || at < observedAt || requireCurrent() !== true) throw unavailable();
    observedAt = at;
    return at;
  }

  const sentAtMs = check();
  const intentIsCurrent = tx => isCurrentPair(tx, storage, profileId, peerId, expectedPairRevision, check());
  async function getFittingIndex(tx) {
    if (!await intentIsCurrent(tx)) throw unavailable();
    const index = await readIndex(tx, profileId);
    if (index.length < maxIntents) return index;
    const live = [];
    for (const fileId of index) {
      const queued = await readIntent(tx, profileId, fileId);
      if (!queued) throw unavailable();
      if (await tx.isOutgoingFileHistoryDeleted({ profileId, peerId: queued.peerId, messageId: queued.messageId })) {
        await tx.removeState(namespace, `${profileId}.${fileId}`);
      } else live.push(fileId);
    }
    if (live.length === maxIntents) throw unavailable();
    await tx.putState(namespace, profileId, Buffer.from(JSON.stringify(live)));
    return live;
  }
  await storage.transaction(getFittingIndex);
  check();
  const named = await fs.lstat(sourcePath, { bigint: true });
  if (!named.isFile() || named.size > BigInt(maxFileBytes)) throw unavailable();
  const source = await fs.open(sourcePath, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    const selected = await source.stat({ bigint: true });
    if (!selected.isFile() || selected.dev !== named.dev || selected.ino !== named.ino ||
        selected.size !== named.size || selected.mtimeNs !== named.mtimeNs || selected.ctimeNs !== named.ctimeNs) throw unavailable();
    check();
    // The trusted storage opener owns this profile directory and its ancestors.
    await fs.mkdir(directory, { mode: 0o700 }).catch(error => { if (error.code !== 'EEXIST') throw error; });
    const fileId = newId();
    const messageId = newId();
    await persistFriendsSealedFile({ directory, storage, ownerProfileId: profileId, source, requireCurrent: () => !!check(), signal,
      context: { fileId, messageId, originProfileId: profileId, originDeviceId: deviceId, originAuthorization,
        peerProfileId: peerId, plaintextBytes: Number(selected.size), kind: 'file', mediaType: 'application/octet-stream',
        originalName: path.basename(sourcePath) },
      async commit(tx, manifest) {
        const index = await getFittingIndex(tx);
        const current = await source.stat({ bigint: true });
        if (current.size !== selected.size || current.mtimeNs !== selected.mtimeNs || current.ctimeNs !== selected.ctimeNs) throw unavailable();
        const intent = { deviceId, originAuthorization, peerId, pairRevision: expectedPairRevision, messageId, sentAtMs, attempts: [] };
        await tx.insertState(namespace, `${profileId}.${fileId}`, Buffer.from(JSON.stringify(intent)));
        await tx.putState(namespace, profileId, Buffer.from(JSON.stringify([...index, fileId].sort())));
        await tx.saveOutgoingFileHistory({ profileId, peerId, messageId, sentAtMs, metadata: projectFileManifest(manifest) });
      },
    });
    return { status: 'queued', messageId };
  } finally {
    await source.close();
  }
}

async function listFriendsFileIntents({ storage, profileId, deviceId, cursor = null, limit = 10 }) {
  if (![profileId, deviceId].every(isId) || (cursor !== null && !isId(cursor)) || !positive(limit) || limit > maxIntents) throw unavailable();
  return storage.transaction(async tx => {
    const entries = (await readIndex(tx, profileId)).filter(fileId => cursor === null || fileId > cursor);
    const page = entries.slice(0, limit);
    const items = [];
    for (const fileId of page) {
      const intent = await readIntent(tx, profileId, fileId);
      if (!intent) throw unavailable();
      if (intent.deviceId === deviceId) items.push({ fileId, ...intent });
    }
    return { items, nextCursor: entries.length > limit ? page.at(-1) : null };
  });
}

async function reserveFriendsFileAttempt({ storage, profileId, deviceId, fileId, target, now, requireCurrent }) {
  if (![profileId, deviceId, fileId].every(isId)) throw unavailable();
  if (requireCurrent() !== true) return null;
  const selected = normalizeAttempt({ ...target, envelopeId: newId() });
  return storage.transaction(async tx => {
    const intent = await readIntent(tx, profileId, fileId);
    const at = now();
    if (!positive(at) || !intent || intent.deviceId !== deviceId ||
        !await isCurrentPair(tx, storage, profileId, intent.peerId, intent.pairRevision, at) ||
        await tx.isOutgoingFileHistoryDeleted({ profileId, peerId: intent.peerId, messageId: intent.messageId }) ||
        requireCurrent() !== true) return null;
    const sameDevice = intent.attempts.filter(item => item.deviceId === selected.deviceId);
    for (const attempt of sameDevice) {
      const address = { senderProfileId: profileId, senderDeviceId: deviceId, recipientProfileId: intent.peerId,
        recipientDeviceId: attempt.deviceId, envelopeId: attempt.envelopeId };
      if ((await tx.getOutgoing(address))?.receiptDigest) return { address, attempt, delivered: true };
    }
    if (sameDevice.length && sameDevice.every(item => at >= item.expiresAtMs)) return { expired: true };
    const previous = sameDevice.find(item => item.relayId === selected.relayId && item.generationId === selected.generationId &&
      item.recipientAuthorization === selected.recipientAuthorization);
    const attempt = previous ?? selected;
    if (attempt.expiresAtMs <= at || (!previous && intent.attempts.length === maxAttempts)) return null;
    if (!previous) {
      intent.attempts.push(attempt);
      await tx.putState(namespace, `${profileId}.${fileId}`, Buffer.from(JSON.stringify(intent)));
    }
    if (requireCurrent() !== true) throw unavailable();
    return { address: { senderProfileId: profileId, senderDeviceId: deviceId, recipientProfileId: intent.peerId,
      recipientDeviceId: attempt.deviceId, envelopeId: attempt.envelopeId }, attempt, delivered: false };
  });
}

// Retiring a pending intent leaves both the immutable history entry and the
// addressed transport records intact. Encrypted media reclamation is separate.
async function retireFriendsFileIntent(storage, profileId, fileId, check) {
  return storage.transaction(async tx => {
    await check(tx);
    const index = await readIndex(tx, profileId);
    if (!index.includes(fileId)) return;
    await tx.putState(namespace, profileId, Buffer.from(JSON.stringify(index.filter(id => id !== fileId))));
    await tx.removeState(namespace, `${profileId}.${fileId}`);
  });
}

module.exports = { queueFriendsFileIntent, listFriendsFileIntents, reserveFriendsFileAttempt, retireFriendsFileIntent,
  isCurrentPair, readFileIntentPairState };
