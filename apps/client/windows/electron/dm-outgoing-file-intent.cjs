'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { constants } = require('node:fs');
const fs = require('node:fs/promises');
const path = require('node:path');
const { inspectImage } = require('../../../../shared/image.mjs');
const { maxFileBytes } = require('./friends-file-crypto.cjs');
const { hasWebMDocType, isFriendsVoiceFile, maxVoiceBytes } = require('./friends-voice-file.cjs');
const { persistFriendsSealedFile, readFriendsSealedManifestFromTransaction, verifyFriendsSealedFile } = require('./friends-sealed-file-store.cjs');
const { projectFileManifest } = require('./dm-history-attachment.cjs');
const { outgoingFriendsMediaDescriptor } = require('./friends-media-descriptor.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { readExpiredOutgoingDMFileFromTransaction } = require('./dm-outgoing-file.cjs');

const namespace = 'dm-outgoing-file-intent';
const locatorNamespace = 'dm-outgoing-file-locator';
const recoveryNamespace = 'dm-file-recovery';
const maxIntents = 128;
const maxIntentBytes = 8192;
const maxAttempts = 10;
const mediaPrefixBytes = 64 * 1024;
const isId = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const newId = () => randomBytes(32).toString('hex');
const unavailable = () => Object.assign(new Error('Friends file queue unavailable'), { code: 'DM_FILE_QUEUE_UNAVAILABLE' });
const intentKey = (profileId, fileId) => `${profileId}.${fileId}`;
const locatorKey = (profileId, { peerId, messageId }) => `${profileId}.${peerId}.${messageId}`;

function hasMP4Brand(prefix) {
  if (prefix.length < 16 || prefix.toString('latin1', 4, 8) !== 'ftyp') return false;
  const boxSize = prefix.readUInt32BE(0);
  if (boxSize < 16 || boxSize > prefix.length || boxSize % 4 !== 0) return false;
  if (prefix.toString('latin1', 8, 11) === 'mp4') return true;
  for (let offset = 16; offset < boxSize; offset += 4) {
    if (prefix.toString('latin1', offset, offset + 3) === 'mp4') return true;
  }
  return false;
}

// Container signatures categorize the history entry. Playback and preview
// still apply their own validation to the authenticated bytes.
function classifySelectedFile(prefix, name) {
  const image = inspectImage(prefix);
  if (image) return { kind: 'image', mediaType: image.mime };
  const extension = path.extname(name).toLowerCase();
  if (extension === '.mp4' && hasMP4Brand(prefix)) return { kind: 'video', mediaType: 'video/mp4' };
  if (extension === '.webm' && hasWebMDocType(prefix)) return { kind: 'video', mediaType: 'video/webm' };
  return { kind: 'file', mediaType: 'application/octet-stream' };
}

async function readSelectedPrefix(source, prefix, check) {
  let filled = 0;
  while (filled < prefix.length) {
    check();
    const { bytesRead } = await source.read(prefix, filled, prefix.length - filled, filled);
    if (bytesRead === 0) throw unavailable();
    filled += bytesRead;
  }
  check();
}

function manifestMatches(manifest, { profileId, peerId, messageId, deviceId, originAuthorization }) {
  const file = manifest?.file;
  return !!file && file.originProfileId === profileId && file.peerProfileId === peerId && file.messageId === messageId &&
    file.originDeviceId === deviceId && file.originAuthorization === originAuthorization;
}

function normalizeAttempt({ deviceId, recipientAuthorization, relayId, generationId, expiresAtMs, envelopeId } = {}) {
  if (![deviceId, recipientAuthorization, relayId, generationId, envelopeId].every(isId) || !positive(expiresAtMs)) throw unavailable();
  return { deviceId, recipientAuthorization, relayId, generationId, expiresAtMs, envelopeId };
}

async function readIntent(tx, profileId, fileId) {
  const raw = await tx.getState(namespace, intentKey(profileId, fileId));
  if (raw === null) return null;
  if (raw.length > maxIntentBytes) throw unavailable();
  const input = JSON.parse(raw.toString('utf8'));
  const { deviceId, originAuthorization, peerId, pairRevision, messageId, sentAtMs, attempts, cycleId, recoveryDeviceId, retired } = input ?? {};
  if (![deviceId, originAuthorization, peerId, messageId].every(isId) || peerId === profileId ||
      !positive(pairRevision) || !positive(sentAtMs) || !Array.isArray(attempts) || attempts.length > maxAttempts ||
      (cycleId !== undefined && !isId(cycleId)) || (recoveryDeviceId !== undefined &&
        (!isId(recoveryDeviceId) || !cycleId)) || (retired !== undefined && retired !== true)) throw unavailable();
  const intent = { deviceId, originAuthorization, peerId, pairRevision, messageId, sentAtMs, attempts: attempts.map(normalizeAttempt),
    ...(cycleId && { cycleId }), ...(recoveryDeviceId && { recoveryDeviceId }), ...(retired && { retired }) };
  if (new Set(intent.attempts.map(item => item.envelopeId)).size !== attempts.length ||
      (recoveryDeviceId && intent.attempts.some(item => item.deviceId !== recoveryDeviceId)) ||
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

async function fittingIndex(tx, profileId, fileId = null) {
  const index = await readIndex(tx, profileId);
  if (index.length < maxIntents || index.includes(fileId)) return index;
  const live = [];
  for (const current of index) {
    const queued = await readIntent(tx, profileId, current);
    if (!queued || queued.retired) throw unavailable();
    if (await tx.isOutgoingFileHistoryDeleted({ profileId, peerId: queued.peerId, messageId: queued.messageId })) {
      await tx.removeState(namespace, intentKey(profileId, current));
      await tx.removeState(locatorNamespace, locatorKey(profileId, queued));
    } else live.push(current);
  }
  if (live.length === maxIntents) throw unavailable();
  await tx.putState(namespace, profileId, Buffer.from(JSON.stringify(live)));
  return live;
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

// Earlier retired intents lacked a logical locator. Recognize their protected
// manifest by the authenticated logical tuple, never by a display name. Bound
// each database read and release the writer between batches.
async function findLegacyFileId(storage, directory, scope, check) {
  check();
  try {
    if (!(await fs.lstat(directory)).isDirectory()) return null;
  } catch (error) {
    if (error.code === 'ENOENT') return null;
    throw error;
  }
  let match = null;
  let batch = [];
  async function inspect() {
    await storage.transaction(async tx => {
      for (const candidate of batch) {
        check();
        const manifest = await readFriendsSealedManifestFromTransaction(tx, { ownerProfileId: scope.profileId, fileId: candidate });
        if (manifestMatches(manifest, scope)) {
          if (match !== null && candidate !== match) throw unavailable();
          match = candidate;
        }
      }
    });
    batch = [];
  }
  const directoryEntries = await fs.opendir(directory);
  for await (const entry of directoryEntries) {
    check();
    if (entry.isFile() && /^[0-9a-f]{64}\.sealed$/.test(entry.name)) batch.push(entry.name.slice(0, 64));
    if (batch.length === 32) await inspect();
  }
  if (batch.length) await inspect();
  return match;
}

// A path originates only in the native app file picker. Open that exact
// regular file, check its identity and make all subsequent reads by handle.
async function queueFriendsFileIntent({ sourcePath, ...options }) {
  if (typeof sourcePath !== 'string' || !path.isAbsolute(sourcePath)) throw unavailable();
  return queueFileIntent(options, check => withSelectedFile(sourcePath, check));
}

async function queueFriendsVoiceIntent({ voice, ...options }) {
  if (!(voice?.bytes instanceof Uint8Array) || voice.bytes.byteLength === 0 || voice.bytes.byteLength > maxVoiceBytes) throw unavailable();
  const bytes = Buffer.from(voice.bytes);
  try {
    if (!isFriendsVoiceFile(bytes, voice.mediaType)) throw unavailable();
    const stat = { size: bytes.length, isFile: () => true };
    const source = {
      stat: () => stat,
      read(target, offset, length, position) {
        return { bytesRead: bytes.copy(target, offset, position, position + length) };
      },
    };
    return await queueFileIntent(options, () => ({
      source, plaintextBytes: bytes.length, mediaType: voice.mediaType, kind: 'voice',
      originalName: voice.mediaType === 'audio/webm' ? 'voice.webm' : 'voice.ogg',
      verify: () => {}, close: () => {},
    }));
  } finally { bytes.fill(0); }
}

async function withSelectedFile(sourcePath, check) {
  const named = await fs.lstat(sourcePath, { bigint: true });
  if (!named.isFile() || named.size > BigInt(maxFileBytes)) throw unavailable();
  const source = await fs.open(sourcePath, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  let prefix;
  async function close() {
    prefix?.fill(0);
    await source.close();
  }
  try {
    const selected = await source.stat({ bigint: true });
    if (!selected.isFile() || selected.dev !== named.dev || selected.ino !== named.ino ||
        selected.size !== named.size || selected.mtimeNs !== named.mtimeNs || selected.ctimeNs !== named.ctimeNs) throw unavailable();
    prefix = Buffer.alloc(Math.min(Number(selected.size), mediaPrefixBytes));
    await readSelectedPrefix(source, prefix, check);
    const originalName = path.basename(sourcePath);
    // Encrypt exactly the bytes used for classification from the opened file.
    return {
      source: {
        stat: options => source.stat(options),
        read(target, offset, length, position) {
          if (position >= prefix.length) return source.read(target, offset, length, position);
          return { bytesRead: prefix.copy(target, offset, position, position + length) };
        },
      },
      plaintextBytes: Number(selected.size), ...classifySelectedFile(prefix, originalName), originalName, close,
      async verify() {
        const current = await source.stat({ bigint: true });
        if (current.size !== selected.size || current.mtimeNs !== selected.mtimeNs || current.ctimeNs !== selected.ctimeNs) throw unavailable();
      },
    };
  } catch (error) {
    await close();
    throw error;
  }
}

async function queueFileIntent({ storage, directory, profileId, peerId, deviceId, originAuthorization,
  expectedPairRevision, requireCurrent, signal, now = Date.now }, openSource) {
  if (![profileId, peerId, deviceId, originAuthorization].every(isId) || profileId === peerId ||
      !positive(expectedPairRevision) || !path.isAbsolute(directory) ||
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
    return fittingIndex(tx, profileId);
  }
  await storage.transaction(getFittingIndex);
  check();
  const selected = await openSource(check);
  const { source, plaintextBytes, mediaType, kind, originalName } = selected;
  try {
    // The trusted storage opener owns this profile directory and its ancestors.
    await fs.mkdir(directory, { mode: 0o700 }).catch(error => { if (error.code !== 'EEXIST') throw error; });
    const fileId = newId();
    const messageId = newId();
    await persistFriendsSealedFile({ directory, storage, ownerProfileId: profileId, source, requireCurrent: () => !!check(), signal,
      context: { fileId, messageId, originProfileId: profileId, originDeviceId: deviceId, originAuthorization,
        peerProfileId: peerId, plaintextBytes, mediaType, kind, originalName },
      async commit(tx, manifest) {
        const index = await getFittingIndex(tx);
        await selected.verify();
        const intent = { deviceId, originAuthorization, peerId, pairRevision: expectedPairRevision, messageId, sentAtMs, attempts: [] };
        await tx.insertState(namespace, intentKey(profileId, fileId), Buffer.from(JSON.stringify(intent)));
        await tx.insertState(locatorNamespace, locatorKey(profileId, intent), Buffer.from(fileId, 'hex'));
        await tx.putState(namespace, profileId, Buffer.from(JSON.stringify([...index, fileId].sort())));
        await tx.saveOutgoingFileHistory({ profileId, peerId, messageId, sentAtMs, metadata: projectFileManifest(manifest) });
        if (await tx.rememberFriendsMedia({ profileId, peerId, messageId, direction: 'outgoing',
          ...outgoingFriendsMediaDescriptor(manifest) }) !== true) throw unavailable();
      },
    });
    return { status: 'queued', messageId };
  } finally {
    await selected.close();
  }
}

// A manual retry uses the original author-bound manifest and verified sealed
// bytes. The caller obtains fresh author authority and the worker obtains
// fresh recipient authority. Old receipts and ratchet packets are untouched.
async function retryFriendsFileIntent({ storage, directory, profileId, peerId, messageId, deviceId, originAuthorization,
  expectedPairRevision, requireCurrent, signal, now = Date.now }) {
  if (![profileId, peerId, messageId, deviceId, originAuthorization].every(isId) || profileId === peerId ||
      !positive(expectedPairRevision) || !path.isAbsolute(directory) || typeof requireCurrent !== 'function' ||
      typeof now !== 'function') throw unavailable();
  let observedAt = 0;
  function check() {
    signal?.throwIfAborted();
    const at = now();
    if (!positive(at) || at < observedAt || requireCurrent() !== true) throw unavailable();
    observedAt = at;
    return at;
  }
  const logical = { profileId, peerId, messageId };
  const scope = { ...logical, deviceId, originAuthorization };
  const locator = locatorKey(profileId, logical);
  const eligible = async tx => {
    const at = check();
    if (!await isCurrentPair(tx, storage, profileId, peerId, expectedPairRevision, at)) return null;
    const history = await tx.readOutgoingHistory({ ...logical, nowMs: at });
    return history?.attachment && history.deliveryStatus === 'expired' ? history : null;
  };
  const linked = await storage.transaction(async tx => {
    if (!await eligible(tx)) return null;
    return { missing: await tx.getState(locatorNamespace, locator) === null };
  });
  if (!linked) return { status: 'none' };
  const recoveredId = linked.missing ? await findLegacyFileId(storage, directory, scope, check) : null;
  return storage.transaction(async tx => {
    const history = await eligible(tx);
    if (!history) return { status: 'none' };
    const saved = await tx.getState(locatorNamespace, locator);
    if (saved !== null && saved.length !== 32) throw unavailable();
    const fileId = saved?.toString('hex') ?? recoveredId;
    if (!fileId) return { status: 'unavailable' };
    const intent = await readIntent(tx, profileId, fileId);
    if ((saved && !intent) || (intent && (intent.peerId !== peerId || intent.messageId !== messageId ||
        intent.deviceId !== deviceId || intent.originAuthorization !== originAuthorization))) return { status: 'unavailable' };
    const manifest = await readFriendsSealedManifestFromTransaction(tx, { ownerProfileId: profileId, fileId });
    if (!manifestMatches(manifest, scope) || JSON.stringify(projectFileManifest(manifest)) !== JSON.stringify(history.attachment) ||
        !await verifyFriendsSealedFile({ directory, tx, manifest, signal })) return { status: 'unavailable' };
    const index = await fittingIndex(tx, profileId, fileId);
    if (!await tx.requeueOutgoingFileHistory({ ...logical, nowMs: check() })) return { status: 'none' };
    if (await tx.rememberFriendsMedia({ ...logical, direction: 'outgoing', ...outgoingFriendsMediaDescriptor(manifest) }) !== true) {
      throw unavailable();
    }
    const next = { deviceId, originAuthorization, peerId, pairRevision: expectedPairRevision, messageId,
      sentAtMs: history.sentAtMs, attempts: [], cycleId: newId() };
    await tx.putState(namespace, intentKey(profileId, fileId), Buffer.from(JSON.stringify(next)));
    if (!saved) await tx.insertState(locatorNamespace, locator, Buffer.from(fileId, 'hex'));
    if (!index.includes(fileId)) await tx.putState(namespace, profileId, Buffer.from(JSON.stringify([...index, fileId].sort())));
    check();
    return { status: 'queued' };
  });
}

// Trusted main supplies the original address only after verifying that the
// request came from that exact recipient device on a currently authorized
// channel. An already committed recovery for that packet is replay-safe.
async function queueFriendsFileRecovery({ storage, directory, address: original, messageId, manifestDigest,
  originAuthorization, expectedPairRevision, requireCurrent, signal, now = Date.now }) {
  const address = copyDMAddress(original);
  const { senderProfileId: profileId, senderDeviceId: deviceId, recipientProfileId: peerId,
    recipientDeviceId: recoveryDeviceId } = address;
  if (![messageId, manifestDigest, originAuthorization].every(isId) || profileId === peerId ||
      !positive(expectedPairRevision) || !path.isAbsolute(directory) || typeof requireCurrent !== 'function' || typeof now !== 'function') {
    throw unavailable();
  }
  let observedAt = 0;
  function check() {
    signal?.throwIfAborted();
    const at = now();
    if (!positive(at) || at < observedAt || requireCurrent() !== true) throw unavailable();
    observedAt = at;
    return at;
  }
  const logical = { profileId, peerId, messageId };
  const locator = locatorKey(profileId, logical);
  const requestKey = createHash('sha256').update(JSON.stringify(address)).digest('hex');
  return storage.transaction(async tx => {
    const at = check();
    if (!await isCurrentPair(tx, storage, profileId, peerId, expectedPairRevision, at)) return { status: 'none' };
    const history = await tx.readOutgoingHistory({ ...logical, nowMs: at });
    if (!history?.attachment) return { status: 'none' };
    const descriptor = await readExpiredOutgoingDMFileFromTransaction(tx, { address, nowMs: at });
    if (!descriptor || descriptor.messageId !== messageId || descriptor.originAuthorization !== originAuthorization ||
        descriptor.manifestDigest !== manifestDigest || descriptor.pairRevision !== expectedPairRevision) {
      return { status: 'none' };
    }
    const { fileId } = descriptor;
    const saved = await tx.getState(locatorNamespace, locator);
    const intent = await readIntent(tx, profileId, fileId);
    if ((saved && (!saved.equals(Buffer.from(fileId, 'hex')) || !intent)) ||
        (intent && (intent.peerId !== peerId || intent.messageId !== messageId ||
          intent.deviceId !== deviceId || intent.originAuthorization !== originAuthorization))) return { status: 'unavailable' };
    const manifest = await readFriendsSealedManifestFromTransaction(tx, { ownerProfileId: profileId, fileId });
    if (!manifestMatches(manifest, { ...logical, deviceId, originAuthorization }) ||
        manifest.ciphertextDigest !== descriptor.ciphertextDigest || manifest.ciphertextBytes !== descriptor.ciphertextBytes ||
        createHash('sha256').update(JSON.stringify(manifest)).digest('hex') !== manifestDigest ||
        JSON.stringify(projectFileManifest(manifest)) !== JSON.stringify(history.attachment)) return { status: 'unavailable' };
    const previous = await tx.getState(recoveryNamespace, requestKey);
    if (previous !== null) {
      if (!previous.equals(Buffer.of(1))) throw unavailable();
      return { status: 'already-queued' };
    }
    if (intent && !intent.retired) return { status: 'busy' };
    if (!await verifyFriendsSealedFile({ directory, tx, manifest, signal })) return { status: 'unavailable' };
    const index = await fittingIndex(tx, profileId, fileId);
    if (!await tx.requeueOutgoingFileHistory({ ...logical, nowMs: check(), recoveryAddress: address })) return { status: 'none' };
    if (await tx.rememberFriendsMedia({ ...logical, direction: 'outgoing', ...outgoingFriendsMediaDescriptor(manifest) }) !== true) {
      throw unavailable();
    }
    const next = { deviceId, originAuthorization, peerId, pairRevision: expectedPairRevision, messageId,
      sentAtMs: history.sentAtMs, attempts: [], cycleId: newId(), recoveryDeviceId };
    await tx.putState(namespace, intentKey(profileId, fileId), Buffer.from(JSON.stringify(next)));
    if (!saved) await tx.insertState(locatorNamespace, locator, Buffer.from(fileId, 'hex'));
    if (!index.includes(fileId)) await tx.putState(namespace, profileId, Buffer.from(JSON.stringify([...index, fileId].sort())));
    await tx.insertState(recoveryNamespace, requestKey, Buffer.of(1));
    check();
    return { status: 'queued' };
  }, check);
}

async function readStoredDMOutgoingFile(tx, { profileId, peerId, messageId, nowMs }) {
  if (![profileId, peerId, messageId].every(isId) || profileId === peerId || !positive(nowMs)) throw unavailable();
  const logical = { profileId, peerId, messageId };
  const history = await tx.readOutgoingHistory({ ...logical, nowMs });
  if (!history?.attachment) return null;
  const locator = await tx.getState(locatorNamespace, locatorKey(profileId, logical));
  if (locator === null) return null;
  if (locator.length !== 32) throw unavailable();
  const fileId = locator.toString('hex');
  const intent = await readIntent(tx, profileId, fileId);
  if (intent?.peerId !== peerId || intent?.messageId !== messageId) throw unavailable();
  const manifest = await readFriendsSealedManifestFromTransaction(tx, { ownerProfileId: profileId, fileId });
  if (!manifestMatches(manifest, { ...logical, deviceId: intent.deviceId, originAuthorization: intent.originAuthorization }) ||
      JSON.stringify(projectFileManifest(manifest)) !== JSON.stringify(history.attachment)) throw unavailable();
  return { manifest };
}

async function hasActiveFriendsFileCycle(tx, profileId, fileId, cycleId) {
  const intent = await readIntent(tx, profileId, fileId);
  return !!intent && !intent.retired && (intent.cycleId ?? fileId) === cycleId;
}

async function listFriendsFileIntents({ storage, profileId, deviceId, cursor = null, limit = 10 }) {
  if (![profileId, deviceId].every(isId) || (cursor !== null && !isId(cursor)) || !positive(limit) || limit > maxIntents) throw unavailable();
  return storage.transaction(async tx => {
    const entries = (await readIndex(tx, profileId)).filter(fileId => cursor === null || fileId > cursor);
    const page = entries.slice(0, limit);
    const items = [];
    for (const fileId of page) {
      const intent = await readIntent(tx, profileId, fileId);
      if (!intent || intent.retired) throw unavailable();
      if (intent.deviceId === deviceId) items.push({ fileId, ...intent, cycleId: intent.cycleId ?? fileId });
    }
    return { items, nextCursor: entries.length > limit ? page.at(-1) : null };
  });
}

async function reserveFriendsFileAttempt({ storage, profileId, deviceId, fileId, cycleId, target, now, requireCurrent }) {
  if (![profileId, deviceId, fileId, cycleId].every(isId)) throw unavailable();
  if (requireCurrent() !== true) return null;
  const selected = normalizeAttempt({ ...target, envelopeId: newId() });
  return storage.transaction(async tx => {
    const intent = await readIntent(tx, profileId, fileId);
    const at = now();
    if (!positive(at) || !intent || intent.retired || (intent.cycleId ?? fileId) !== cycleId || intent.deviceId !== deviceId ||
        (intent.recoveryDeviceId && intent.recoveryDeviceId !== selected.deviceId) ||
        !await isCurrentPair(tx, storage, profileId, intent.peerId, intent.pairRevision, at) ||
        await tx.isOutgoingFileHistoryDeleted({ profileId, peerId: intent.peerId, messageId: intent.messageId }) ||
        requireCurrent() !== true) return null;
    const delivered = await tx.findOutgoingFileDeliveredAddress({ profileId, peerId: intent.peerId, messageId: intent.messageId,
      recipientDeviceId: selected.deviceId });
    if (delivered) return { address: delivered, delivered: true };
    const sameDevice = intent.attempts.filter(item => item.deviceId === selected.deviceId);
    if (sameDevice.length && sameDevice.every(item => at >= item.expiresAtMs)) return { expired: true };
    const previous = sameDevice.find(item => item.relayId === selected.relayId && item.generationId === selected.generationId &&
      item.recipientAuthorization === selected.recipientAuthorization);
    const attempt = previous ?? selected;
    if (attempt.expiresAtMs <= at || (!previous && intent.attempts.length === maxAttempts)) return null;
    if (!previous) {
      intent.attempts.push(attempt);
      await tx.putState(namespace, intentKey(profileId, fileId), Buffer.from(JSON.stringify(intent)));
    }
    if (requireCurrent() !== true) throw unavailable();
    return { address: { senderProfileId: profileId, senderDeviceId: deviceId, recipientProfileId: intent.peerId,
      recipientDeviceId: attempt.deviceId, envelopeId: attempt.envelopeId }, attempt, delivered: false };
  });
}

// Retiring a pending intent leaves both the immutable history entry and the
// addressed transport records intact. Encrypted media reclamation is separate.
async function retireFriendsFileIntent(storage, profileId, fileId, cycleId, check) {
  return storage.transaction(async tx => {
    const record = await readIntent(tx, profileId, fileId);
    if (!record || record.retired || (record.cycleId ?? fileId) !== cycleId) return;
    await check(tx);
    const index = await readIndex(tx, profileId);
    if (!index.includes(fileId)) return;
    await tx.putState(namespace, profileId, Buffer.from(JSON.stringify(index.filter(id => id !== fileId))));
    const logical = { profileId, peerId: record.peerId, messageId: record.messageId };
    const locator = locatorKey(profileId, record);
    if (await tx.isOutgoingFileHistoryDeleted(logical)) {
      await tx.removeState(namespace, intentKey(profileId, fileId));
      await tx.removeState(locatorNamespace, locator);
    } else {
      await tx.putState(namespace, intentKey(profileId, fileId), Buffer.from(JSON.stringify({ ...record, retired: true })));
      const linked = await tx.getState(locatorNamespace, locator);
      if (linked === null) await tx.insertState(locatorNamespace, locator, Buffer.from(fileId, 'hex'));
      else if (!linked.equals(Buffer.from(fileId, 'hex'))) throw unavailable();
    }
  });
}

module.exports = { queueFriendsFileIntent, queueFriendsVoiceIntent, retryFriendsFileIntent, queueFriendsFileRecovery, listFriendsFileIntents, reserveFriendsFileAttempt, retireFriendsFileIntent,
  hasActiveFriendsFileCycle, readFileIntentPairState, readStoredDMOutgoingFile };
