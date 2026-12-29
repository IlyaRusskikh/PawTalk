'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { constants } = require('node:fs');
const fs = require('node:fs/promises');
const path = require('node:path');
const { inspectImage } = require('../../../../shared/image.mjs');
const { maxFileBytes } = require('./friends-file-crypto.cjs');
const { hasMP4Brand, hasWebMDocType, isFriendsVoiceFile, maxVoiceBytes } = require('./friends-file-media.cjs');
const { persistFriendsSealedFiles, readFriendsSealedManifestFromTransaction, verifyFriendsSealedFile } = require('./friends-sealed-file-store.cjs');
const { maxGalleryFiles } = require('./friends-media-publication.cjs');
const { readDMFileGallery, dmFileManifestDigest, dmFileGalleryDigest, dmFileCaptionDigest, readDMFileCaption } = require('./dm-file-envelope.cjs');
const { projectFileManifest } = require('./dm-history-attachment.cjs');
const { outgoingFriendsMediaDescriptor } = require('./friends-media-descriptor.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { readExpiredOutgoingDMFileFromTransaction } = require('./dm-outgoing-file.cjs');
const { withOrdinaryPriority } = require('./friends-typing-priority-scheduler.cjs');

const namespace = 'dm-outgoing-file-intent';
const locatorNamespace = 'dm-outgoing-file-locator';
const recoveryNamespace = 'dm-file-recovery';
const galleryAudienceNamespace = 'dm-outgoing-gallery-audience';
const galleryDeliveryNamespace = 'dm-outgoing-gallery-delivery';
const maxIntents = 128;
const maxIntentBytes = 16 * 1024;
const maxAttempts = 10;
const maxGalleryRecipients = 10;
const maxGalleryAttempts = 2 * maxGalleryRecipients;
const mediaPrefixBytes = 64 * 1024;
const isId = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const newId = () => randomBytes(32).toString('hex');
const unavailable = () => Object.assign(new Error('Friends file queue unavailable'), { code: 'DM_FILE_QUEUE_UNAVAILABLE' });
const intentKey = (profileId, fileId) => `${profileId}.${fileId}`;
const locatorKey = (profileId, { peerId, messageId }) => `${profileId}.${peerId}.${messageId}`;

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
  const { deviceId, originAuthorization, peerId, pairRevision, messageId, sentAtMs, attempts, cycleId, recoveryDeviceId, group, retired } = input ?? {};
  if (![deviceId, originAuthorization, peerId, messageId].every(isId) || peerId === profileId ||
      !positive(pairRevision) || !positive(sentAtMs) || !Array.isArray(attempts) ||
      attempts.length > (group === undefined ? maxAttempts : maxGalleryAttempts) ||
      (cycleId !== undefined && !isId(cycleId)) || (recoveryDeviceId !== undefined &&
        (!isId(recoveryDeviceId) || !cycleId)) || (retired !== undefined && retired !== true)) throw unavailable();
  const intent = { deviceId, originAuthorization, peerId, pairRevision, messageId, sentAtMs, attempts: attempts.map(normalizeAttempt),
    ...(cycleId && { cycleId }), ...(recoveryDeviceId && { recoveryDeviceId }),
    ...(group !== undefined && { group: readDMFileGallery(group) }), ...(retired && { retired }) };
  if (new Set(intent.attempts.map(item => item.envelopeId)).size !== attempts.length ||
      (intent.group && intent.group.members[intent.group.index].messageId !== messageId) ||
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

async function fittingIndex(tx, profileId, fileId = null, count = 1) {
  const index = await readIndex(tx, profileId);
  if (index.length + count <= maxIntents || index.includes(fileId)) return index;
  const live = [];
  for (const current of index) {
    const queued = await readIntent(tx, profileId, current);
    if (!queued || queued.retired) throw unavailable();
    if (await tx.isOutgoingFileHistoryDeleted({ profileId, peerId: queued.peerId, messageId: queued.messageId })) {
      await tx.removeState(namespace, intentKey(profileId, current));
      await tx.removeState(locatorNamespace, locatorKey(profileId, queued));
    } else live.push(current);
  }
  if (live.length + count > maxIntents) throw unavailable();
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

function openFriendsClipboardFile({ name, bytes }) {
  const owned = Buffer.from(bytes);
  let closed = false;
  const verify = () => { if (closed) throw unavailable(); };
  const stat = { size: owned.length, isFile: () => true };
  return {
    source: {
      stat() { verify(); return stat; },
      read(target, offset, length, position) {
        verify();
        return { bytesRead: owned.copy(target, offset, position, position + length) };
      },
    },
    ...classifySelectedFile(owned.subarray(0, mediaPrefixBytes), name),
    originalName: name, plaintextBytes: owned.length, verify,
    close() { closed = true; owned.fill(0); },
  };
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

async function queueFileIntent(options, openSource) {
  const result = await queueFileIntents(options, 1, async check => {
    const selection = await openSource(check);
    return { selections: [selection], close: selection.close };
  });
  return { status: result.status, messageId: result.messageIds[0] };
}

async function queueFriendsGalleryIntent({ selections, caption = '', ...options }) {
  if (!Array.isArray(selections) || selections.length < 2 || selections.length > maxGalleryFiles ||
      selections.some(selection => !selection || !['image', 'video'].includes(selection.kind) ||
        typeof selection.verify !== 'function')) throw unavailable();
  const selected = [...selections];
  return queueFileIntents(options, selected.length, () => ({ selections: selected }), readDMFileCaption(caption));
}

async function queueFriendsSelectedFileIntent({ selections, ...options }) {
  if (!Array.isArray(selections) || selections.length !== 1 || typeof selections[0]?.verify !== 'function') throw unavailable();
  return queueFileIntents(options, 1, () => ({ selections }));
}

async function queueFileIntents(options, count, openSelections, caption) {
  return withOrdinaryPriority(options.ordinaryPriority,
    () => queueFileIntentsUnprioritized(options, count, openSelections, caption));
}

async function queueFileIntentsUnprioritized({ storage, directory, profileId, peerId, deviceId, originAuthorization,
  expectedPairRevision, consumeDraftFriendSinceMs, consumeGalleryDraft, requireCurrent, signal, now = Date.now }, count, openSelections, caption) {
  if (![profileId, peerId, deviceId, originAuthorization].every(isId) || profileId === peerId ||
      !positive(expectedPairRevision) || !path.isAbsolute(directory) ||
      (consumeDraftFriendSinceMs !== undefined && !positive(consumeDraftFriendSinceMs)) ||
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
    return fittingIndex(tx, profileId, null, count);
  }
  await storage.transaction(getFittingIndex);
  check();
  const { selections, close } = await openSelections(check);
  const groupId = count > 1 ? newId() : null;
  try {
    // The trusted storage opener owns this profile directory and its ancestors.
    await fs.mkdir(directory, { mode: 0o700 }).catch(error => { if (error.code !== 'EEXIST') throw error; });
    const files = selections.map(({ source, plaintextBytes, mediaType, kind, originalName }) => ({
      source, context: { fileId: newId(), messageId: newId(), originProfileId: profileId, originDeviceId: deviceId,
        originAuthorization, peerProfileId: peerId, plaintextBytes, mediaType, kind, originalName },
    }));
    await persistFriendsSealedFiles({ directory, storage, ownerProfileId: profileId, files, requireCurrent: () => !!check(), signal,
      async commit(tx, manifests) {
        const index = await getFittingIndex(tx);
        const members = groupId && manifests.map(manifest => ({
          messageId: manifest.file.messageId, manifestDigest: dmFileManifestDigest(manifest),
        }));
        const captionDigest = groupId && dmFileCaptionDigest(caption);
        for (const [memberIndex, manifest] of manifests.entries()) {
          await selections[memberIndex].verify();
          const { fileId, messageId } = manifest.file;
          const group = groupId && readDMFileGallery({ groupId, index: memberIndex, members, captionDigest,
            ...(memberIndex === 0 && caption && { caption }) }, manifest);
          const intent = { deviceId, originAuthorization, peerId, pairRevision: expectedPairRevision, messageId, sentAtMs,
            attempts: [], ...(group && { group }) };
          await tx.insertState(namespace, intentKey(profileId, fileId), Buffer.from(JSON.stringify(intent)));
          await tx.insertState(locatorNamespace, locatorKey(profileId, intent), Buffer.from(fileId, 'hex'));
          await tx.saveOutgoingFileHistory({ profileId, peerId, messageId, sentAtMs, metadata: projectFileManifest(manifest) });
          if (await tx.rememberFriendsMedia({ profileId, peerId, messageId, direction: 'outgoing',
            ...outgoingFriendsMediaDescriptor(manifest) }) !== true) throw unavailable();
        }
        if (groupId && caption && consumeDraftFriendSinceMs !== undefined) {
          const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
          if (await pairs.readDraftFromTransaction(tx, profileId, peerId, consumeDraftFriendSinceMs) === caption) {
            await pairs.writeDraftFromTransaction(tx, profileId, peerId, consumeDraftFriendSinceMs, '');
          }
        }
        await consumeGalleryDraft?.(tx);
        await tx.putState(namespace, profileId, Buffer.from(JSON.stringify([...index, ...files.map(({ context }) => context.fileId)].sort())));
      },
    });
    return { status: 'queued', ...(groupId && { groupId }), messageIds: files.map(({ context }) => context.messageId) };
  } finally {
    await close?.();
  }
}

// A manual retry uses the original author-bound manifest and verified sealed
// bytes. The caller obtains fresh author authority and the worker obtains
// fresh recipient authority. Old receipts and ratchet packets are untouched.
async function retryFriendsFileIntent(options) {
  return withOrdinaryPriority(options.ordinaryPriority, () => retryFriendsFileIntentUnprioritized(options));
}

async function retryFriendsFileIntentUnprioritized({ storage, directory, profileId, peerId, messageId, deviceId, originAuthorization,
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
    if (!history?.attachment || history.deliveryStatus !== 'expired' || await readDMOutgoingGalleryDelivery(tx, logical)) return null;
    return history;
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
      sentAtMs: history.sentAtMs, attempts: [], cycleId: newId(), ...(intent?.group && { group: intent.group }) };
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
async function queueFriendsFileRecovery(options) {
  return withOrdinaryPriority(options.ordinaryPriority, () => queueFriendsFileRecoveryUnprioritized(options));
}

async function queueFriendsFileRecoveryUnprioritized({ storage, directory, address: original, messageId, manifestDigest,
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
          intent.deviceId !== deviceId || intent.originAuthorization !== originAuthorization)) ||
        descriptor.groupDigest !== (intent?.group && dmFileGalleryDigest(intent.group))) return { status: 'unavailable' };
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
      sentAtMs: history.sentAtMs, attempts: [], cycleId: newId(), recoveryDeviceId, ...(intent?.group && { group: intent.group }) };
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
  const found = await readLocatedFileIntent(tx, logical);
  if (!found) return null;
  const { fileId, intent } = found;
  const manifest = await readFriendsSealedManifestFromTransaction(tx, { ownerProfileId: profileId, fileId });
  if (!manifestMatches(manifest, { ...logical, deviceId: intent.deviceId, originAuthorization: intent.originAuthorization }) ||
      JSON.stringify(projectFileManifest(manifest)) !== JSON.stringify(history.attachment)) throw unavailable();
  return { manifest, ...(intent.group && { group: intent.group }) };
}

async function readLocatedFileIntent(tx, { profileId, peerId, messageId }) {
  const locator = await tx.getState(locatorNamespace, locatorKey(profileId, { peerId, messageId }));
  if (locator === null) return null;
  if (locator.length !== 32) throw unavailable();
  const fileId = locator.toString('hex');
  const intent = await readIntent(tx, profileId, fileId);
  if (intent?.peerId !== peerId || intent?.messageId !== messageId) throw unavailable();
  return { fileId, intent };
}

async function readStoredDMOutgoingFileGroup(tx, selection) {
  return (await readLocatedFileIntent(tx, selection))?.intent.group ?? null;
}

async function readGalleryDeliveryMarker(tx, key) {
  const saved = await tx.getState(galleryDeliveryNamespace, key);
  if (saved === null) return 'pending';
  if (saved.length !== 1 || (saved[0] !== 1 && saved[0] !== 2)) throw unavailable();
  return saved[0] === 1 ? 'waiting' : 'audience-changed';
}

async function readDMOutgoingGalleryDelivery(tx, selection) {
  const { intent } = await readLocatedFileIntent(tx, selection) ?? {};
  if (!intent?.group) return null;
  if (intent.retired && !await hasActiveGalleryMembers(tx, selection.profileId, selection.peerId, intent.group)) return null;
  return readGalleryDeliveryMarker(tx, `${selection.profileId}.${intent.group.groupId}`);
}

async function hasActiveGalleryMembers(tx, profileId, peerId, group) {
  for (const { messageId } of group.members) {
    const member = await readLocatedFileIntent(tx, { profileId, peerId, messageId });
    if (member?.intent.group?.groupId === group.groupId && !member.intent.retired) return true;
  }
  return false;
}

async function clearSettledGalleryDelivery(tx, profileId, { peerId, group }) {
  if (!group) return;
  const key = `${profileId}.${group.groupId}`;
  if (await tx.getState(galleryDeliveryNamespace, key) !== null && !await hasActiveGalleryMembers(tx, profileId, peerId, group)) {
    await tx.removeState(galleryDeliveryNamespace, key);
  }
}

async function observeDMOutgoingGalleryDelivery(tx, { profileId, peerId, messageId, cycleId, outcome, deviceIds, requireCurrent }) {
  if (requireCurrent() !== true || !['pending', 'waiting', 'verify-audience'].includes(outcome)) return null;
  const selected = await readLocatedFileIntent(tx, { profileId, peerId, messageId });
  const intent = selected?.intent;
  if (!intent?.group || intent.retired || (intent.cycleId ?? selected.fileId) !== cycleId || requireCurrent() !== true) return null;
  const key = `${profileId}.${intent.group.groupId}`;
  const previous = await readGalleryDeliveryMarker(tx, key);
  let next = outcome;
  if (outcome === 'verify-audience') {
    if (!Array.isArray(deviceIds) || !deviceIds.length || deviceIds.length > maxGalleryRecipients ||
        deviceIds.some(id => !isId(id)) || new Set(deviceIds).size !== deviceIds.length) return null;
    const pinned = await tx.getState(galleryAudienceNamespace, key);
    if (pinned === null || requireCurrent() !== true) return null;
    const original = decodeGalleryAudience(pinned);
    const current = new Set(deviceIds);
    next = original.length !== current.size || original.some(id => !current.has(id)) ? 'audience-changed'
      : previous === 'audience-changed' ? 'waiting' : previous;
  } else if (outcome === 'waiting' && previous === 'audience-changed') {
    return previous;
  }
  if (next !== previous) {
    if (next === 'pending') await tx.removeState(galleryDeliveryNamespace, key);
    else await tx.putState(galleryDeliveryNamespace, key, Buffer.of(next === 'waiting' ? 1 : 2));
  }
  if (requireCurrent() !== true) throw unavailable();
  return next;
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

async function hasPendingFriendsFileIntentFromTransaction(tx, { profileId, deviceId }) {
  if (![profileId, deviceId].every(isId) || typeof tx?.getState !== 'function') throw unavailable();
  for (const fileId of await readIndex(tx, profileId)) {
    const intent = await readIntent(tx, profileId, fileId);
    if (!intent || intent.retired) throw unavailable();
    if (intent.deviceId === deviceId) return true;
  }
  return false;
}

// All members must address the same devices. A later roster or route lookup
// cannot move just the remaining members to a different device set.
function decodeGalleryAudience(saved) {
  if (saved.length > maxGalleryRecipients * 67 + 2) throw unavailable();
  const devices = JSON.parse(saved.toString('utf8'));
  if (!Array.isArray(devices) || devices.length < 1 || devices.length > maxGalleryRecipients ||
      devices.some((id, index) => !isId(id) || index > 0 && id <= devices[index - 1]) ||
      !saved.equals(Buffer.from(JSON.stringify(devices)))) throw unavailable();
  return devices;
}

async function settledFriendsGalleryAudience(tx, profileId, intent, at) {
  if (!intent.group || !positive(at)) return null;
  const raw = await tx.getState(galleryAudienceNamespace, `${profileId}.${intent.group.groupId}`);
  if (raw === null) return null;
  const audience = decodeGalleryAudience(raw);
  const targets = intent.recoveryDeviceId ? audience.filter(id => id === intent.recoveryDeviceId) : audience;
  if (!targets.length) return null;
  let expired = false;
  for (const recipientDeviceId of targets) {
    if (await tx.findOutgoingFileDeliveredAddress({ profileId, peerId: intent.peerId, messageId: intent.messageId, recipientDeviceId })) continue;
    const attempts = intent.attempts.filter(attempt => attempt.deviceId === recipientDeviceId);
    if (!attempts.length || attempts.some(attempt => attempt.expiresAtMs > at)) return null;
    expired = true;
  }
  return expired ? 'expired' : 'delivered';
}

async function selectFileAttempt(tx, { profileId, deviceId, intent, selected, at }) {
  const delivered = await tx.findOutgoingFileDeliveredAddress({ profileId, peerId: intent.peerId, messageId: intent.messageId,
    recipientDeviceId: selected.deviceId });
  if (delivered) return { address: delivered, delivered: true };
  const sameDevice = intent.attempts.filter(item => item.deviceId === selected.deviceId);
  if (sameDevice.length && sameDevice.every(item => at >= item.expiresAtMs)) return { expired: true };
  const previous = sameDevice.find(item => item.relayId === selected.relayId && item.generationId === selected.generationId &&
    item.recipientAuthorization === selected.recipientAuthorization);
  const attempt = previous ?? selected;
  if (attempt.expiresAtMs <= at) return null;
  return { address: { senderProfileId: profileId, senderDeviceId: deviceId, recipientProfileId: intent.peerId,
    recipientDeviceId: attempt.deviceId, envelopeId: attempt.envelopeId }, attempt, delivered: false };
}

async function reserveFriendsFileAttempt({ storage, profileId, deviceId, fileId, cycleId, target, now, requireCurrent }) {
  if (![profileId, deviceId, fileId, cycleId].every(isId)) throw unavailable();
  if (requireCurrent() !== true) return null;
  const selected = normalizeAttempt({ ...target, envelopeId: newId() });
  return storage.transaction(async tx => {
    const intent = await readIntent(tx, profileId, fileId);
    const at = now();
    if (!positive(at) || !intent || intent.group || intent.retired || (intent.cycleId ?? fileId) !== cycleId || intent.deviceId !== deviceId ||
        (intent.recoveryDeviceId && intent.recoveryDeviceId !== selected.deviceId) ||
        !await isCurrentPair(tx, storage, profileId, intent.peerId, intent.pairRevision, at) ||
        await tx.isOutgoingFileHistoryDeleted({ profileId, peerId: intent.peerId, messageId: intent.messageId }) ||
        requireCurrent() !== true) return null;
    const selection = await selectFileAttempt(tx, { profileId, deviceId, intent, selected, at });
    if (selection?.attempt === selected) {
      if (intent.attempts.length === maxAttempts) return null;
      intent.attempts.push(selected);
      await tx.putState(namespace, intentKey(profileId, fileId), Buffer.from(JSON.stringify(intent)));
    }
    if (requireCurrent() !== true) throw unavailable();
    return selection;
  });
}

async function reserveFriendsGalleryAttempts({ storage, profileId, deviceId, fileId, cycleId, targets, now, requireCurrent }) {
  if (![profileId, deviceId, fileId, cycleId].every(isId) || !Array.isArray(targets) ||
      targets.length < 1 || targets.length > maxGalleryRecipients || requireCurrent() !== true) return null;
  const proposed = targets.map(target => normalizeAttempt({ ...target, envelopeId: newId() }));
  const devices = proposed.map(target => target.deviceId).sort();
  if (new Set(devices).size !== devices.length || proposed.some(target =>
    target.relayId !== proposed[0].relayId || target.generationId !== proposed[0].generationId)) return null;
  const check = () => { if (requireCurrent() !== true) throw unavailable(); };
  return storage.transaction(async tx => {
    const intent = await readIntent(tx, profileId, fileId);
    const at = now();
    if (!positive(at) || !intent?.group || intent.retired || (intent.cycleId ?? fileId) !== cycleId ||
        intent.deviceId !== deviceId || !await isCurrentPair(tx, storage, profileId, intent.peerId, intent.pairRevision, at) ||
        await tx.isOutgoingFileHistoryDeleted({ profileId, peerId: intent.peerId, messageId: intent.messageId })) return null;
    check();
    const key = `${profileId}.${intent.group.groupId}`;
    const saved = await tx.getState(galleryAudienceNamespace, key);
    const encoded = Buffer.from(JSON.stringify(devices));
    if (intent.recoveryDeviceId) {
      if (!saved || devices.length !== 1 || devices[0] !== intent.recoveryDeviceId ||
          !decodeGalleryAudience(saved).includes(devices[0])) return null;
    } else if (saved && !saved.equals(encoded)) return null;

    const selections = [];
    const newAttempts = [];
    for (const selected of proposed) {
      const selection = await selectFileAttempt(tx, { profileId, deviceId, intent, selected, at });
      if (!selection) return null;
      selections.push(selection);
      if (selection.attempt === selected) newAttempts.push(selected);
    }
    if (intent.attempts.length + newAttempts.length > maxGalleryAttempts) return null;
    if (saved === null) await tx.insertState(galleryAudienceNamespace, key, encoded);
    if (newAttempts.length) {
      intent.attempts.push(...newAttempts);
      await tx.putState(namespace, intentKey(profileId, fileId), Buffer.from(JSON.stringify(intent)));
    }
    check();
    return selections;
  }, check);
}

// Retiring a pending intent leaves both the immutable history entry and the
// addressed transport records intact. Encrypted media reclamation is separate.
async function retireFriendsFileIntent(storage, profileId, fileId, cycleId, check) {
  return storage.transaction(async tx => {
    const record = await readIntent(tx, profileId, fileId);
    if (!record || record.retired || (record.cycleId ?? fileId) !== cycleId) return;
    if (await check(tx, record) === false) return;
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
    if (record.group) await clearSettledGalleryDelivery(tx, profileId, record);
  });
}

module.exports = { queueFriendsFileIntent, queueFriendsGalleryIntent, queueFriendsVoiceIntent, queueFriendsSelectedFileIntent,
  openFriendsClipboardFile, withSelectedFile, readStoredDMOutgoingFileGroup,
  readDMOutgoingGalleryDelivery, observeDMOutgoingGalleryDelivery,
  retryFriendsFileIntent, queueFriendsFileRecovery, listFriendsFileIntents, settledFriendsGalleryAudience,
  hasPendingFriendsFileIntentFromTransaction,
  reserveFriendsFileAttempt, reserveFriendsGalleryAttempts, retireFriendsFileIntent,
  hasActiveFriendsFileCycle, readFileIntentPairState, readStoredDMOutgoingFile };
