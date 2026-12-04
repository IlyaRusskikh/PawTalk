'use strict';

const { randomBytes } = require('node:crypto');
const fs = require('node:fs/promises');
const path = require('node:path');
const { signatureFrame } = require('../../../../shared/membership.cjs');
const { maxFriendsClipboardBytes } = require('../../../../shared/friends-clipboard.mjs');
const { fileTagBytes, maxFileBytes, sealFriendsFile } = require('./friends-file-crypto.cjs');
const { maxGalleryFiles, syncFriendsMediaDirectory } = require('./friends-media-publication.cjs');
const { withFriendsMediaDirectory } = require('./friends-media-quota.cjs');

const namespace = 'friends-gallery-draft';
const maxDraftFiles = 128;
const maxRecordBytes = 256 * 1024;
const id = value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value);
const tokenId = value => typeof value === 'string' && /^[a-f0-9]{32}(?![\s\S])/.test(value);
const blobName = /^[a-f0-9]{64}\.sealed(?![\s\S])/;
const imageTypes = new Set(['image/png', 'image/jpeg', 'image/webp']);
const videoTypes = new Set(['video/mp4', 'video/webm']);

function unavailable() {
  return Object.assign(new Error('Friends gallery draft storage unavailable'), { code: 'DM_GALLERY_DRAFT_UNAVAILABLE' });
}

function validateScope({ profileId, peerId, friendSinceMs }) {
  if (!id(profileId) || !id(peerId) || profileId === peerId || !Number.isSafeInteger(friendSinceMs) || friendSinceMs <= 0) {
    throw unavailable();
  }
}

function requireAccess({ requireCurrent, signal }) {
  signal?.throwIfAborted();
  if (typeof requireCurrent !== 'function' || requireCurrent() !== true) throw unavailable();
}

function validateClipboardKey(value, name) {
  if (typeof value !== 'string' || value.length > 1024) throw unavailable();
  let decoded;
  try { decoded = JSON.parse(value); } catch { throw unavailable(); }
  if (!Array.isArray(decoded) || decoded.length !== 2 || decoded[0] !== name ||
      !id(decoded[1]) || JSON.stringify(decoded) !== value) throw unavailable();
}

function metadata({ attachmentId, name, bytes, mediaType, kind, pasted, clipboardKey }) {
  if (!id(attachmentId) || typeof name !== 'string' || !name.isWellFormed() || name.trim().length === 0 ||
      name === '.' || name === '..' || /[\/\\\x00-\x1f\x7f\p{Bidi_Control}]/u.test(name) || Buffer.byteLength(name) > 255 ||
      !Number.isSafeInteger(bytes) || bytes <= 0 || bytes > maxFileBytes || typeof pasted !== 'boolean' ||
      !(kind === 'image' && imageTypes.has(mediaType) || kind === 'video' && videoTypes.has(mediaType) ||
        pasted && kind === 'file' && mediaType === 'application/octet-stream') ||
      (!pasted && clipboardKey !== undefined)) throw unavailable();
  if (clipboardKey !== undefined) validateClipboardKey(clipboardKey, name);
  return { attachmentId, name, bytes, mediaType, kind, pasted, ...(clipboardKey !== undefined && { clipboardKey }) };
}

function validateEntries(entries) {
  if (!Array.isArray(entries) || entries.length > maxGalleryFiles) throw unavailable();
  const attachmentIds = new Set(), clipboardKeys = new Set();
  let clipboardBytes = 0;
  for (const { attachmentId, kind, pasted, clipboardKey, bytes } of entries) {
    if (attachmentIds.has(attachmentId) || (kind === 'file' && entries.length !== 1)) throw unavailable();
    attachmentIds.add(attachmentId);
    if (pasted) clipboardBytes += bytes;
    if (clipboardKey !== undefined) {
      if (clipboardKeys.has(clipboardKey)) throw unavailable();
      clipboardKeys.add(clipboardKey);
    }
  }
  if (clipboardBytes > maxFriendsClipboardBytes) throw unavailable();
}

function fileAAD({ profileId, peerId, friendSinceMs }, entry) {
  return Buffer.from(signatureFrame('pawtalk-friends-gallery-draft-v1', profileId, peerId, String(friendSinceMs),
    entry.attachmentId, entry.file, entry.name, String(entry.bytes), entry.mediaType, entry.kind,
    String(entry.pasted), entry.clipboardKey ?? ''));
}

function encode(drafts) {
  return Buffer.from(JSON.stringify({ version: 1, drafts }));
}

async function readDrafts(tx, profileId) {
  const raw = await tx.getState(namespace, profileId);
  if (raw === null) return [];
  if (!Buffer.isBuffer(raw)) throw unavailable();
  try {
    if (raw.length > maxRecordBytes) throw unavailable();
    const saved = JSON.parse(raw.toString('utf8'));
    if (saved?.version !== 1 || !Array.isArray(saved.drafts) || saved.drafts.length > maxDraftFiles) throw unavailable();
    const peers = new Set(), names = new Set();
    const drafts = saved.drafts.map(({ peerId, friendSinceMs, token, entries }) => {
      validateScope({ profileId, peerId, friendSinceMs });
      if (peers.has(peerId) || !tokenId(token) || !Array.isArray(entries) || entries.length < 1 ||
          entries.length > maxGalleryFiles) throw unavailable();
      peers.add(peerId);
      const files = entries.map(input => {
        const { file, key, nonce, blobDigest } = input;
        if (typeof file !== 'string' || !blobName.test(file) || names.has(file) || !id(key) ||
            typeof nonce !== 'string' || !/^[a-f0-9]{24}(?![\s\S])/.test(nonce) || !id(blobDigest)) throw unavailable();
        names.add(file);
        if (names.size > maxDraftFiles) throw unavailable();
        return { ...metadata(input), file, key, nonce, blobDigest };
      });
      validateEntries(files);
      return { peerId, friendSinceMs, token, entries: files };
    });
    const canonical = encode(drafts);
    try {
      if (!canonical.equals(raw)) throw unavailable();
    } finally { canonical.fill(0); }
    return drafts;
  } catch {
    throw unavailable();
  } finally { raw.fill(0); }
}

async function writeDrafts(tx, profileId, drafts) {
  if (drafts.length === 0) {
    await tx.removeState(namespace, profileId);
    return;
  }
  const raw = encode(drafts);
  try {
    if (raw.length > maxRecordBytes) throw unavailable();
    await tx.putState(namespace, profileId, raw);
  } finally { raw.fill(0); }
}

function findCurrent(drafts, { peerId, friendSinceMs }) {
  return drafts.find(draft => draft.peerId === peerId && draft.friendSinceMs === friendSinceMs);
}

async function inspectCiphertext(filePath, bytes) {
  const stat = await fs.lstat(filePath);
  if (!stat.isFile() || stat.nlink !== 1 || stat.size !== bytes + fileTagBytes) throw unavailable();
}

async function project(scope, directory, draft) {
  requireAccess(scope);
  if (!draft) return null;
  for (const entry of draft.entries) {
    requireAccess(scope);
    await inspectCiphertext(path.join(directory, entry.file), entry.bytes);
  }
  requireAccess(scope);
  return { token: draft.token, entries: draft.entries.map(entry => ({ ...metadata(entry), sealed: {
    filePath: path.join(directory, entry.file), plaintextBytes: entry.bytes, key: Buffer.from(entry.key, 'hex'),
    nonce: Buffer.from(entry.nonce, 'hex'), aad: fileAAD(scope, entry), blobDigest: Buffer.from(entry.blobDigest, 'hex'),
  } })) };
}

async function withDraftDirectory(scope, operation) {
  validateScope(scope);
  requireAccess(scope);
  if (typeof scope.storage?.transaction !== 'function' || typeof scope.directory !== 'string' ||
      !path.isAbsolute(scope.directory)) throw unavailable();
  // The trusted profile opener owns the media directory's parent. Keep these
  // ciphertexts beside publicatable media so neither directory scans the other.
  const directory = path.resolve(scope.directory) + '.drafts';
  await fs.mkdir(directory, { mode: 0o700 }).catch(error => { if (error.code !== 'EEXIST') throw error; });
  return withFriendsMediaDirectory(directory, quota => operation(directory, quota), {
    requireCurrent: scope.requireCurrent, signal: scope.signal,
  });
}

async function readScopedDrafts(scope) {
  return scope.storage.transaction(async tx => {
    requireAccess(scope);
    const drafts = await readDrafts(tx, scope.profileId);
    requireAccess(scope);
    return drafts;
  });
}

async function reclaimRetiredDrafts(scope) {
  if (typeof scope.isRetiredEpisode !== 'function') return readScopedDrafts(scope);
  return scope.storage.transaction(async tx => {
    requireAccess(scope);
    const drafts = await readDrafts(tx, scope.profileId);
    const retained = [];
    for (const draft of drafts) {
      requireAccess(scope);
      if (draft.peerId === scope.peerId && draft.friendSinceMs === scope.friendSinceMs ||
          await scope.isRetiredEpisode(tx, draft.peerId, draft.friendSinceMs) !== true) retained.push(draft);
    }
    requireAccess(scope);
    if (retained.length !== drafts.length) await writeDrafts(tx, scope.profileId, retained);
    requireAccess(scope);
    return retained;
  });
}

// Writers and sweepers hold the same directory lock. A send only removes SQL
// references, so the set we observe can over-retain files during a send, but it
// cannot omit a file another local writer is about to publish.
async function sweepDirectory(scope, directory, drafts) {
  const referenced = new Set(drafts.flatMap(draft => draft.entries.map(entry => entry.file)));
  const pending = [];
  let count = 0;
  for await (const item of await fs.opendir(directory)) {
    requireAccess(scope);
    if (++count > maxDraftFiles + maxGalleryFiles || !blobName.test(item.name) || !item.isFile()) throw unavailable();
    if (!referenced.has(item.name)) pending.push(path.join(directory, item.name));
  }
  for (const file of pending) {
    requireAccess(scope);
    await fs.unlink(file);
  }
  if (pending.length) await syncFriendsMediaDirectory(directory);
  requireAccess(scope);
}

function chooseEntries(input, previous) {
  if (!Array.isArray(input) || input.length > maxGalleryFiles) throw unavailable();
  const known = new Map((previous?.entries ?? []).map(entry => [entry.attachmentId, entry]));
  const chosen = Array.from(input, entry => {
    if (!entry || !id(entry.attachmentId)) throw unavailable();
    const saved = known.get(entry.attachmentId);
    if (saved) {
      if (entry.selected !== undefined) throw unavailable();
      return { entry: saved };
    }
    const result = metadata(entry);
    const selected = entry.selected;
    if (typeof selected?.verify !== 'function' || !selected.source || selected.plaintextBytes !== result.bytes ||
        selected.originalName !== result.name || selected.mediaType !== result.mediaType || selected.kind !== result.kind) throw unavailable();
    return { entry: { ...result, file: randomBytes(32).toString('hex') + '.sealed' }, selected };
  });
  validateEntries(chosen.map(({ entry }) => entry));
  return chosen;
}

async function sealEntry(scope, directory, entry, selected) {
  requireAccess(scope);
  await selected.verify();
  requireAccess(scope);
  const file = await fs.open(path.join(directory, entry.file), 'wx+', 0o600);
  let sealed;
  try {
    sealed = await sealFriendsFile(selected.source, file, { plaintextBytes: entry.bytes, aad: fileAAD(scope, entry), signal: scope.signal });
    await selected.verify();
    requireAccess(scope);
    return { ...entry, key: sealed.key.toString('hex'), nonce: sealed.nonce.toString('hex'), blobDigest: sealed.blobDigest.toString('hex') };
  } finally {
    sealed?.key.fill(0);
    await file.close();
  }
}

async function readGalleryDraft(scope) {
  return withDraftDirectory(scope, async directory => {
    const drafts = await readScopedDrafts(scope);
    await sweepDirectory(scope, directory, drafts);
    return project(scope, directory, findCurrent(drafts, scope));
  });
}

async function replaceGalleryDraft(scope, expectedToken, entries) {
  if (expectedToken !== null && !tokenId(expectedToken)) throw unavailable();
  return withDraftDirectory(scope, async (directory, { requireCapacity }) => {
    const drafts = await reclaimRetiredDrafts(scope);
    const previous = findCurrent(drafts, scope);
    if ((previous?.token ?? null) !== expectedToken) throw unavailable();
    const chosen = chooseEntries(entries, previous);
    const others = drafts.filter(draft => draft.peerId !== scope.peerId);
    if (others.reduce((count, draft) => count + draft.entries.length, chosen.length) > maxDraftFiles) throw unavailable();
    await sweepDirectory(scope, directory, drafts);
    const created = chosen.filter(({ selected }) => selected !== undefined);
    if (created.length) await requireCapacity(created.reduce((bytes, { entry }) => bytes + entry.bytes + fileTagBytes, 0));
    let next;
    try {
      const saved = [];
      for (const { entry, selected } of chosen) {
        if (selected) saved.push(await sealEntry(scope, directory, entry, selected));
        else {
          requireAccess(scope);
          await inspectCiphertext(path.join(directory, entry.file), entry.bytes);
          saved.push(entry);
        }
      }
      if (created.length) await syncFriendsMediaDirectory(directory);
      next = saved.length ? { peerId: scope.peerId, friendSinceMs: scope.friendSinceMs,
        token: randomBytes(16).toString('hex'), entries: saved } : null;
      await scope.storage.transaction(async tx => {
        requireAccess(scope);
        const latest = await readDrafts(tx, scope.profileId);
        if ((findCurrent(latest, scope)?.token ?? null) !== expectedToken) throw unavailable();
        const remaining = latest.filter(draft => draft.peerId !== scope.peerId);
        if (next) remaining.push(next);
        await writeDrafts(tx, scope.profileId, remaining);
        requireAccess(scope);
      });
    } finally {
      // The writer may have committed even if it reported failure. Consult the
      // stored references before unlinking, including files from a failed seal.
      try { await sweepDirectory(scope, directory, await readScopedDrafts(scope)); }
      catch { /* Retry cleanup on the next authorized use. */ }
    }
    return project(scope, directory, next);
  });
}

async function consumeGalleryDraft(tx, scope, token) {
  validateScope(scope);
  if (!tokenId(token)) throw unavailable();
  const drafts = await readDrafts(tx, scope.profileId);
  if (findCurrent(drafts, scope)?.token !== token) throw unavailable();
  await writeDrafts(tx, scope.profileId, drafts.filter(draft => draft.peerId !== scope.peerId));
}

async function discardGalleryDraft(scope) {
  return withDraftDirectory(scope, async directory => {
    try {
      await scope.storage.transaction(async tx => {
        requireAccess(scope);
        const drafts = await readDrafts(tx, scope.profileId);
        if (findCurrent(drafts, scope)) {
          await writeDrafts(tx, scope.profileId, drafts.filter(draft => draft.peerId !== scope.peerId));
        }
        requireAccess(scope);
      });
    } finally {
      // Discard must work even when a referenced file cannot be opened.
      // Reclaim only files that a fresh durable read proves unreferenced.
      try { await sweepDirectory(scope, directory, await readScopedDrafts(scope)); }
      catch { /* Retry cleanup on the next authorized use. */ }
    }
    requireAccess(scope);
  });
}

async function sweepGalleryDraftFiles(scope) {
  return withDraftDirectory(scope, async directory => sweepDirectory(scope, directory, await readScopedDrafts(scope)));
}

module.exports = { readGalleryDraft, replaceGalleryDraft, consumeGalleryDraft, discardGalleryDraft, sweepGalleryDraftFiles };
