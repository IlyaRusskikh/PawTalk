'use strict';

const { randomBytes } = require('node:crypto');
const { constants } = require('node:fs');
const fs = require('node:fs/promises');
const path = require('node:path');
const { inspectImage } = require('../../../../shared/image.mjs');
const { inspectLocalFriendsGIF, isFriendsGIFFile, maxLocalFriendsGIFBytes } = require('../../../../shared/friends-local-gif.mjs');
const { maxFileBytes, readVerifiedFriendsFile } = require('./friends-file-crypto.cjs');
const { isFriendsVideoFile, isFriendsVideoMedia, isFriendsVoiceFile, isFriendsVoiceMedia, maxVoiceBytes } = require('./friends-file-media.cjs');
const { friendsFileReadOptions, readFriendsFileManifest } = require('./friends-file-manifest.cjs');
const { outgoingFriendsMediaDescriptor, receivedFriendsMediaDescriptor } = require('./friends-media-descriptor.cjs');
const { withFriendsMediaDirectory } = require('./friends-media-quota.cjs');
const { maxArchivedAttachmentBytes, useArchivedFriendsAttachment } = require('./friends-history-attachment-transfer.cjs');
const { beginFriendsMediaPublication, reconcileFriendsMediaPublication, requireAbsentFriendsMediaNames,
  syncFriendsMediaDirectory } = require('./friends-media-publication.cjs');

const exportBlockBytes = 1024 * 1024;
const maxPreviewBytes = 16 * 1024 * 1024;
const maxThumbnailSourceBytes = 2 * 1024 * 1024;
const maxThumbnailSourcePixels = 4 * 1024 * 1024;
const thumbnailEdge = 288;
const maxFriendsThumbnailBytes = 384 * 1024;

function integrityError() {
  return Object.assign(new Error('Received Friends file failed verification'), { code: 'DM_FILE_RECEIVED_INTEGRITY' });
}

function checkCurrent(requireCurrent, signal, transferSignal) {
  signal?.throwIfAborted();
  transferSignal?.throwIfAborted();
  if (requireCurrent() !== true) {
    throw Object.assign(new Error('Friends file storage authorization expired'), { code: 'DM_FILE_STORAGE_UNAVAILABLE' });
  }
}

function sameFile(left, right) {
  return left.isFile() && right.isFile() && left.dev === right.dev && left.ino === right.ino;
}

async function verifyFile(handle, manifest, requireCurrent, signal, consume = () => {}) {
  const check = () => checkCurrent(requireCurrent, signal);
  check();
  const options = friendsFileReadOptions(manifest);
  const source = {
    async stat() {
      check();
      const result = await handle.stat();
      check();
      return result;
    },
    async read(...args) {
      check();
      const result = await handle.read(...args);
      check();
      return result;
    },
  };
  try {
    await readVerifiedFriendsFile(source, options, (bytes, range) => {
      check();
      consume(bytes, range);
    }, { signal });
    check();
  } finally {
    options.key.fill(0);
  }
}

async function useExistingFile(file, use) {
  let named;
  try {
    named = await fs.lstat(file, { bigint: true });
  } catch (error) {
    if (error.code === 'ENOENT') return false;
    throw error;
  }
  if (!named.isFile()) throw integrityError();
  const handle = await fs.open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0) | (constants.O_NONBLOCK ?? 0));
  try {
    if (!sameFile(named, await handle.stat({ bigint: true }))) throw integrityError();
    await use(handle);
    if (!sameFile(named, await fs.lstat(file, { bigint: true }))) throw integrityError();
    return true;
  } finally {
    await handle.close();
  }
}

async function readSealedFriendsFileForHistory({ directory, address, manifest, direction, requireCurrent }) {
  const check = () => checkCurrent(requireCurrent);
  check();
  if (!path.isAbsolute(directory) || !(await fs.lstat(directory)).isDirectory() ||
      manifest.ciphertextBytes > maxArchivedAttachmentBytes) throw integrityError();
  const descriptor = direction === 'outgoing' ? outgoingFriendsMediaDescriptor(manifest) : receivedFriendsMediaDescriptor(address, manifest);
  const sealed = Buffer.alloc(manifest.ciphertextBytes);
  let ready = false;
  try {
    if (!await useExistingFile(path.join(directory, descriptor.name), async handle => {
      for (let offset = 0; offset < sealed.length;) {
        check();
        const { bytesRead } = await handle.read(sealed, offset, sealed.length - offset, offset);
        if (bytesRead <= 0) throw integrityError();
        offset += bytesRead;
      }
      if ((await handle.stat()).size !== sealed.length) throw integrityError();
      await useArchivedFriendsAttachment(sealed, manifest, () => {}, requireCurrent);
    })) throw integrityError();
    check();
    ready = true;
    return sealed;
  } finally {
    if (!ready) sealed.fill(0);
  }
}

async function writeBytes(handle, bytes, position, check) {
  for (let written = 0; written < bytes.length;) {
    check();
    const { bytesWritten } = await handle.write(bytes, written, bytes.length - written, position + written);
    check();
    if (!Number.isInteger(bytesWritten) || bytesWritten < 1 || bytesWritten > bytes.length - written) {
      throw integrityError();
    }
    written += bytesWritten;
  }
}

// The caller owns the profile media lease, protects the directory and its
// ancestors, and supplies an already authenticated address and manifest.
// download awaits each consume call. It resolves only after a complete stream.
// Publication retains ciphertext alone. The caller records its own durable
// inbox state and receipt after this function returns successfully.
async function persistReceivedFriendsFile({ directory, address: input, manifest: rawManifest,
  signal, requireCurrent, download, confirmVisible, storage, finalize, maxMediaBytes }) {
  if (!path.isAbsolute(directory) || typeof requireCurrent !== 'function' || typeof download !== 'function') {
    throw new TypeError('Invalid received Friends file storage inputs');
  }
  const manifest = readFriendsFileManifest(rawManifest);
  const descriptor = receivedFriendsMediaDescriptor(input, manifest);
  // A receiver may never have sent a file, so its private media directory may
  // not exist yet. The trusted profile opener owns the parent; do not create
  // missing ancestors or follow a pre-existing final symlink.
  checkCurrent(requireCurrent, signal);
  await fs.mkdir(directory, { mode: 0o700 }).catch(error => { if (error.code !== 'EEXIST') throw error; });
  checkCurrent(requireCurrent, signal);
  return withFriendsMediaDirectory(directory, async ({ requireCapacity }) => {
    const profileId = input.recipientProfileId;
    const publicationScope = storage && { storage, directory, profileId, requireCurrent, signal };
    if (publicationScope) {
      if (typeof finalize !== 'function') throw integrityError();
      await reconcileFriendsMediaPublication(publicationScope);
    }
    try {
      await confirmVisible?.();
      const publication = await publishReceivedFriendsFile({ directory, descriptor, manifest, requireCurrent, signal, download,
        requireCapacity, confirmVisible, publicationScope });
      return await finalize?.(publication);
    } finally {
      if (publicationScope) await reconcileFriendsMediaPublication(publicationScope).catch(() => {});
    }
  }, { requireCurrent, signal, maxBytes: maxMediaBytes });
}

async function publishReceivedFriendsFile({ directory, descriptor, manifest, requireCurrent, signal, download,
  requireCapacity, confirmVisible, publicationScope }) {
  const { ciphertextBytes, name } = descriptor;
  const final = path.join(directory, name);
  checkCurrent(requireCurrent, signal);
  if (!(await fs.lstat(directory)).isDirectory()) throw integrityError();
  const verify = handle => verifyFile(handle, manifest, requireCurrent, signal);
  if (await useExistingFile(final, verify)) {
    await syncFriendsMediaDirectory(directory);
    checkCurrent(requireCurrent, signal);
    return;
  }
  await requireCapacity(ciphertextBytes);
  checkCurrent(requireCurrent, signal);
  const publication = { stage: `received-${randomBytes(32).toString('hex')}.pending`, final: name };
  const staging = path.join(directory, publication.stage);
  if (publicationScope) {
    await requireAbsentFriendsMediaNames(directory, publication);
    checkCurrent(requireCurrent, signal);
    await beginFriendsMediaPublication(publicationScope.storage, publicationScope.profileId, publication);
  }
  checkCurrent(requireCurrent, signal);
  const stage = await fs.open(staging, 'wx+', 0o600);
  try {
    let received = 0;
    checkCurrent(requireCurrent, signal);
    await download({
      offset: 0, ciphertextBytes, signal,
      async consume(bytes, transferSignal) {
        checkCurrent(requireCurrent, signal, transferSignal);
        if (!Buffer.isBuffer(bytes) || bytes.length === 0 || bytes.length > ciphertextBytes - received) {
          throw integrityError();
        }
        await writeBytes(stage, bytes, received, () => checkCurrent(requireCurrent, signal, transferSignal));
        received += bytes.length;
      },
    });
    if (received !== ciphertextBytes) throw integrityError();
    await verifyFile(stage, manifest, requireCurrent, signal);
    await stage.sync();
    await confirmVisible?.();
    checkCurrent(requireCurrent, signal);
    try {
      await fs.link(staging, final);
    } catch (error) {
      if (publicationScope || error.code !== 'EEXIST' || !await useExistingFile(final, verify)) throw error;
    }
    await syncFriendsMediaDirectory(directory);
  } finally {
    try {
      await stage.close();
    } finally {
      // Keep the hard-link witness for the durable journal after publication.
      if (!publicationScope) await fs.unlink(staging).catch(() => {});
    }
  }
  checkCurrent(requireCurrent, signal);
  return publicationScope ? publication : undefined;
}

// Read the verified content into bounded main-process memory before creating
// an explicit user destination. No plaintext staging file is created.
async function saveReceivedFriendsFile({ directory, address, manifest: rawManifest, destination,
  requireCurrent, withCurrent, signal, protectedRoot = directory, sealed }) {
  if (!path.isAbsolute(directory) || !path.isAbsolute(destination) || typeof requireCurrent !== 'function' ||
      typeof withCurrent !== 'function') throw new TypeError('Invalid received Friends file export inputs');
  const manifest = readFriendsFileManifest(rawManifest);
  const file = sealed === undefined ? path.join(directory, receivedFriendsMediaDescriptor(address, manifest).name) : null;
  const check = () => checkCurrent(requireCurrent, signal);
  check();
  if (file && !(await fs.lstat(directory)).isDirectory()) throw integrityError();
  const mediaRoot = await fs.realpath(protectedRoot);
  const parent = await fs.realpath(path.dirname(destination));
  const relative = path.relative(mediaRoot, parent);
  if (relative === '' || (!path.isAbsolute(relative) && relative !== '..' && !relative.startsWith('..' + path.sep))) {
    throw integrityError();
  }
  check();
  const bytes = Buffer.alloc(manifest.file.plaintextBytes);
  try {
    const consume = (block, { offset }) => block.copy(bytes, offset);
    if (file === null) await useArchivedFriendsAttachment(sealed, manifest, consume, requireCurrent, signal);
    else if (!await useExistingFile(file, handle => verifyFile(handle, manifest, requireCurrent, signal, consume))) throw integrityError();
    check();
    let saved = false;
    await withCurrent(async () => {
      if (saved) throw integrityError();
      check();
      if (await fs.realpath(path.dirname(destination)) !== parent) throw integrityError();
      check();
      const target = await fs.open(destination, 'wx', 0o600);
      let identity;
      let synced = false;
      try {
        identity = await target.stat({ bigint: true });
        if (!identity.isFile()) throw integrityError();
        check();
        for (let offset = 0; offset < bytes.length; offset += exportBlockBytes) {
          await writeBytes(target, bytes.subarray(offset, offset + exportBlockBytes), offset, check);
        }
        await target.sync();
        check();
        synced = true;
      } finally {
        if (!synced && identity?.isFile()) await target.truncate(0).catch(() => {});
        try {
          await target.close();
        } finally {
          if (!synced && identity?.isFile()) {
            // The destination may have been replaced after our exclusive open.
            const named = await fs.lstat(destination, { bigint: true }).catch(() => null);
            if (named && sameFile(identity, named)) await fs.unlink(destination).catch(() => {});
          }
        }
      }
      saved = true;
    });
    if (!saved) {
      throw Object.assign(new Error('Friends file storage authorization expired'), { code: 'DM_FILE_STORAGE_UNAVAILABLE' });
    }
    return true;
  } finally {
    bytes.fill(0);
  }
}

async function previewReceivedFriendsFile({ directory, address, manifest: rawManifest, requireCurrent, signal, direction, sealed }) {
  if (!path.isAbsolute(directory) || typeof requireCurrent !== 'function') {
    throw new TypeError('Invalid received Friends file preview inputs');
  }
  const manifest = readFriendsFileManifest(rawManifest);
  // Direction is resolved with the protected history locator by the caller.
  const descriptor = sealed !== undefined ? null :
    direction === 'outgoing' ? outgoingFriendsMediaDescriptor(manifest) : receivedFriendsMediaDescriptor(address, manifest);
  const check = () => checkCurrent(requireCurrent, signal);
  check();
  const { kind, mediaType, plaintextBytes, originalName } = manifest.file;
  const gif = isFriendsGIFFile(kind, mediaType, originalName);
  if ((kind === 'voice' && !isFriendsVoiceMedia(mediaType)) || (kind === 'video' && !isFriendsVideoMedia(mediaType))) return null;
  const maximum = gif ? maxLocalFriendsGIFBytes : kind === 'voice' ? maxVoiceBytes : kind === 'video' ? maxFileBytes : maxPreviewBytes;
  if (plaintextBytes === 0 || plaintextBytes > maximum) return null;
  if (descriptor && !(await fs.lstat(directory)).isDirectory()) throw integrityError();
  const bytes = new ArrayBuffer(manifest.file.plaintextBytes);
  const content = Buffer.from(bytes);
  let ready = false;
  try {
    const consume = (block, { offset }) => block.copy(content, offset);
    if (!descriptor) await useArchivedFriendsAttachment(sealed, manifest, consume, requireCurrent, signal);
    else if (!await useExistingFile(path.join(directory, descriptor.name),
      handle => verifyFile(handle, manifest, requireCurrent, signal, consume))) throw integrityError();
    check();
    if (gif) {
      if (!inspectLocalFriendsGIF(content)) return null;
      check();
      ready = true;
      return { kind: 'gif', mediaType: 'image/gif', bytes };
    }
    if (kind === 'voice' || kind === 'video') {
      const matches = kind === 'voice' ? isFriendsVoiceFile : isFriendsVideoFile;
      if (!matches(content, mediaType)) return null;
      ready = true;
      return { kind, mediaType, bytes };
    }
    const image = inspectImage(content);
    if (!image) return null;
    ready = true;
    return { mediaType: image.mime, bytes };
  } finally {
    if (!ready) content.fill(0);
  }
}

async function thumbnailReceivedFriendsFile(input, nativeImage, thumbnailVideo) {
  const manifest = readFriendsFileManifest(input.manifest);
  const { kind, plaintextBytes } = manifest.file;
  if (plaintextBytes > maxThumbnailSourceBytes || (kind !== 'image' &&
      (kind !== 'video' || typeof thumbnailVideo !== 'function'))) return null;
  const original = await previewReceivedFriendsFile({ ...input, manifest });
  if (!original) return null;
  const content = Buffer.from(original.bytes);
  let encoded;
  try {
    checkCurrent(input.requireCurrent, input.signal);
    if (kind === 'video') {
      const { requireCurrent, signal } = input;
      const frame = await thumbnailVideo({ bytes: original.bytes, mediaType: original.mediaType, requireCurrent, signal });
      const png = frame?.bytes instanceof ArrayBuffer ? Buffer.from(frame.bytes) : null;
      let accepted = false;
      try {
        checkCurrent(requireCurrent, signal);
        if (frame?.mediaType !== 'image/png' || !png?.length || png.length > maxFriendsThumbnailBytes) return null;
        const raster = inspectImage(png);
        if (raster?.mime !== 'image/png' || raster.width > thumbnailEdge || raster.height > thumbnailEdge) return null;
        accepted = true;
        return frame;
      } finally {
        if (!accepted) png?.fill(0);
      }
    }
    const raster = inspectImage(content);
    if (!raster || raster.width * raster.height > maxThumbnailSourcePixels) return null;
    const image = nativeImage.createFromBuffer(content);
    const { width, height } = image.getSize();
    if (image.isEmpty() || width <= 0 || height <= 0 || width * height > maxThumbnailSourcePixels) return null;
    const resized = Math.max(width, height) <= thumbnailEdge ? image : image.resize(width >= height ?
      { width: thumbnailEdge } : { height: thumbnailEdge });
    if (resized.isEmpty()) return null;
    encoded = resized.toPNG();
    checkCurrent(input.requireCurrent, input.signal);
    if (!encoded.length || encoded.length > maxFriendsThumbnailBytes) return null;
    return { mediaType: 'image/png', bytes: Uint8Array.from(encoded).buffer };
  } finally {
    content.fill(0);
    encoded?.fill(0);
  }
}

module.exports = { persistReceivedFriendsFile, previewReceivedFriendsFile, saveReceivedFriendsFile,
  thumbnailReceivedFriendsFile, readSealedFriendsFileForHistory, maxFriendsThumbnailBytes };
