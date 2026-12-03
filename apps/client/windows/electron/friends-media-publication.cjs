'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');

const namespace = 'friends-media-publication';
const profilePattern = /^[0-9a-f]{64}(?![\s\S])/;
const stagePattern = /^(received-)?[0-9a-f]{64}\.pending(?![\s\S])/;
const finalPattern = /^(received-)?[0-9a-f]{64}\.sealed(?![\s\S])/;
const maxGalleryFiles = 10;

function integrityError() {
  return Object.assign(new Error('Friends media publication could not be reconciled'), { code: 'DM_FILE_PUBLICATION_INTEGRITY' });
}

function checkProfile(profileId) {
  if (typeof profileId !== 'string' || !profilePattern.test(profileId)) throw integrityError();
}

function validateNames({ stage, final } = {}) {
  const stageName = typeof stage === 'string' && stagePattern.exec(stage);
  const finalName = typeof final === 'string' && finalPattern.exec(final);
  if (!stageName || !finalName || stageName[1] !== finalName[1]) throw integrityError();
  return { stage, final };
}

function publication(profileId, names, committed) {
  checkProfile(profileId);
  if (typeof committed !== 'boolean') throw integrityError();
  if (Array.isArray(names)) {
    if (names.length < 2 || names.length > maxGalleryFiles) throw integrityError();
    const files = Array.from(names, validateNames);
    if (new Set(files.map(item => item.stage)).size !== files.length ||
        new Set(files.map(item => item.final)).size !== files.length) throw integrityError();
    return { version: 2, profileId, files, committed };
  }
  const { stage, final } = validateNames(names);
  return { version: 1, profileId, stage, final, committed };
}

function encode(record) {
  return Buffer.from(JSON.stringify(record));
}

async function readFriendsMediaPublication(tx, profileId) {
  checkProfile(profileId);
  const bytes = await tx.getState(namespace, profileId);
  if (bytes === null) return null;
  if (!Buffer.isBuffer(bytes) || bytes.length > 4096) throw integrityError();
  let decoded;
  try {
    decoded = JSON.parse(bytes.toString('utf8'));
  } catch {
    throw integrityError();
  }
  const names = decoded?.version === 2 ? decoded.files : decoded;
  const record = publication(profileId, names ?? undefined, decoded?.committed);
  if (!bytes.equals(encode(record))) throw integrityError();
  return record;
}

function sameSlot(slot, expected) {
  return slot !== null && encode(slot).equals(encode(expected));
}

async function beginFriendsMediaPublication(storage, profileId, names) {
  const record = publication(profileId, names, false);
  await storage.transaction(async tx => {
    if (await readFriendsMediaPublication(tx, profileId) !== null) throw integrityError();
    await tx.putState(namespace, profileId, encode(record));
  });
}

async function commitFriendsMediaPublication(tx, profileId, names) {
  const record = publication(profileId, names, false);
  if (!sameSlot(await readFriendsMediaPublication(tx, profileId), record)) throw integrityError();
  await tx.putState(namespace, profileId, encode({ ...record, committed: true }));
}

function pathStat(file) {
  return fs.lstat(file, { bigint: true }).catch(error => {
    if (error.code === 'ENOENT') return null;
    throw error;
  });
}

async function requireAbsentFriendsMediaNames(directory, names) {
  const { stage, final } = validateNames(names);
  if (typeof directory !== 'string' || !path.isAbsolute(directory) || !(await fs.lstat(directory)).isDirectory()) {
    throw integrityError();
  }
  if (await pathStat(path.join(directory, stage)) || await pathStat(path.join(directory, final))) {
    throw Object.assign(new Error('Friends media publication name already exists'), { code: 'EEXIST' });
  }
}

async function regularFile(file) {
  const stat = await pathStat(file);
  if (stat && (!stat.isFile() || stat.ino === 0n)) throw integrityError();
  return stat;
}

function sameFile(expected, actual) {
  return expected !== null && actual !== null && expected.dev === actual.dev && expected.ino === actual.ino;
}

async function syncFriendsMediaDirectory(directory) {
  // Node can flush the publication directory on supported Linux filesystems.
  // The NTFS directory-entry power-loss guarantee needs separate evidence.
  if (process.platform !== 'linux') return;
  const handle = await fs.open(directory, 'r');
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

// Caller serializes publication, recovery and deletion in the private media
// directory. Each stage is a fresh absent name before it enters the journal.
async function reconcileFriendsMediaPublication({ storage, profileId, directory, requireCurrent, signal }) {
  if (typeof directory !== 'string' || !path.isAbsolute(directory) || typeof requireCurrent !== 'function') throw integrityError();
  function check() {
    signal?.throwIfAborted();
    if (requireCurrent() !== true) {
      throw Object.assign(new Error('Friends media storage authorization expired'), { code: 'DM_FILE_STORAGE_UNAVAILABLE' });
    }
  }
  check();
  const slot = await storage.transaction(tx => readFriendsMediaPublication(tx, profileId));
  check();
  if (slot === null) return false;
  if (!(await fs.lstat(directory)).isDirectory()) throw integrityError();
  const witnesses = [];
  for (const names of slot.files ?? [slot]) {
    const stagePath = path.join(directory, names.stage);
    const finalPath = path.join(directory, names.final);
    const stage = await regularFile(stagePath);
    const final = await regularFile(finalPath);
    check();
    if ((slot.committed ? stage : final) && !sameFile(stage, final)) throw integrityError();
    witnesses.push({ stagePath, finalPath, stage, final });
  }
  for (const { stagePath, finalPath, stage, final } of witnesses) {
    if (!slot.committed && final) {
      if (!sameFile(final, await regularFile(finalPath)) || !sameFile(stage, await regularFile(stagePath))) throw integrityError();
      check();
      await fs.unlink(finalPath);
      // Preserve the staging link as ownership evidence until supported
      // filesystems have flushed the removal of the uncommitted final name.
      await syncFriendsMediaDirectory(directory);
    }
    if (stage) {
      if (!sameFile(stage, await regularFile(stagePath))) throw integrityError();
      if (slot.committed && !sameFile(final, await regularFile(finalPath))) throw integrityError();
      check();
      await fs.unlink(stagePath);
    }
  }
  await syncFriendsMediaDirectory(directory);
  await storage.transaction(async tx => {
    check();
    if (!sameSlot(await readFriendsMediaPublication(tx, profileId), slot)) throw integrityError();
    check();
    await tx.removeState(namespace, profileId);
    check();
  });
  return true;
}

module.exports = {
  readFriendsMediaPublication, beginFriendsMediaPublication, commitFriendsMediaPublication, reconcileFriendsMediaPublication,
  requireAbsentFriendsMediaNames, syncFriendsMediaDirectory, maxGalleryFiles,
};
