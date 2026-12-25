'use strict';

const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { readDMFileGallery, dmFileManifestDigest } = require('./dm-file-envelope.cjs');
const { projectFriendsGalleryDescriptor } = require('./friends-history-attachment-transfer.cjs');

const groups = 'in-file-group';
const members = 'in-file-group-member';
const maxGroupRecordBytes = 8 * 1024;
const id = value => typeof value === 'string' && value.length === 64 && /^[0-9a-f]{64}$/.test(value);
const invalid = () => Object.assign(new Error('Incoming Friends attachment group binding mismatch'),
  { code: 'DM_INCOMING_FILE_GROUP_INVALID' });

function memberScope({ address, messageId, manifestDigest, group: input }) {
  const { senderProfileId, senderDeviceId, recipientProfileId } = copyDMAddress(address);
  return fileGroupScope({ senderProfileId, senderDeviceId, recipientProfileId, messageId, manifestDigest, group: input });
}

function fileGroupScope({ senderProfileId, senderDeviceId, recipientProfileId, messageId, manifestDigest, group: input }) {
  if (![senderProfileId, senderDeviceId, recipientProfileId, messageId, manifestDigest].every(id) ||
      senderProfileId === recipientProfileId) throw invalid();
  const group = input === undefined ? undefined : readDMFileGallery(input);
  if (group && (group.members[group.index].messageId !== messageId || group.members[group.index].manifestDigest !== manifestDigest)) {
    throw invalid();
  }
  return { pair: `${recipientProfileId}.${senderProfileId}`, senderProfileId, senderDeviceId, recipientProfileId, messageId, group };
}

function archiveScope(manifest, group) {
  const { originProfileId: senderProfileId, originDeviceId: senderDeviceId, peerProfileId: recipientProfileId, messageId } = manifest.file;
  return fileGroupScope({ senderProfileId, senderDeviceId, recipientProfileId, messageId,
    manifestDigest: dmFileManifestDigest(manifest), group });
}

function groupRecord(senderDeviceId, group) {
  const { groupId, members, captionDigest, caption } = group;
  // Only the first member can carry a caption. A group can be pinned before
  // that member arrives, so retain the digest without manufacturing a caption.
  const descriptor = caption === undefined ? { groupId, index: 1, members, captionDigest }
    : { groupId, index: 0, members, captionDigest, caption };
  return { version: 1, senderDeviceId, descriptor };
}

async function readGroup(tx, key) {
  const raw = await tx.getState(groups, key);
  if (raw === null) return null;
  let canonical;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > maxGroupRecordBytes) throw invalid();
    const saved = JSON.parse(raw.toString('utf8'));
    if (saved?.version !== 1 || !id(saved.senderDeviceId)) throw invalid();
    const group = readDMFileGallery(saved.descriptor);
    canonical = Buffer.from(JSON.stringify(groupRecord(saved.senderDeviceId, group)));
    if (!raw.equals(canonical)) throw invalid();
    return { senderDeviceId: saved.senderDeviceId, group };
  } catch {
    throw invalid();
  } finally {
    if (Buffer.isBuffer(raw)) raw.fill(0);
    canonical?.fill(0);
  }
}

async function readMembership(tx, pair, messageId) {
  const raw = await tx.getState(members, `${pair}.${messageId}`);
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length !== 32) throw invalid();
    return raw.toString('hex');
  } finally {
    if (Buffer.isBuffer(raw)) raw.fill(0);
  }
}

async function hasDMIncomingFileGroupMember(tx, { senderProfileId, recipientProfileId }, messageId) {
  return await readMembership(tx, `${recipientProfileId}.${senderProfileId}`, messageId) !== null;
}

async function checkGroup(tx, scope, saved, allowMissingCaption) {
  const { pair, senderDeviceId, group } = scope;
  if (!saved || saved.senderDeviceId !== senderDeviceId || saved.group.groupId !== group.groupId ||
      saved.group.captionDigest !== group.captionDigest || JSON.stringify(saved.group.members) !== JSON.stringify(group.members) ||
      (group.caption !== undefined && saved.group.caption !== group.caption &&
        (!allowMissingCaption || saved.group.caption !== undefined))) throw invalid();
  for (const { messageId } of group.members) {
    if (await readMembership(tx, pair, messageId) !== group.groupId) throw invalid();
  }
}

async function writeGroup(tx, method, key, senderDeviceId, group) {
  const bytes = Buffer.from(JSON.stringify(groupRecord(senderDeviceId, group)));
  try { await tx[method](groups, key, bytes); } finally { bytes.fill(0); }
}

// Run in the authenticated file reservation writer. Reserve every message ID
// together, but let each file's own history row determine whether it arrived.
// A conflict throws before the caller can commit the Signal state or file.
async function stageGroup(tx, scope, hasLocalAttachment) {
  const { pair, senderDeviceId, messageId, group } = scope;
  if (!group) {
    if (await readMembership(tx, pair, messageId) !== null) throw invalid();
    return;
  }

  const key = `${pair}.${group.groupId}`;
  const saved = await readGroup(tx, key);
  if (saved) {
    await checkGroup(tx, scope, saved, true);
    if (group.caption !== undefined && saved.group.caption === undefined) {
      await writeGroup(tx, 'putState', key, senderDeviceId, group);
    }
    return;
  }

  for (const member of group.members) {
    if (await readMembership(tx, pair, member.messageId) !== null || await hasLocalAttachment(member.messageId)) throw invalid();
  }
  await writeGroup(tx, 'insertState', key, senderDeviceId, group);
  const pointer = Buffer.from(group.groupId, 'hex');
  try {
    for (const member of group.members) await tx.insertState(members, `${pair}.${member.messageId}`, pointer);
  } finally {
    pointer.fill(0);
  }
}

function stageDMIncomingFileGroup(tx, input) {
  const scope = memberScope(input);
  return stageGroup(tx, scope, messageId => tx.hasIncomingFileHistoryBinding({
    profileId: scope.recipientProfileId, peerId: scope.senderProfileId, messageId,
  }));
}

function stageArchivedFriendsFileGroup(tx, { manifest, group }, hasLocalAttachment) {
  return stageGroup(tx, archiveScope(manifest, group), hasLocalAttachment);
}

// History publication and offline reads never accept a v4 file merely because
// its envelope decodes. They also need the exact protected group reservation.
async function verifyGroup(tx, scope) {
  const { pair, messageId, group } = scope;
  if (!group) {
    if (await readMembership(tx, pair, messageId) !== null) throw invalid();
    return;
  }
  await checkGroup(tx, scope, await readGroup(tx, `${pair}.${group.groupId}`), false);
}

function verifyDMIncomingFileGroup(tx, input) {
  return verifyGroup(tx, memberScope(input));
}

function verifyArchivedFriendsFileGroup(tx, { manifest, group }) {
  return verifyGroup(tx, archiveScope(manifest, group));
}

async function verifyArchivedFriendsPreviewGallery(tx, { senderProfileId, senderDeviceId,
  recipientProfileId, messageId, manifestDigest, group }) {
  if (![senderProfileId, senderDeviceId, recipientProfileId, messageId, manifestDigest].every(id) ||
      senderProfileId === recipientProfileId) throw invalid();
  const pair = `${recipientProfileId}.${senderProfileId}`;
  const groupId = await readMembership(tx, pair, messageId);
  if (groupId === null) return;
  const saved = await readGroup(tx, `${pair}.${groupId}`);
  if (!saved) throw invalid();
  const index = saved.group.members.findIndex(member => member.messageId === messageId);
  if (!group || saved.senderDeviceId !== senderDeviceId || index < 0 ||
      saved.group.members[index].manifestDigest !== manifestDigest) throw invalid();
  const projected = projectFriendsGalleryDescriptor({ ...saved.group, index,
    ...(index !== 0 && { caption: undefined }) });
  if (JSON.stringify(projected) !== JSON.stringify(group)) throw invalid();
}

module.exports = { stageDMIncomingFileGroup, verifyDMIncomingFileGroup, hasDMIncomingFileGroupMember,
  stageArchivedFriendsFileGroup, verifyArchivedFriendsFileGroup, verifyArchivedFriendsPreviewGallery };
