'use strict';

const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { readDMFileGallery } = require('./dm-file-envelope.cjs');

const groups = 'in-file-group';
const members = 'in-file-group-member';
const maxGroupRecordBytes = 8 * 1024;
const id = value => typeof value === 'string' && value.length === 64 && /^[0-9a-f]{64}$/.test(value);
const invalid = () => Object.assign(new Error('Incoming Friends attachment group binding mismatch'),
  { code: 'DM_INCOMING_FILE_GROUP_INVALID' });

function memberScope({ address, messageId, manifestDigest, group: input }) {
  const { senderProfileId, senderDeviceId, recipientProfileId } = copyDMAddress(address);
  if (senderProfileId === recipientProfileId || !id(messageId) || !id(manifestDigest)) throw invalid();
  const group = input === undefined ? undefined : readDMFileGallery(input);
  if (group && (group.members[group.index].messageId !== messageId || group.members[group.index].manifestDigest !== manifestDigest)) {
    throw invalid();
  }
  return { pair: `${recipientProfileId}.${senderProfileId}`, senderProfileId, senderDeviceId, recipientProfileId, messageId, group };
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
async function stageDMIncomingFileGroup(tx, input) {
  const scope = memberScope(input);
  const { pair, senderProfileId, senderDeviceId, recipientProfileId, messageId, group } = scope;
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
    if (await readMembership(tx, pair, member.messageId) !== null || await tx.readIncomingFileLocator({
      profileId: recipientProfileId, peerId: senderProfileId, messageId: member.messageId,
    }) !== null) throw invalid();
  }
  await writeGroup(tx, 'insertState', key, senderDeviceId, group);
  const pointer = Buffer.from(group.groupId, 'hex');
  try {
    for (const member of group.members) await tx.insertState(members, `${pair}.${member.messageId}`, pointer);
  } finally {
    pointer.fill(0);
  }
}

// History publication and offline reads never accept a v4 file merely because
// its envelope decodes. They also need the exact protected group reservation.
async function verifyDMIncomingFileGroup(tx, input) {
  const scope = memberScope(input);
  const { pair, messageId, group } = scope;
  if (!group) {
    if (await readMembership(tx, pair, messageId) !== null) throw invalid();
    return;
  }
  await checkGroup(tx, scope, await readGroup(tx, `${pair}.${group.groupId}`), false);
}

module.exports = { stageDMIncomingFileGroup, verifyDMIncomingFileGroup };
