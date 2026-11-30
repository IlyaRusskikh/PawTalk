'use strict';

const { createHash, randomBytes } = require('node:crypto');

const namespace = 'friends-read-receipt-preferences';
const version = 1;
const modes = ['inherit', 'on', 'off'];
const isProfile = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);

function preferenceKey(profileId, peerId) {
  if (!isProfile(profileId) || (peerId !== null && (!isProfile(peerId) || peerId === profileId))) {
    throw new Error('Invalid Friends read receipt scope');
  }
  return profileId + '.' + (peerId ?? 'global');
}

function validMode(peerId, mode) {
  return modes.includes(mode) && (peerId !== null || mode !== 'inherit');
}

async function readRecord(tx, key, peerId) {
  const record = await tx.getState(namespace, key);
  if (record === null) return peerId === null ? 'on' : 'inherit';
  if (Buffer.isBuffer(record) && record.length === 2 && record[0] === version) {
    const mode = modes[record[1]];
    if (validMode(peerId, mode)) return mode;
  }
  throw new Error('Invalid Friends read receipt preference');
}

async function readFriendsReadReceiptPreference(tx, { profileId, peerId }) {
  return readRecord(tx, preferenceKey(profileId, peerId), peerId);
}

async function writeFriendsReadReceiptPreference(tx, { profileId, peerId, mode }) {
  const key = preferenceKey(profileId, peerId);
  if (!validMode(peerId, mode)) throw new Error('Invalid Friends read receipt mode');
  if (await readRecord(tx, key, peerId) !== mode) {
    await tx.putState(namespace, key, Buffer.from([version, modes.indexOf(mode)]));
    await tx.putState(namespace, key + '.change', randomBytes(16));
  }
  return mode;
}

async function resolveFriendsReadReceiptPreference(tx, { profileId, peerId }) {
  const dialog = await readFriendsReadReceiptPreference(tx, { profileId, peerId });
  if (peerId === null) return dialog;
  // A corrupt global setting must not allow a disclosure even through a stored override.
  const global = await readFriendsReadReceiptPreference(tx, { profileId, peerId: null });
  return dialog === 'inherit' ? global : dialog;
}

async function readFriendsReadReceiptAuthorization(tx, { profileId, peerId }) {
  if (peerId === null) throw new Error('Read receipt authorization requires a conversation');
  const dialog = await readFriendsReadReceiptPreference(tx, { profileId, peerId });
  const global = await readFriendsReadReceiptPreference(tx, { profileId, peerId: null });
  if ((dialog === 'inherit' ? global : dialog) !== 'on') return null;
  const globalChange = await readPolicyChange(tx, profileId, null);
  const dialogChange = await readPolicyChange(tx, profileId, peerId);
  // The dialog revision also records transitions into and out of inheritance.
  const stamp = createHash('sha256').update(profileId + peerId)
    .update(Buffer.of(dialog === 'inherit' ? 0 : 1)).update(dialogChange);
  if (dialog === 'inherit') stamp.update(globalChange);
  return stamp.digest('hex');
}

async function readPolicyChange(tx, profileId, peerId) {
  const change = await tx.getState(namespace, preferenceKey(profileId, peerId) + '.change');
  if (change === null) return Buffer.of(0);
  if (!Buffer.isBuffer(change) || change.length !== 16) throw new Error('Invalid Friends read receipt policy change');
  return Buffer.concat([Buffer.of(1), change]);
}

module.exports = {
  readFriendsReadReceiptPreference,
  writeFriendsReadReceiptPreference,
  resolveFriendsReadReceiptPreference,
  readFriendsReadReceiptAuthorization,
};
