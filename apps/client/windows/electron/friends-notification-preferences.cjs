'use strict';

const namespace = 'friends-notification-preferences';
const version = 1;
const muteOffset = 3;
const recordLength = muteOffset + 8;
const maximumDateMs = 8_640_000_000_000_000;
const profilePattern = /^[a-f0-9]{64}$/;
const modes = ['inherit', 'all', 'silent', 'off'];
const previews = ['inherit', 'generic', 'name', 'full'];
const muteDurations = { hour: 60 * 60_000, day: 24 * 60 * 60_000 };

const isProfile = value => typeof value === 'string' && profilePattern.test(value);

function validChoices(peerId, mode, preview) {
  return modes.includes(mode) && previews.includes(preview) &&
    (peerId !== null || (mode !== 'inherit' && preview !== 'inherit'));
}

function validTime(value) {
  return Number.isSafeInteger(value) && value > 0 && value <= maximumDateMs;
}

function readNotificationRequest(input, setting) {
  if (!input || typeof input !== 'object' || Array.isArray(input) || !Object.hasOwn(input, 'peerId') ||
      Reflect.ownKeys(input).length !== (setting ? 4 : 1)) return null;
  const { peerId } = input;
  if (peerId !== null && !isProfile(peerId)) return null;
  if (!setting) return { peerId };
  if (!Object.hasOwn(input, 'mode') || !Object.hasOwn(input, 'preview') || !Object.hasOwn(input, 'mute')) return null;
  const { mode, preview, mute } = input;
  if (!validChoices(peerId, mode, preview) || !['keep', 'clear', 'hour', 'day'].includes(mute)) return null;
  return { peerId, mode, preview, mute };
}

function preferencesKey(profileId, peerId) {
  if (!isProfile(profileId) || (peerId !== null && (!isProfile(peerId) || peerId === profileId))) {
    throw new Error('Invalid Friends notification scope');
  }
  return profileId + '.' + (peerId ?? 'global');
}

function defaultNotificationPreferences(peerId) {
  return peerId === null
    ? { mode: 'all', preview: 'generic', muteUntilMs: null }
    : { mode: 'inherit', preview: 'inherit', muteUntilMs: null };
}

async function readRecord(tx, key, peerId) {
  const record = await tx.getState(namespace, key);
  if (record === null) return defaultNotificationPreferences(peerId);
  if (!Buffer.isBuffer(record) || record.length !== recordLength || record[0] !== version) {
    throw new Error('Invalid Friends notification preferences');
  }
  const mode = modes[record[1]];
  const preview = previews[record[2]];
  const deadline = Number(record.readBigUInt64BE(muteOffset));
  if (!validChoices(peerId, mode, preview) || (deadline !== 0 && !validTime(deadline))) {
    throw new Error('Invalid Friends notification preferences');
  }
  return { mode, preview, muteUntilMs: deadline || null };
}

function currentPreferences(preferences, nowMs) {
  if (!validTime(nowMs)) throw new Error('Invalid Friends notification clock');
  const { mode, preview, muteUntilMs } = preferences;
  return { mode, preview, muteUntilMs: muteUntilMs !== null && muteUntilMs > nowMs ? muteUntilMs : null };
}

async function readNotificationPreferences(tx, { profileId, peerId, nowMs }) {
  const key = preferencesKey(profileId, peerId);
  return currentPreferences(await readRecord(tx, key, peerId), nowMs);
}

async function writeNotificationPreferences(tx, { profileId, peerId, mode, preview, mute, nowMs }) {
  const key = preferencesKey(profileId, peerId);
  if (!validTime(nowMs) || !validChoices(peerId, mode, preview) || !['keep', 'clear', 'hour', 'day'].includes(mute)) {
    throw new Error('Invalid Friends notification update');
  }
  const previous = await readRecord(tx, key, peerId);
  let muteUntilMs = previous.muteUntilMs;
  if (mute === 'clear') muteUntilMs = null;
  if (mute === 'hour' || mute === 'day') {
    muteUntilMs = nowMs + muteDurations[mute];
    if (!validTime(muteUntilMs)) throw new Error('Invalid Friends notification mute deadline');
  }
  const record = Buffer.alloc(recordLength);
  record[0] = version;
  record[1] = modes.indexOf(mode);
  record[2] = previews.indexOf(preview);
  record.writeBigUInt64BE(BigInt(muteUntilMs ?? 0), muteOffset);
  await tx.putState(namespace, key, record);
  return currentPreferences({ mode, preview, muteUntilMs }, nowMs);
}

module.exports = { readNotificationRequest, readNotificationPreferences, writeNotificationPreferences };
