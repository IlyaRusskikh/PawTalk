'use strict';

const fs = require('node:fs/promises');
const path = require('node:path');

const profilePattern = /^[a-f0-9]{64}$/;
const idleMinutes = new Set([1, 5, 15, 30, null]);

function invalid() { return new Error('PAW_LOCK_SETTINGS_INVALID'); }
function validateProfile(profileId) {
  if (typeof profileId !== 'string' || !profilePattern.test(profileId)) throw invalid();
}
function readRecord(bytes, profileId, marker) {
  let value;
  try { value = JSON.parse(bytes.toString('utf8')); } catch { throw invalid(); }
  const keys = Object.keys(value ?? {}).sort().join(',');
  if (keys !== (marker ? 'profileId,version' : 'idleMinutes,profileId,setting,version') ||
      value.version !== 1 || value.profileId !== profileId ||
      (!marker && (value.setting !== 'on' && value.setting !== 'off' || !idleMinutes.has(value.idleMinutes)))) throw invalid();
  return value;
}

function createPawLockSettings({ directory, files = fs } = {}) {
  if (typeof directory !== 'string' || !path.isAbsolute(directory) || !files?.readFile ||
      !files?.writeFile || !files?.rename || !files?.mkdir) throw invalid();
  let queue = Promise.resolve();
  function serialize(operation) {
    const result = queue.catch(() => {}).then(operation);
    queue = result.catch(() => {});
    return result;
  }
  function locations(profileId) {
    validateProfile(profileId);
    return { marker: path.join(directory, `${profileId}.migrated`),
      setting: path.join(directory, `${profileId}.json`) };
  }
  async function optional(location) {
    try { return await files.readFile(location); }
    catch (error) { if (error?.code === 'ENOENT') return null; throw error; }
  }
  async function inspect(profileId) {
    const { marker, setting } = locations(profileId);
    const [markerBytes, settingBytes] = await Promise.all([optional(marker), optional(setting)]);
    if (markerBytes === null && settingBytes === null) return { state: 'uninitialized' };
    if (markerBytes === null || settingBytes === null) return { state: 'unknown' };
    try {
      readRecord(markerBytes, profileId, true);
      const record = readRecord(settingBytes, profileId, false);
      return { state: record.setting, idleMinutes: record.idleMinutes };
    } catch { return { state: 'unknown' }; }
  }
  async function publish(location, value, requireCurrent = () => true) {
    await files.mkdir(directory, { recursive: true });
    const temporary = `${location}.tmp`;
    try {
      await files.writeFile(temporary, JSON.stringify(value), { mode: 0o600, flush: true });
      if (!requireCurrent()) throw invalid();
      await files.rename(temporary, location);
    } catch (error) {
      if (files.rm) await files.rm(temporary, { force: true }).catch(() => {});
      throw error;
    }
  }
  return Object.freeze({
    read: profileId => serialize(() => inspect(profileId)),
    // Caller must prove that this is a genuine pre-EAR-16 or newly created profile.
    initializeOff(profileId, verifiedInitialProfile) {
      return serialize(async () => {
        if (verifiedInitialProfile !== true) throw invalid();
        const current = await inspect(profileId);
        const { marker, setting } = locations(profileId);
        if (current.state === 'unknown') {
          // A first initialization writes `off` before its migration marker.
          // Only that exact, complete record can be resumed by a caller that
          // independently proved this is a genuine first migration. A missing
          // setting after any marker remains closed.
          const [markerBytes, settingBytes] = await Promise.all([optional(marker), optional(setting)]);
          if (markerBytes !== null || settingBytes === null) return current;
          try {
            const record = readRecord(settingBytes, profileId, false);
            if (record.setting !== 'off' || record.idleMinutes !== 5) return current;
          } catch { return current; }
          await publish(marker, { version: 1, profileId });
          return { state: 'off', idleMinutes: 5 };
        }
        if (current.state !== 'uninitialized') return current;
        await publish(setting, { version: 1, profileId, setting: 'off', idleMinutes: 5 });
        await publish(marker, { version: 1, profileId });
        return { state: 'off', idleMinutes: 5 };
      });
    },
    // Main must require fresh interactive verification before calling this method.
    save(profileId, setting, interval, requireCurrent = () => true) {
      return serialize(async () => {
        if ((setting !== 'on' && setting !== 'off') || !idleMinutes.has(interval) ||
            typeof requireCurrent !== 'function') throw invalid();
        const current = await inspect(profileId);
        if (current.state === 'uninitialized' || current.state === 'unknown') throw invalid();
        await publish(locations(profileId).setting,
          { version: 1, profileId, setting, idleMinutes: interval }, requireCurrent);
        return { state: setting, idleMinutes: interval };
      });
    },
    // A verified recovery restores the restrictive state. An absent policy is
    // a first-use case and must go through the separate migration path.
    repairOn(profileId, requireCurrent = () => true, registered = false) {
      return serialize(async () => {
        if (typeof requireCurrent !== 'function' || typeof registered !== 'boolean') throw invalid();
        const current = await inspect(profileId);
        if (current.state !== 'unknown' && !(registered && current.state === 'uninitialized')) throw invalid();
        const { marker, setting } = locations(profileId);
        await publish(setting, { version: 1, profileId, setting: 'on', idleMinutes: 5 }, requireCurrent);
        await publish(marker, { version: 1, profileId }, requireCurrent);
        return { state: 'on', idleMinutes: 5 };
      });
    },
  });
}

module.exports = { createPawLockSettings };
