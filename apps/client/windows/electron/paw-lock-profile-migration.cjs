'use strict';

const profilePattern = /^[a-f0-9]{64}$/;
// This non-secret safety marker uses the existing OS-protected credential slot.
// A legacy Friends root must remain readable on clients without the new DPAPI
// addon; using a Friends-secret origin here would accidentally require it.
const markerOrigin = profileId => `pawtalk:paw-lock-registered:v1:${profileId}`;

// The credential marker is independent of the settings directory. Losing both
// settings files after a profile has used Paw Lock therefore cannot be mistaken
// for a legacy profile that has never been migrated.
function createPawLockProfileMigration({ identity, settings, credentials }) {
  if (typeof identity?.get !== 'function' || typeof settings?.read !== 'function' ||
      typeof settings?.initializeOff !== 'function' || typeof settings?.repairOn !== 'function' ||
      typeof credentials?.load !== 'function' || typeof credentials?.save !== 'function') {
    throw new TypeError('Protected Paw profile migration dependencies are required');
  }
  let queue = Promise.resolve();
  function serialize(operation) {
    const result = queue.catch(() => {}).then(operation);
    queue = result.catch(() => {});
    return result;
  }
  return Object.freeze({
    resolve() {
      return serialize(async () => {
        // Reading the protected root proves which local profile the policy must
        // describe. A failed read is never equivalent to a new profile.
        const profile = await identity.get();
        if (profile === null) return { state: 'absent' };
        const profileId = profile?.profileId;
        if (typeof profileId !== 'string' || !profilePattern.test(profileId)) {
          throw new Error('PAW_LOCK_PROFILE_INVALID');
        }
        const origin = markerOrigin(profileId);
        const registered = await credentials.load(origin, { required: true });
        if (registered !== null && registered !== profileId) return { state: 'unknown', profileId };
        let current = await settings.read(profileId);
        if (registered === profileId) {
          return current.state === 'on' || current.state === 'off'
            ? { ...current, profileId } : { state: 'unknown', profileId };
        }
        if (current.state === 'uninitialized' || current.state === 'unknown') {
          current = await settings.initializeOff(profileId, true);
        }
        if (current.state !== 'off') return { state: 'unknown', profileId };
        await credentials.save(origin, profileId);
        return { ...current, profileId };
      });
    },
    repair(profileId, requireCurrent) {
      return serialize(async () => {
        if (typeof profileId !== 'string' || !profilePattern.test(profileId) ||
            typeof requireCurrent !== 'function') throw new Error('PAW_LOCK_PROFILE_INVALID');
        const profile = await identity.get();
        if (profile?.profileId !== profileId) throw new Error('PAW_LOCK_PROFILE_INVALID');
        const origin = markerOrigin(profileId);
        const registered = await credentials.load(origin, { required: true });
        if (registered !== null && registered !== profileId) throw new Error('PAW_LOCK_PROFILE_INVALID');
        const current = await settings.read(profileId);
        if (current.state !== 'unknown' && !(registered === null && current.state === 'on') &&
            !(registered === profileId && current.state === 'uninitialized')) {
          throw new Error('PAW_LOCK_PROFILE_INVALID');
        }
        const confirm = () => { requireCurrent(); return true; };
        confirm();
        if (current.state === 'unknown' || current.state === 'uninitialized') {
          await settings.repairOn(profileId, confirm, registered === profileId);
        }
        confirm();
        if (registered === null) await credentials.save(origin, profileId);
        return { state: 'on', idleMinutes: current.state === 'on' ? current.idleMinutes : 5, profileId };
      });
    },
  });
}

module.exports = { createPawLockProfileMigration };
