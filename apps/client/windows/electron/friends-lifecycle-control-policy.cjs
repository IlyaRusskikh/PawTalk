'use strict';

const { createLifecycleFreshness } = require('./friends-lifecycle-freshness.cjs');
const { readSignedRosterDevice, rosterPublicationWire } = require('./dm-roster-reader.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');

const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);

function createLifecycleControlPolicy({ deviceIdentity, rosters, readIdentity, clock = Date.now }) {
  if (typeof deviceIdentity?.signLifecycleFreshness !== 'function' ||
      typeof rosters?.readStoredProof !== 'function' || typeof readIdentity !== 'function' ||
      typeof clock !== 'function') throw new TypeError('Trusted lifecycle control authority required');
  const instances = new WeakMap();
  function forStorage(storage) {
    if (!storage || typeof storage.transaction !== 'function') return null;
    let instance = instances.get(storage);
    if (!instance) {
      instance = createLifecycleFreshness({ storage, clock });
      instances.set(storage, instance);
    }
    return instance;
  }
  async function readLocalRosterProof({ profileId, deviceId, nowMs, requireCurrent }) {
    if (![profileId, deviceId].every(hex) || !Number.isSafeInteger(nowMs) || nowMs <= 0 ||
        typeof requireCurrent !== 'function' || requireCurrent() !== true) return null;
    const root = await readIdentity();
    if (root?.profileId !== profileId || friendsProfileIdForRoot(root.profileKey) !== profileId ||
        requireCurrent() !== true) return null;
    const proof = rosterPublicationWire(await rosters.readStoredProof({
      localProfileId: profileId, pinnedRoot: root.profileKey, nowMs }));
    const current = proof && readSignedRosterDevice({ pinnedRoot: root.profileKey, proof, deviceId, nowMs });
    return current && requireCurrent() === true ? proof : null;
  }
  async function signResponse(input, { profileId, deviceId, rosterProof, requireCurrent }) {
    if (!hex(profileId) || !hex(deviceId) || typeof requireCurrent !== 'function' ||
        requireCurrent() !== true || (input?.preview === true ? input.profileId : input?.peerId) !== profileId) return null;
    const signed = await deviceIdentity.signLifecycleFreshness(input,
      { rosters, rosterProof, requireCurrent, clock });
    return signed?.deviceId === deviceId && requireCurrent() === true ? signed : null;
  }
  return Object.freeze({ forStorage, readLocalRosterProof, signResponse });
}

module.exports = { createLifecycleControlPolicy };
