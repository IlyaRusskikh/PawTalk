'use strict';

const { randomBytes } = require('node:crypto');
const { readSignedRosterDevice } = require('../dm-roster-reader.cjs');
const { createFriendsOwnPresencePolicy } = require('./friends-own-presence-policy.cjs');
const { observePresencePublisher, verifyPresencePublisher } = require('./friends-presence-publisher.cjs');

const unavailable = Object.freeze({ status: 'unavailable' });
const pending = Object.freeze({ status: 'pending-confirmation' });
const confirmed = Object.freeze({ status: 'confirmed' });
const same = (left, right) => left?.mode === right?.mode && left?.shareLastActivity === right?.shareLastActivity;

function createFriendsOwnPresenceProvider({ identity, devices, rosters, withAccess, readPublisherProof, requestTTL, onQueued, clock = Date.now }) {
  if (typeof readPublisherProof !== 'function' || typeof withAccess !== 'function' ||
      !Number.isSafeInteger(requestTTL) || requestTTL <= 0) throw new TypeError('An approved presence publisher source is required');
  const heads = new WeakMap();
  class ScopeLost extends Error {}

  async function open({ profileId, deviceId, storage, signal, requireCurrent, save }) {
    const live = () => !signal?.aborted && requireCurrent() === true;
    if (!live()) return null;
    const root = await identity.get();
    const local = await devices.get(profileId);
    if (!live() || root?.profileId !== profileId || local?.deviceId !== deviceId) return null;
    const pinnedRoot = root.profileKey;
    const scope = { localProfileId: profileId, pinnedRoot };
    const roster = await rosters.readStoredProof({ ...scope, nowMs: clock() });
    const device = readSignedRosterDevice({ pinnedRoot, proof: roster, deviceId, nowMs: clock() });
    if (!live() || device?.deviceKey !== local.deviceKey) return null;
    const claim = await readPublisherProof({ profileId, deviceId, rosterHead: device.rosterHead, signal, current: live });
    const designation = verifyPresencePublisher({ proof: claim, profileKey: pinnedRoot, roster, nowMs: clock() });
    if (!live() || !designation || designation.authorization.rosterHead !== device.rosterHead) return null;
    const activeTime = () => {
      const now = clock();
      return live() && now >= designation.validFromMs && now < designation.authorization.validUntilMs;
    };
    const accepted = await rosters.useCurrentDevice({ ...scope, proof: roster, deviceId, nowMs: clock() }, matched => {
      if (!activeTime() || matched.rosterHead !== device.rosterHead || matched.deviceKey !== local.deviceKey) return false;
      return storage.transaction(tx => observePresencePublisher(tx, designation, save), () => {
        if (!activeTime()) throw new ScopeLost();
      });
    });
    if (save && activeTime()) heads.set(storage, accepted ? designation.digest : null);
    if (!accepted || !activeTime()) return null;
    const current = () => activeTime() && (!heads.has(storage) || heads.get(storage) === designation.digest);
    const policy = createFriendsOwnPresencePolicy({ storage, profileId, deviceId, authorization: designation.authorization,
      requireAuthorizationCurrent: current, clock });
    return { policy, current };
  }

  async function withLocalPolicy({ profileId, save, current, expectedRosterHead, requesterId }, work) {
    if (typeof current !== 'function' || current() !== true || typeof save !== 'boolean') return unavailable;
    try {
      return await withAccess(async scope => {
        if (scope.profileId !== profileId) return unavailable;
        const requireCurrent = () => current() === true && scope.requireCurrent() === true;
        const opened = await open({ ...scope, deviceId: scope.localDeviceId, requireCurrent, save });
        if (!opened) return unavailable;
        const { policy } = opened;
        // Keep local application changes and reads under the exact current
        // roster. Transport operations take this same fence inside Signal.
        const root = await identity.get();
        const rosterScope = { localProfileId: profileId, pinnedRoot: root?.profileKey };
        const roster = await rosters.readStoredProof({ ...rosterScope, nowMs: clock() });
        return rosters.useCurrentDevice({ ...rosterScope, proof: roster, deviceId: scope.localDeviceId, nowMs: clock() }, async matched => {
          if (!requireCurrent() || matched.rosterHead !== policy.authorization.rosterHead) return unavailable;
          if (expectedRosterHead !== undefined && (matched.rosterHead !== expectedRosterHead || requesterId === scope.localDeviceId ||
              readSignedRosterDevice({ pinnedRoot: rosterScope.pinnedRoot, proof: roster, deviceId: requesterId,
                nowMs: clock() })?.rosterHead !== expectedRosterHead)) return unavailable;
          return work({ scope, policy, requireCurrent });
        });
      }) ?? unavailable;
    } catch { return unavailable; }
  }

  async function profilePolicy(input) {
    const { details, save, current } = input;
    const result = await withLocalPolicy(input, async ({ scope, policy, requireCurrent }) => {
      const currentPolicy = await policy.readConfirmed({ requireCurrent });
      if (currentPolicy.status === 'confirmed' && same(currentPolicy.policy, details)) return confirmed;
      const isWriter = policy.authorization.writerDeviceId === scope.localDeviceId;
      const waiting = isWriter ? null : await policy.readPending({ requireCurrent });
      if (waiting?.status === 'pending' && same(waiting.request, details)) return pending;
      if (!save) return unavailable;
      const expectedRevision = await policy.readRevision({ requireCurrent });
      if (!Number.isSafeInteger(expectedRevision)) return unavailable;
      const { mode, shareLastActivity } = details;
      if (isWriter) {
        const applied = await policy.confirm({ expectedRevision, mode, shareLastActivity, requireCurrent });
        return applied.status === 'confirmed' ? confirmed : unavailable;
      }
      const expiresAtMs = Math.min(clock() + requestTTL, policy.authorization.validUntilMs);
      const staged = await policy.queueRequest({ input: { requestId: randomBytes(16).toString('hex'),
        expectedRevision, mode, shareLastActivity }, expiresAtMs, requireCurrent });
      return staged.status === 'pending' ? pending : unavailable;
    });
    if (save && result.status === pending.status && current() === true) onQueued?.();
    return result;
  }

  function readRequest({ profileId, requesterId, expectedRosterHead, current }) {
    return withLocalPolicy({ profileId, requesterId, expectedRosterHead, current, save: false }, ({ scope, policy, requireCurrent }) =>
      scope.localDeviceId === policy.authorization.writerDeviceId ? policy.readPending({ requesterId, requireCurrent }) : unavailable);
  }

  async function canReview({ profileId, current }) {
    const result = await withLocalPolicy({ profileId, current, save: false }, ({ scope, policy }) =>
      scope.localDeviceId === policy.authorization.writerDeviceId);
    return result === true;
  }

  async function confirmRequest({ profileId, requesterId, requestId, expectedRosterHead, current }) {
    const result = await withLocalPolicy({ profileId, requesterId, expectedRosterHead, current, save: true }, ({ policy, requireCurrent }) =>
      policy.confirmPending({ requesterId, requestId, requireCurrent }));
    if (result.status === 'confirmed' && current() === true) onQueued?.();
    return result;
  }

  async function openPresence(scope) {
    try { return await open({ ...scope, save: true }); } catch { return null; }
  }

  return Object.freeze({ profilePolicy, openPresence, canReview, readRequest, confirmRequest });
}

module.exports = { createFriendsOwnPresenceProvider };
