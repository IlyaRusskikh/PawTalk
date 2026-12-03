'use strict';

const { randomBytes } = require('node:crypto');
const { maximumRosterChainProofs } = require('../../../../../shared/dm-roster-checkpoint.mjs');
const { readSignedRosterDevice } = require('../dm-roster-reader.cjs');
const { createFriendsOwnPresencePolicy } = require('./friends-own-presence-policy.cjs');
const { createFriendsOwnPresenceActivityState } = require('./friends-own-presence-activity-state.cjs');
const { observePresencePublisher, verifyPresencePublisher, verifyPresencePublisherChain } = require('./friends-presence-publisher.cjs');

const unavailable = Object.freeze({ status: 'unavailable' });
const pending = Object.freeze({ status: 'pending-confirmation' });
const confirmed = Object.freeze({ status: 'confirmed' });
const same = (left, right) => left?.mode === right?.mode && left?.shareLastActivity === right?.shareLastActivity;

function createFriendsOwnPresenceProvider({ identity, devices, rosters, withAccess, readPublisherProof, requestTTL, onQueued, onActivityCommitted,
  publisherHandoff = false, activityReports, preparePresenceProjection, clock = Date.now }) {
  if (typeof readPublisherProof !== 'function' || typeof withAccess !== 'function' ||
      !Number.isSafeInteger(requestTTL) || requestTTL <= 0) throw new TypeError('An approved presence publisher source is required');
  if (activityReports !== undefined && (!activityReports || typeof activityReports !== 'object' ||
      Reflect.ownKeys(activityReports).length !== 3 ||
      !['maxAgeMs', 'maxActivityAgeMs', 'maxFutureSkewMs'].every(key => Object.hasOwn(activityReports, key)) ||
      !Number.isSafeInteger(activityReports.maxAgeMs) || activityReports.maxAgeMs <= 0 ||
      !Number.isSafeInteger(activityReports.maxActivityAgeMs) || activityReports.maxActivityAgeMs <= 0 ||
      !Number.isSafeInteger(activityReports.maxFutureSkewMs) || activityReports.maxFutureSkewMs < 0 ||
      activityReports.maxFutureSkewMs > activityReports.maxAgeMs)) throw new TypeError('Invalid private activity limits');
  const limits = activityReports && Object.freeze({ ...activityReports });
  if (preparePresenceProjection !== undefined && (!limits || typeof preparePresenceProjection !== 'function')) {
    throw new TypeError('An approved activity projection source is required');
  }
  const heads = new WeakMap();
  class ScopeLost extends Error {}

  async function readLocalRoster({ profileId, deviceId, signal, requireCurrent }) {
    const live = () => !signal?.aborted && requireCurrent() === true;
    if (!live()) return null;
    const root = await identity.get();
    const local = await devices.get(profileId);
    if (!live() || root?.profileId !== profileId || local?.deviceId !== deviceId) return null;
    const pinnedRoot = root.profileKey;
    const scope = { localProfileId: profileId, pinnedRoot };
    const roster = await rosters.readStoredProof({ ...scope, nowMs: clock() });
    const device = readSignedRosterDevice({ pinnedRoot, proof: roster, deviceId, nowMs: clock() });
    return live() && device?.deviceKey === local.deviceKey ? { live, pinnedRoot, scope, roster, device, local } : null;
  }

  async function open({ profileId, deviceId, storage, signal, requireCurrent, save }) {
    const verified = await readLocalRoster({ profileId, deviceId, signal, requireCurrent });
    if (!verified) return null;
    const { live, pinnedRoot, scope, roster, device, local } = verified;
    const claim = await readPublisherProof({ storage, profileId, deviceId, rosterHead: device.rosterHead, signal, current: live });
    if (Array.isArray(claim) && claim.length > maximumRosterChainProofs) return null;
    const publisherChain = Array.isArray(claim) ? Object.freeze(claim.map(proof => Object.freeze({ ...proof }))) : null;
    const publisherProof = publisherChain ? publisherChain.at(-1) : claim && Object.freeze({ ...claim });
    const proofInput = { profileKey: pinnedRoot, roster, nowMs: clock() };
    const designation = publisherChain ? verifyPresencePublisherChain({ ...proofInput, proofs: publisherChain })
      : verifyPresencePublisher({ ...proofInput, proof: publisherProof });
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
    const checkPublisher = tx => observePresencePublisher(tx, designation, false);
    return { policy, current, publisherProof, publisherChain, checkPublisher };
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

  async function recordPawActivity(scope, activityAtMs) {
    if (!limits || !Number.isSafeInteger(activityAtMs) || activityAtMs <= 0 ||
        scope.signal?.aborted || scope.requireCurrent() !== true) return false;
    try {
      const opened = await openPresence(scope);
      if (!opened?.current() || activityAtMs <= opened.publisherProof.validFromMs) return false;
      const verified = await readLocalRoster(scope);
      if (!verified || !opened.current()) return false;
      const live = () => verified.live() && opened.current();
      const result = await rosters.useCurrentDevice({ ...verified.scope, proof: verified.roster,
        deviceId: scope.deviceId, nowMs: clock() }, matched => {
        if (!live() || matched.rosterHead !== opened.policy.authorization.rosterHead ||
            matched.deviceKey !== verified.local.deviceKey) return null;
        return opened.policy.recordLocalActivity({ activityAtMs, maxAgeMs: limits.maxAgeMs,
          maxActivityAgeMs: limits.maxActivityAgeMs, requireCurrent: live, verifyPublisher: opened.checkPublisher });
      });
      if (result?.status !== 'recorded' || !live()) return false;
      onQueued?.();
      if (opened.policy.authorization.writerDeviceId === scope.deviceId) onActivityCommitted?.(scope.profileId);
      return true;
    } catch { return false; }
  }

  async function openContactPublication(scope) {
    const opened = await openPresence(scope);
    if (!opened || opened.policy.authorization.writerDeviceId !== scope.deviceId) return null;
    const { policy, current, publisherProof, publisherChain, checkPublisher } = opened;
    const projection = preparePresenceProjection && await preparePresenceProjection(scope);
    const publicationCurrent = () => current() && (!preparePresenceProjection || projection?.current() === true);
    if (!publicationCurrent()) return null;
    const activityState = projection && createFriendsOwnPresenceActivityState({ policy, storage: scope.storage, ...limits });
    return Object.freeze({ publisherProofs: publisherChain ?? Object.freeze([publisherProof]), current: publicationCurrent,
      async readPolicy(tx, { requireCurrent, activityAtMs }) {
        const live = () => publicationCurrent() && requireCurrent() === true;
        if (!live() || !await checkPublisher(tx) || !live()) return null;
        const latest = await policy.readContactPublicationFromTransaction(tx, { requireCurrent: live, activityAtMs });
        return live() && latest?.mode !== 'invisible' ? latest : null;
      },
      ...(preparePresenceProjection && { async readActivity(tx, { requireCurrent, localRosterHead }) {
        const live = () => publicationCurrent() && requireCurrent() === true;
        if (localRosterHead !== policy.authorization.rosterHead || !live() ||
            !await checkPublisher(tx) || !live()) return unavailable;
        const capabilities = await projection.readCapabilities(tx, localRosterHead);
        if (!capabilities || !live()) return unavailable;
        const localObservation = await policy.readLocalActivityFromTransaction(tx, { requireCurrent: live });
        if (!live()) return unavailable;
        const result = await activityState.projectFromTransaction(tx, {
          profileKey: projection.profileKey, roster: projection.roster, capabilities, localObservation, requireCurrent: live,
        });
        // Offline is represented by the absence of a current public pulse.
        return live() && result.status !== 'offline' ? result : unavailable;
      } }),
    });
  }

  async function openPublisherExchange(scope) {
    const verified = await readLocalRoster(scope);
    return verified && { profileKey: verified.pinnedRoot, roster: verified.roster, rosterHead: verified.device.rosterHead };
  }

  return Object.freeze({ profilePolicy, openPresence, openContactPublication, canReview, readRequest, confirmRequest, requestTTL,
    ...(publisherHandoff === true && { openPublisherExchange }),
    ...(limits && { activityReports: limits, recordPawActivity,
      ...(typeof onActivityCommitted === 'function' && { onActivityCommitted }),
    }) });
}

module.exports = { createFriendsOwnPresenceProvider };
