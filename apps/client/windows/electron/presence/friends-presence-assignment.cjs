'use strict';

const { sign } = require('node:crypto');
const { maximumRosterChainProofs } = require('../../../../../shared/dm-roster-checkpoint.mjs');
const { readSignedRosterDevice } = require('../dm-roster-reader.cjs');
const { readProtectedPresenceRevision } = require('./friends-own-presence-policy.cjs');
const { loadPresencePublisherChain, storePresencePublisherChain, readSignedPresencePublisher,
  presencePublisherFrame, matchesStoredPresencePublisherChain, encodePresencePublisherPredecessors,
  activePresencePublisherChain } = require('./friends-presence-publisher.cjs');

const unavailable = Object.freeze({ status: 'unavailable' });
const id = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const offers = new WeakMap();
const reviewWindowMs = 30_000;

function currentSegment(chain, nowMs) {
  const checkpoint = chain.findLastIndex(({ proof }) => proof.version === 2 && proof.validFromMs <= nowMs);
  return chain.slice(Math.max(0, checkpoint));
}

async function withAssignment({ root, input, reviewedAtMs, work }) {
  const { profileId, targetDeviceId, expectedRosterHead, devices, rosters, storage, assignmentTTL, requireCurrent, clock = Date.now } = input;
  if (!root.privateKey || root.recovered || root.profileId !== profileId ||
      ![profileId, targetDeviceId, expectedRosterHead].every(id) || !positive(assignmentTTL) || !positive(reviewedAtMs) ||
      typeof requireCurrent !== 'function' || typeof storage?.transaction !== 'function' ||
      typeof clock !== 'function' || requireCurrent() !== true) return null;
  const current = () => {
    const now = clock();
    return requireCurrent() === true && positive(now) && now >= reviewedAtMs && now - reviewedAtMs < reviewWindowMs;
  };
  const local = await devices.get(profileId);
  if (!current() || local?.profileId !== profileId) return null;
  const scope = { localProfileId: profileId, pinnedRoot: root.profileKey };
  const proof = await rosters.readStoredProof({ ...scope, nowMs: clock() });
  const target = readSignedRosterDevice({ pinnedRoot: root.profileKey, proof, deviceId: targetDeviceId, nowMs: clock() });
  if (!current() || target?.rosterHead !== expectedRosterHead) return null;
  return rosters.useCurrentDevice({ ...scope, proof, deviceId: local.deviceId, nowMs: clock() }, checked => {
    if (!current() || checked.rosterHead !== expectedRosterHead || checked.deviceKey !== local.deviceKey) return null;
    const rosterExpiresAtMs = Math.min(checked.expiresAtMs, target.expiresAtMs);
    const verify = () => current() && clock() < rosterExpiresAtMs;
    return storage.transaction(async tx => {
      if (!verify()) return null;
      const chain = currentSegment(await loadPresencePublisherChain(tx, profileId, root.profileKey), clock());
      if (chain.length > maximumRosterChainProofs || !await matchesStoredPresencePublisherChain(tx, profileId, chain)) return null;
      const prior = chain.at(-1);
      const checkpoint = chain.length === maximumRosterChainProofs;
      const floor = Math.max(await readProtectedPresenceRevision(tx, profileId, local.deviceId), prior?.proof.minimumRevision ?? 0);
      const startsAtMs = Math.max(reviewedAtMs, prior?.proof.validUntilMs ?? 0);
      const expiresAtMs = Math.min(startsAtMs + assignmentTTL, rosterExpiresAtMs);
      if (!verify() || !positive(expiresAtMs) || startsAtMs >= expiresAtMs || clock() >= expiresAtMs) return null;
      const epoch = (prior?.proof.epoch ?? 0) + 1;
      if (!positive(epoch)) return null;
      const fields = { version: checkpoint ? 2 : 1, profileId, writerDeviceId: targetDeviceId, rosterHead: expectedRosterHead, epoch,
        previous: prior?.digest ?? null, minimumRevision: floor, validFromMs: startsAtMs, validUntilMs: expiresAtMs,
        ...(checkpoint && { priorDigests: encodePresencePublisherPredecessors(chain) }) };
      if (checkpoint && !await matchesStoredPresencePublisherChain(tx, profileId, [{ proof: fields }])) return null;
      return work(tx, chain, fields, local.deviceId);
    }, () => {
      if (!verify()) throw Error('Presence publisher assignment is no longer current');
    });
  });
}

async function previewPresencePublisherAssignment(root, input) {
  const reviewedAtMs = (input.clock ?? Date.now)();
  return withAssignment({ root, input, reviewedAtMs, work(_tx, _chain, fields, localDeviceId) {
    const expectedOffer = Object.freeze({});
    offers.set(expectedOffer, { reviewedAtMs, fields, localDeviceId });
    return { startsAtMs: fields.validFromMs, expiresAtMs: fields.validUntilMs, expectedOffer };
  } });
}

async function applyPresencePublisherAssignment(root, input) {
  const offer = offers.get(input.expectedOffer);
  if (!offer) return unavailable;
  offers.delete(input.expectedOffer);
  const result = await withAssignment({ root, input, reviewedAtMs: offer.reviewedAtMs, async work(tx, chain, fields, localDeviceId) {
    if (localDeviceId !== offer.localDeviceId || JSON.stringify(fields) !== JSON.stringify(offer.fields)) return unavailable;
    const frame = presencePublisherFrame(fields);
    if (!frame) return unavailable;
    const proof = readSignedPresencePublisher({ ...fields, signature: sign(null, frame, root.privateKey).toString('base64url') }, root.profileKey);
    if (!proof) return unavailable;
    await storePresencePublisherChain(tx, fields.profileId, [...chain, proof]);
    return { status: 'assigned' };
  } });
  return result ?? unavailable;
}

async function canIssuePresencePublisher(root, { profileId, storage, requireCurrent }) {
  if (!root.privateKey || root.recovered || root.profileId !== profileId || typeof requireCurrent !== 'function' ||
      !requireCurrent() || typeof storage?.transaction !== 'function') return false;
  return storage.transaction(async tx => {
    const chain = currentSegment(await loadPresencePublisherChain(tx, profileId, root.profileKey), Date.now());
    return chain.length <= maximumRosterChainProofs && await matchesStoredPresencePublisherChain(tx, profileId, chain) && requireCurrent();
  });
}

async function readPresencePublisher(root, { profileId, deviceId, rosterHead, storage, current, clock = Date.now }) {
  if (root.recovered || root.profileId !== profileId || ![deviceId, rosterHead].every(id) ||
      typeof current !== 'function' || !current() || typeof storage?.transaction !== 'function') return null;
  return storage.transaction(async tx => {
    const chain = await loadPresencePublisherChain(tx, profileId, root.profileKey);
    const now = clock();
    if (!current() || !positive(now)) return null;
    const active = activePresencePublisherChain(chain, now);
    return active.at(-1)?.proof.rosterHead === rosterHead &&
      await matchesStoredPresencePublisherChain(tx, profileId, active) && current()
      ? Object.freeze(active.map(item => item.proof)) : null;
  });
}

module.exports = { canIssuePresencePublisher, previewPresencePublisherAssignment, applyPresencePublisherAssignment, readPresencePublisher };
