'use strict';

const { FriendsRelayAdmissions } = require('./friends-relay-admissions.cjs');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { readSignedRosterDevice } = require('./dm-roster-reader.cjs');

const space = 'own-device-relay-choice';
const gates = new Map();
const isFriendsDeviceId = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);
const nowValid = at => Number.isSafeInteger(at) && at > 0;
const unavailable = Object.freeze({ status: 'unavailable' });
const invalid = () => new Error('Invalid protected own-device Relay choice');

function routeFor(input) {
  const route = readPrivateContactCardRoutes([input])?.[0];
  return route && isFriendsDeviceId(route.generationId) ? route : null;
}

function sameOwnDeviceRelayRoute(a, b) {
  return a === b || !!a && !!b && a.relayId === b.relayId && a.generationId === b.generationId &&
    a.origin === b.origin && a.tlsFingerprint === b.tlsFingerprint;
}

function keyFor({ profileId, localDeviceId }, peerDeviceId) {
  if (![profileId, localDeviceId, peerDeviceId].every(isFriendsDeviceId) || localDeviceId === peerDeviceId) throw invalid();
  return [profileId, localDeviceId, peerDeviceId].join('.');
}

async function readChoice(tx, key) {
  const raw = await tx.getState(space, key);
  if (raw === null) return { revision: 0, route: null };
  try {
    if (raw.length > 1024) throw invalid();
    const saved = JSON.parse(raw.toString('utf8'));
    const route = saved?.route === null ? null : routeFor(saved?.route);
    if (saved?.version !== 1 || !Number.isSafeInteger(saved.revision) || saved.revision < 1 ||
        (!route && saved.route !== null) || JSON.stringify({ version: 1, revision: saved.revision, route }) !== raw.toString('utf8')) throw invalid();
    return { revision: saved.revision, route };
  } finally {
    raw.fill(0);
  }
}

function gated(key, work) {
  const job = (gates.get(key) ?? Promise.resolve()).catch(() => {}).then(work);
  gates.set(key, job);
  return job.finally(() => { if (gates.get(key) === job) gates.delete(key); });
}

function live(scope) { return !scope.signal?.aborted && scope.requireCurrent() === true; }

function readOwnDeviceRelayChoice(scope, peerDeviceId) {
  const key = keyFor(scope, peerDeviceId);
  return scope.storage.transaction(tx => readChoice(tx, key));
}

function readOwnDeviceRelayChoiceFromTransaction(tx, scope, peerDeviceId) {
  return readChoice(tx, keyFor(scope, peerDeviceId));
}

function retainOwnDeviceRelayChoice(scope, peerDeviceId, expected, work) {
  const key = keyFor(scope, peerDeviceId);
  return gated(key, async () => {
    if (!live(scope)) return null;
    const current = await scope.storage.transaction(tx => readChoice(tx, key));
    if (!live(scope) || current.revision !== expected.revision || !sameOwnDeviceRelayRoute(current.route, expected.route)) return null;
    return work();
  });
}

async function readOwnDeviceRelayRoster({ identity, devices, rosters, scope, clock = Date.now }) {
  if (!live(scope)) return null;
  const root = await identity.get();
  const local = await devices.get(scope.profileId);
  const nowMs = clock();
  if (!live(scope) || !nowValid(nowMs) || root?.profileId !== scope.profileId || local?.profileId !== scope.profileId ||
      local.deviceId !== scope.localDeviceId) return null;
  const rosterScope = { localProfileId: scope.profileId, pinnedRoot: root.profileKey };
  const proof = await rosters.readStoredProof({ ...rosterScope, nowMs });
  if (!proof || !live(scope)) return null;
  const checked = readSignedRosterDevice({ ...rosterScope, proof, deviceId: local.deviceId, nowMs });
  if (!checked || checked.deviceKey !== local.deviceKey) return null;
  return { proof, rosterScope, local, rosterHead: checked.rosterHead, expiresAtMs: checked.expiresAtMs,
    peers: proof.record.devices.map(device => device.deviceId).filter(deviceId => deviceId !== local.deviceId) };
}

function withOwnDeviceRelayRoster({ scope, rosters, roster, peerDeviceId, clock = Date.now }, work) {
  const { rosterScope, proof, local, rosterHead } = roster;
  const at = clock();
  if (!live(scope) || !nowValid(at) || !roster.peers.includes(peerDeviceId) ||
      !readSignedRosterDevice({ ...rosterScope, proof, deviceId: peerDeviceId, nowMs: at })) return null;
  return rosters.useCurrentDevice({ ...rosterScope, proof, deviceId: local.deviceId, nowMs: at }, checked => {
    const current = () => {
      const now = clock();
      return live(scope) && nowValid(now) && now >= at && now < checked.expiresAtMs &&
        checked.rosterHead === rosterHead && checked.deviceKey === local.deviceKey;
    };
    return current() ? work(current) : null;
  });
}

async function acquireOwnDeviceRelayAdmission(scope, route, clock = Date.now) {
  const admissions = new FriendsRelayAdmissions({ storage: scope.storage, profileId: scope.profileId, clock });
  const saved = await admissions.read({ relayId: route.relayId, deviceId: scope.localDeviceId });
  const result = saved.result;
  if (!result || saved.retired || !live(scope)) return null;
  const grant = { origin: route.origin, relayId: route.relayId, generationId: route.generationId, fingerprint: route.tlsFingerprint,
    grantId: result.grantId, profileId: scope.profileId, deviceId: scope.localDeviceId };
  const lease = await admissions.acquire({ scope: grant, signal: scope.signal, requireCurrent: () => live(scope) });
  return lease && { lease, grant, revision: saved.revision, expiresAtMs: result.expiresAtMs };
}

async function changeOwnDeviceRelayChoice({ scope, peerDeviceId, expected, route: input, expectedAdmissionRevision,
  rosters, roster, clock = Date.now }) {
  const key = keyFor(scope, peerDeviceId);
  const route = input === null ? null : routeFor(input);
  if ((!route && input !== null) || !Number.isSafeInteger(expected?.revision) || expected.revision < 0) return unavailable;
  return gated(key, async () => {
    if (!live(scope)) return unavailable;
    const admission = route && await acquireOwnDeviceRelayAdmission(scope, route, clock);
    if (route && (!admission || admission.revision !== expectedAdmissionRevision)) return unavailable;
    function save(requireGrant) {
      return withOwnDeviceRelayRoster({ scope, rosters, roster, peerDeviceId, clock }, requireRoster => {
        function requireLive() { if (!requireGrant() || !requireRoster()) throw invalid(); }
        return scope.storage.transaction(async tx => {
          requireLive();
          const current = await readChoice(tx, key);
          if (current.revision !== expected.revision || !sameOwnDeviceRelayRoute(current.route, expected.route)) return unavailable;
          if (sameOwnDeviceRelayRoute(current.route, route)) return { status: route ? 'selected' : 'cleared' };
          if (current.revision === Number.MAX_SAFE_INTEGER) throw invalid();
          const bytes = Buffer.from(JSON.stringify({ version: 1, revision: current.revision + 1, route }));
          try { await tx.putState(space, key, bytes); } finally { bytes.fill(0); }
          return { status: route ? 'selected' : 'cleared' };
        }, requireLive);
      });
    }
    return (admission ? await admission.lease.withCurrentGrant(admission.grant, save) : await save(() => true)) ?? unavailable;
  });
}

module.exports = { isFriendsDeviceId, sameOwnDeviceRelayRoute, readOwnDeviceRelayChoice, readOwnDeviceRelayChoiceFromTransaction, retainOwnDeviceRelayChoice,
  readOwnDeviceRelayRoster, withOwnDeviceRelayRoster, acquireOwnDeviceRelayAdmission, changeOwnDeviceRelayChoice };
