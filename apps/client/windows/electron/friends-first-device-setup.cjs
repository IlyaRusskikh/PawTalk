'use strict';

const { randomBytes } = require('node:crypto');
const { readSignedRosterDevice } = require('./dm-roster-reader.cjs');

const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;

function readWindow(policy) {
  if (!policy || typeof policy !== 'object' || Reflect.ownKeys(policy).length !== 2 ||
      !Object.hasOwn(policy, 'rosterLifetimeMs') || !Object.hasOwn(policy, 'writerLifetimeMs')) return null;
  const { rosterLifetimeMs, writerLifetimeMs } = policy;
  if (![rosterLifetimeMs, writerLifetimeMs].every(isTime) || rosterLifetimeMs > writerLifetimeMs) return null;
  return { rosterLifetimeMs, writerLifetimeMs };
}

function sameWindow(left, right) {
  return left?.rosterLifetimeMs === right.rosterLifetimeMs && left?.writerLifetimeMs === right.writerLifetimeMs;
}

const signalOnly = mode => mode === 'signal' || mode === 'signal-adopt';

function openScope({ requireCurrent, documentCurrent, signal, clock, start = 0 }) {
  let observedAt = start;
  function live() {
    try { return !signal?.aborted && requireCurrent() === true && documentCurrent() === true; } catch { return false; }
  }
  function readTime() {
    const time = clock();
    if (!isTime(time) || time < observedAt) return 0;
    observedAt = time;
    return time;
  }
  return { live, readTime };
}

// The main caller invokes apply only after explicit approval. A preview never
// initializes a device, signs a roster or queries a Relay. Policy belongs to main.
function createFriendsFirstDeviceSetup({ identity, devices, rosters, readPolicy, readSignalStatus, prepareSignal, clock = Date.now }) {
  if (typeof identity?.readLocalRosterSetup !== 'function' || typeof identity.initializeLocalRoster !== 'function' ||
      typeof devices?.get !== 'function' || typeof rosters?.readCheckpoint !== 'function' ||
      typeof rosters.readStoredProof !== 'function' || typeof rosters.readCurrentDevice !== 'function' || typeof clock !== 'function' ||
      (readPolicy !== undefined && typeof readPolicy !== 'function') ||
      ((readSignalStatus !== undefined || prepareSignal !== undefined) &&
        (typeof readSignalStatus !== 'function' || typeof prepareSignal !== 'function'))) throw new Error('Invalid Friends first-device setup');
  let proposal;
  let generation = 0;
  let applying = false;

  async function inspect(profileId, scope) {
    if (!scope.live()) return { status: 'locked' };
    const root = await identity.readLocalRosterSetup(profileId);
    if (!scope.live()) return { status: 'locked' };
    if (root.profileId !== profileId) return { status: 'unavailable' };
    if (root.status === 'recovery-required') return { status: 'recovery-required' };
    const rosterScope = { localProfileId: profileId, pinnedRoot: root.profileKey };
    const checkpoint = await rosters.readCheckpoint(rosterScope);
    if (!scope.live()) return { status: 'locked' };
    if (checkpoint?.quarantined) return { status: 'recovery-required' };
    const nowMs = scope.readTime();
    if (!nowMs) return { status: 'unavailable' };
    if (checkpoint) {
      // Inspect the authenticated historical proof only to distinguish expiry
      // from missing continuity. A live device always uses the actual clock.
      const proof = await rosters.readStoredProof({ ...rosterScope, nowMs: 1 });
      if (!scope.live()) return { status: 'locked' };
      if (!proof) return { status: 'recovery-required' };
      const device = await devices.get(profileId);
      if (!scope.live()) return { status: 'locked' };
      if (!device) return { status: 'recovery-required' };
      if (nowMs >= proof.record.expiresAtMs) return { status: 'roster-expired' };
      const active = await rosters.readCurrentDevice({ ...rosterScope, proof, deviceId: device.deviceId, nowMs: scope.readTime() });
      if (!scope.live()) return { status: 'locked' };
      const confirmedAt = scope.readTime();
      if (!confirmedAt) return { status: 'unavailable' };
      if (confirmedAt >= proof.record.expiresAtMs) return { status: 'roster-expired' };
      if (!active || active.deviceKey !== device.deviceKey) return { status: 'recovery-required' };
      if (!readSignalStatus) return { status: 'ready' };
      const status = await readSignalStatus({ profileId, deviceId: device.deviceId, requireCurrent: scope.live });
      if (!scope.live()) return { status: 'locked' };
      if (status !== 'missing' && status !== 'legacy') return { status };
      return { status: 'candidate', mode: status === 'legacy' ? 'signal-adopt' : 'signal',
        head: active.rosterHead, expiresAtMs: active.expiresAtMs,
        writerValidUntilMs: proof.approval.validUntilMs };
    }

    const { genesis } = root;
    if (root.status === 'fresh') {
      // An interrupted first setup may already have a valid stored key.
      await devices.get(profileId);
      return scope.live() ? { status: 'candidate', mode: 'fresh' } : { status: 'locked' };
    }
    if (!genesis) return { status: 'recovery-required' };
    const device = await devices.get(profileId);
    if (!scope.live()) return { status: 'locked' };
    if (!device || device.deviceId !== genesis.approval.writerDevice || device.deviceKey !== genesis.approval.writerKey) {
      return { status: 'recovery-required' };
    }
    if (nowMs >= genesis.record.expiresAtMs) return { status: 'roster-expired' };
    const signed = readSignedRosterDevice({ ...rosterScope, proof: genesis, deviceId: device.deviceId, nowMs });
    return signed ? { status: 'candidate', mode: 'resume', head: signed.rosterHead,
      expiresAtMs: genesis.record.expiresAtMs, writerValidUntilMs: genesis.approval.validUntilMs } : { status: 'recovery-required' };
  }

  async function preview({ profileId, requireCurrent, documentCurrent, signal }) {
    if (applying || !isId(profileId) || typeof requireCurrent !== 'function' || typeof documentCurrent !== 'function') {
      return { status: 'unavailable' };
    }
    const at = ++generation;
    proposal = undefined;
    const scope = openScope({ requireCurrent, documentCurrent, signal, clock });
    try {
      const state = await inspect(profileId, scope);
      if (state.status !== 'candidate') return state;
      const policy = signalOnly(state.mode) ? null : readWindow(await readPolicy?.({ profileId, signal }));
      if (!scope.live()) return { status: 'locked' };
      if (!policy && !signalOnly(state.mode)) return { status: 'policy-required' };
      const previewedAtMs = scope.readTime();
      const expiresAtMs = state.expiresAtMs ?? previewedAtMs + policy.rosterLifetimeMs;
      const writerValidUntilMs = state.writerValidUntilMs ?? previewedAtMs + policy.writerLifetimeMs;
      if (!previewedAtMs || ![expiresAtMs, writerValidUntilMs].every(isTime)) return { status: 'unavailable' };
      if (expiresAtMs <= previewedAtMs) return { status: 'roster-expired' };
      if (policy && (expiresAtMs - previewedAtMs > policy.rosterLifetimeMs || writerValidUntilMs - previewedAtMs > policy.writerLifetimeMs)) {
        return { status: 'policy-required' };
      }
      if (at !== generation || applying) return { status: 'unavailable' };
      const token = randomBytes(16).toString('hex');
      proposal = { token, profileId, documentCurrent, state, policy, previewedAtMs, expiresAtMs, writerValidUntilMs };
      return { status: 'setup-required', token, expiresAtMs, writerValidUntilMs };
    } catch {
      return { status: scope.live() ? 'unavailable' : 'locked' };
    }
  }

  async function apply({ profileId, token, requireCurrent, signal }) {
    if (applying || !proposal || profileId !== proposal.profileId || token !== proposal.token || typeof requireCurrent !== 'function') {
      return { status: 'unavailable' };
    }
    const { state: prepared, policy, documentCurrent, previewedAtMs, expiresAtMs, writerValidUntilMs } = proposal;
    proposal = undefined;
    applying = true;
    const scope = openScope({ requireCurrent, documentCurrent, signal, clock, start: previewedAtMs });
    try {
      const state = await inspect(profileId, scope);
      if (state.status !== 'candidate') return state;
      if (state.mode !== prepared.mode || state.head !== prepared.head) return { status: 'unavailable' };
      if (!signalOnly(prepared.mode)) {
        const latestPolicy = readWindow(await readPolicy?.({ profileId, signal }));
        if (!scope.live()) return { status: 'locked' };
        if (!sameWindow(latestPolicy, policy)) return { status: 'policy-required' };
      }
      const nowMs = scope.readTime();
      if (!nowMs) return { status: 'unavailable' };
      if (nowMs >= expiresAtMs) return { status: 'roster-expired' };
      const current = () => {
        const at = scope.readTime();
        return scope.live() && at > 0 && at < expiresAtMs;
      };
      let result = signalOnly(prepared.mode) ? { status: 'ready', rosterHead: prepared.head }
        : await identity.initializeLocalRoster({ expectedProfileId: profileId, devices, rosters,
          expiresAtMs, writerValidUntilMs, clock: scope.readTime, requireCurrent: current });
      if (result.status === 'ready' && prepareSignal && current()) {
        result = await prepareSignal({ profileId, rosterHead: result.rosterHead,
          allowCreate: prepared.mode !== 'signal-adopt', requireCurrent: current });
      }
      if (!scope.live()) return { status: 'locked' };
      const completedAt = scope.readTime();
      if (!completedAt) return { status: 'unavailable' };
      if (completedAt >= expiresAtMs) return { status: 'roster-expired' };
      const status = result.status;
      if (['ready', 'locked', 'roster-expired'].includes(status)) return { status };
      return { status: ['existing-profile', 'existing-roster', 'device-required'].includes(status) ? 'recovery-required' : 'unavailable' };
    } catch {
      return { status: scope.live() ? 'unavailable' : 'locked' };
    } finally {
      applying = false;
    }
  }

  return Object.freeze({ preview, apply });
}

module.exports = { createFriendsFirstDeviceSetup };
