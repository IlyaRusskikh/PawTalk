'use strict';

const { readOwnDeviceSyncAuthority } = require('../../../electron/friends-own-device-sync-authority.cjs');
const { readOwnPresenceAuthorization, ownPresenceAuthorizationDigest, readOwnPresencePolicy,
  decodeOwnPresencePolicyEnvelope } = require('./dm-own-presence-policy-envelope.cjs');

const namespace = 'own-presence-policy';
const maxRecordBytes = 1024;
const unavailable = Object.freeze({ status: 'unavailable' });
const stale = Object.freeze({ status: 'stale' });
const quarantined = Object.freeze({ status: 'quarantined' });
const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => Object.assign(new Error('Invalid protected Friends presence policy state'), { code: 'DM_OWN_PRESENCE_POLICY_STATE_INVALID' });

class ScopeLost extends Error {
  constructor() {
    super('Private Friends presence policy scope is no longer current');
    this.code = 'DM_OWN_PRESENCE_POLICY_SCOPE_LOST';
  }
}

function readRecord(input) {
  if (input?.version !== 1 || !positive(input.authorizationRevision) || !isId(input.authorizationDigest) ||
      !positive(input.observedAtMs) || typeof input.quarantined !== 'boolean') throw invalid();
  return { version: 1, authorizationRevision: input.authorizationRevision, authorizationDigest: input.authorizationDigest,
    observedAtMs: input.observedAtMs, quarantined: input.quarantined, policy: readOwnPresencePolicy(input.policy) };
}

function samePolicy(left, right) {
  return left.revision === right.revision && left.mode === right.mode && left.shareLastActivity === right.shareLastActivity;
}

// The owner supplies a specific independently verified private assignment and
// its current roster fence. A change of route never resets the local revision
// floor. No read here authorizes publication to contacts.
function createFriendsOwnPresencePolicy({ storage, profileId, deviceId, authorization: input,
  requireAuthorizationCurrent, clock = Date.now }) {
  const authorization = readOwnPresenceAuthorization(input);
  if (!authorization || authorization.profileId !== profileId || !isId(deviceId) ||
      typeof storage?.transaction !== 'function' || typeof clock !== 'function' || typeof requireAuthorizationCurrent !== 'function') {
    throw invalid();
  }
  const authorizationDigest = ownPresenceAuthorizationDigest(authorization);
  const key = `${profileId}.${deviceId}`;
  let last = 0;

  function assertCurrent(requireCurrent, deadline = authorization.validUntilMs) {
    if (typeof requireCurrent !== 'function') throw invalid();
    if (requireCurrent() !== true || requireAuthorizationCurrent(authorization) !== true) throw new ScopeLost();
    const now = clock();
    if (!positive(now) || !positive(deadline) || now < last) throw new ScopeLost();
    last = now;
    if (now >= Math.min(deadline, authorization.validUntilMs)) throw new ScopeLost();
    return now;
  }

  async function load(tx) {
    const raw = await tx.getState(namespace, key);
    if (raw === null) return null;
    try {
      if (!Buffer.isBuffer(raw) || !raw.length || raw.length > maxRecordBytes) throw invalid();
      let stored;
      try { stored = readRecord(JSON.parse(raw.toString('utf8'))); } catch { throw invalid(); }
      const expected = Buffer.from(JSON.stringify(stored));
      try {
        if (!raw.equals(expected)) throw invalid();
        return stored;
      } finally { expected.fill(0); }
    } finally { if (Buffer.isBuffer(raw)) raw.fill(0); }
  }

  async function save(tx, previous, policy, now, conflict = false) {
    const next = conflict ? { ...previous, observedAtMs: now, quarantined: true } : {
      version: 1, authorizationRevision: authorization.authorizationRevision, authorizationDigest,
      observedAtMs: now, quarantined: false, policy,
    };
    const encoded = Buffer.from(JSON.stringify(next));
    try { await tx.putState(namespace, key, encoded); } finally { encoded.fill(0); }
  }

  function compareAuthority(previous) {
    if (!previous) return 1;
    if (previous.authorizationRevision === authorization.authorizationRevision) {
      return previous.authorizationDigest === authorizationDigest ? 0 : null;
    }
    return Math.sign(authorization.authorizationRevision - previous.authorizationRevision);
  }

  async function transaction(requireCurrent, work) {
    try {
      return await storage.transaction(async tx => {
        assertCurrent(requireCurrent);
        const previous = await load(tx);
        const now = assertCurrent(requireCurrent);
        if (previous && now < previous.observedAtMs) return unavailable;
        const authorityOrder = compareAuthority(previous);
        if (authorityOrder === null || authorityOrder < 0) return unavailable;
        if (previous?.quarantined) return quarantined;
        return work(tx, previous, now, authorityOrder);
      }, () => assertCurrent(requireCurrent));
    } catch (error) {
      if (error instanceof ScopeLost) return unavailable;
      throw error;
    }
  }

  function confirm({ expectedRevision, mode, shareLastActivity, requireCurrent }) {
    if (deviceId !== authorization.writerDeviceId || !Number.isSafeInteger(expectedRevision) || expectedRevision < 0 ||
        !positive(expectedRevision + 1) || expectedRevision < authorization.minimumRevision ||
        typeof requireCurrent !== 'function') return Promise.resolve(unavailable);
    const policy = readOwnPresencePolicy({ revision: expectedRevision + 1, mode, shareLastActivity });
    const selected = Object.freeze({ profileId, deviceId, expectedRevision, mode, shareLastActivity });
    return transaction(() => requireCurrent(selected), async (tx, previous, now, authorityOrder) => {
      if (previous?.policy.revision === policy.revision && authorityOrder === 0 && samePolicy(previous.policy, policy)) {
        return { status: 'confirmed', policy: previous.policy };
      }
      if ((previous?.policy.revision ?? 0) !== expectedRevision) return unavailable;
      await save(tx, previous, policy, now);
      return { status: 'confirmed', policy };
    });
  }

  function readConfirmed({ requireCurrent }) {
    return transaction(requireCurrent, (_tx, previous, _now, authorityOrder) =>
      authorityOrder === 0 && previous.policy.revision >= authorization.minimumRevision
        ? { status: 'confirmed', policy: previous.policy } : unavailable);
  }

  function assertTransportCurrent(capability, role, requireCurrent, deadline) {
    const transport = readOwnDeviceSyncAuthority(capability);
    if (!transport || capability.role !== role || capability.deviceId !== deviceId || capability.context.profileId !== profileId ||
        capability.context.rosterHead !== authorization.rosterHead || capability.context.senderDeviceId !== authorization.writerDeviceId ||
        transport.current() !== true) throw new ScopeLost();
    return assertCurrent(requireCurrent, deadline);
  }

  async function readForSendFromTransaction(tx, { capability, requireCurrent, expiresAtMs }) {
    assertTransportCurrent(capability, 'sender', requireCurrent, expiresAtMs);
    const previous = await load(tx);
    const now = assertTransportCurrent(capability, 'sender', requireCurrent, expiresAtMs);
    return previous && !previous.quarantined && now >= previous.observedAtMs && compareAuthority(previous) === 0 &&
      previous.policy.revision >= authorization.minimumRevision ? previous.policy : null;
  }

  // Use inside the authenticated own-device lane's existing Signal writer.
  // That outer writer must hold the exact roster and permission lease and
  // call this scope's guard again at commit with the same deadline.
  async function stageReceivedFromTransaction(tx, { capability, reference, plaintext, requireCurrent }) {
    const deadline = reference?.expiresAtMs;
    assertTransportCurrent(capability, 'recipient', requireCurrent, deadline);
    const policy = decodeOwnPresencePolicyEnvelope(capability.context, authorization, reference, plaintext);
    const previous = await load(tx);
    const now = assertTransportCurrent(capability, 'recipient', requireCurrent, deadline);
    if (previous && now < previous.observedAtMs) throw new ScopeLost();
    const authorityOrder = compareAuthority(previous);
    if (authorityOrder === null || authorityOrder < 0) throw new ScopeLost();
    if (previous?.quarantined) return quarantined;
    if (previous && policy.revision <= previous.policy.revision) {
      if (policy.revision < previous.policy.revision || authorityOrder > 0) return stale;
      if (samePolicy(previous.policy, policy)) return { status: 'duplicate' };
      await save(tx, previous, policy, now, true);
      return quarantined;
    }
    await save(tx, previous, policy, now);
    return { status: 'applied' };
  }

  return Object.freeze({ authorization, assertTransportCurrent, confirm, readConfirmed, readForSendFromTransaction,
    stageReceivedFromTransaction });
}

module.exports = { createFriendsOwnPresencePolicy };
