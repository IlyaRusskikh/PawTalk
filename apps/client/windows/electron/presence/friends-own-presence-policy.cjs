'use strict';

const { friendsProtectedStoreIdentity } = require('../friends-protected-store-identity.cjs');

const { readOwnDeviceSyncAuthority } = require('../friends-own-device-sync-authority.cjs');
const { readOwnPresenceAuthorization, ownPresenceAuthorizationDigest, readOwnPresencePolicy,
  decodeOwnPresencePolicyEnvelope, readOwnPresenceRequest, decodeOwnPresenceRequestEnvelope,
  decodeOwnPresenceConfirmation } = require('./dm-own-presence-policy-envelope.cjs');

const namespace = 'own-presence-policy';
const requests = 'own-presence-requests';
const localActivity = 'own-presence-local-activity';
const maxRecordBytes = 1024;
const maxRequesters = 9; // Signed roster permits ten devices, including the author.
const policyServices = new WeakSet();
const localActivityFloors = new WeakMap();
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

function readRequestRecord(row) {
  if (row?.version !== 1 || !isId(row.authorizationDigest) || !positive(row.expiresAtMs) ||
      typeof row.confirmed !== 'boolean') throw invalid();
  return { version: 1, authorizationDigest: row.authorizationDigest, expiresAtMs: row.expiresAtMs,
    confirmed: row.confirmed, request: readOwnPresenceRequest(row.request) };
}

function readRequestRows(value) {
  if (!Array.isArray(value) || value.length > maxRequesters) throw invalid();
  let last = '';
  return value.map(entry => {
    if (!Array.isArray(entry) || entry.length !== 2 || !isId(entry[0]) || entry[0] <= last) throw invalid();
    last = entry[0];
    return [last, readRequestRecord(entry[1])];
  });
}

function readLocalActivityRecord(row) {
  const hasRetryFloor = row != null && Object.hasOwn(row, 'retryFloorAtMs');
  const fields = ['version', 'authorizationRevision', 'authorizationDigest', 'policyRevision', 'sequence',
    'activityAtMs', 'checkedAtMs', 'expiresAtMs', 'activityExpiresAtMs', 'retired', ...(hasRetryFloor ? ['retryFloorAtMs'] : [])];
  if (!row || typeof row !== 'object' || Array.isArray(row) || Reflect.ownKeys(row).length !== fields.length ||
      !fields.every(field => Object.hasOwn(row, field)) || row.version !== 1 ||
      !isId(row.authorizationDigest) || ![row.authorizationRevision, row.policyRevision, row.sequence, row.activityAtMs,
        row.checkedAtMs, row.expiresAtMs, row.activityExpiresAtMs].every(positive) ||
      row.activityAtMs > row.checkedAtMs || row.activityAtMs >= row.expiresAtMs ||
      row.activityAtMs >= row.activityExpiresAtMs || row.activityExpiresAtMs > row.expiresAtMs ||
      (hasRetryFloor && (!positive(row.retryFloorAtMs) || row.retryFloorAtMs >= row.activityAtMs)) ||
      typeof row.retired !== 'boolean') throw invalid();
  return Object.fromEntries(fields.map(field => [field, row[field]]));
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
  const storageIdentity = friendsProtectedStoreIdentity(storage);
  let activityFloors = localActivityFloors.get(storageIdentity);
  if (!activityFloors) {
    activityFloors = new Map();
    localActivityFloors.set(storageIdentity, activityFloors);
  }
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

  async function loadRecord(tx, space, recordKey, validate, limit = maxRecordBytes) {
    const raw = await tx.getState(space, recordKey);
    if (raw === null) return null;
    try {
      if (!Buffer.isBuffer(raw) || !raw.length || raw.length > limit) throw invalid();
      let stored;
      try { stored = validate(JSON.parse(raw.toString('utf8'))); } catch { throw invalid(); }
      const expected = Buffer.from(JSON.stringify(stored));
      try {
        if (!raw.equals(expected)) throw invalid();
        return stored;
      } finally { expected.fill(0); }
    } finally { if (Buffer.isBuffer(raw)) raw.fill(0); }
  }

  function load(tx) { return loadRecord(tx, namespace, key, readRecord); }

  async function storeRecord(tx, space, recordKey, record) {
    const encoded = Buffer.from(JSON.stringify(record));
    try { await tx.putState(space, recordKey, encoded); } finally { encoded.fill(0); }
  }

  async function loadLocalActivity(tx) {
    const row = await loadRecord(tx, localActivity, key, readLocalActivityRecord);
    const checkedAtMs = activityFloors.get(key);
    if (!row || !checkedAtMs || row.checkedAtMs >= checkedAtMs) return row;
    const checked = { ...row, checkedAtMs };
    await storeRecord(tx, localActivity, key, checked);
    return checked;
  }

  async function save(tx, previous, policy, now, conflict = false) {
    const next = conflict ? { ...previous, observedAtMs: now, quarantined: true } : {
      version: 1, authorizationRevision: authorization.authorizationRevision, authorizationDigest,
      observedAtMs: now, quarantined: false, policy,
    };
    return storeRecord(tx, namespace, key, next);
  }

  function compareAuthority(previous) {
    if (!previous) return 1;
    if (previous.authorizationRevision === authorization.authorizationRevision) {
      return previous.authorizationDigest === authorizationDigest ? 0 : null;
    }
    return Math.sign(authorization.authorizationRevision - previous.authorizationRevision);
  }

  function revisionFloor(previous) {
    return Math.max(previous?.policy.revision ?? 0, authorization.minimumRevision);
  }

  async function transaction(requireCurrent, work, deadline = () => authorization.validUntilMs) {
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
      }, () => assertCurrent(requireCurrent, deadline()));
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
      if (revisionFloor(previous) !== expectedRevision) return unavailable;
      await save(tx, previous, policy, now);
      return { status: 'confirmed', policy };
    });
  }

  function readConfirmed({ requireCurrent }) {
    return transaction(requireCurrent, (_tx, previous, _now, authorityOrder) =>
      authorityOrder === 0 && previous.policy.revision >= authorization.minimumRevision
        ? { status: 'confirmed', policy: previous.policy } : unavailable);
  }

  function readRevision({ requireCurrent }) {
    return transaction(requireCurrent, (_tx, previous) => revisionFloor(previous));
  }

  function liveRequest(row, now) {
    return row && row.authorizationDigest === authorizationDigest && now < row.expiresAtMs;
  }

  async function loadRequests(tx) {
    return new Map(await loadRecord(tx, requests, key, readRequestRows, maxRequesters * maxRecordBytes) ?? []);
  }

  async function storeRequests(tx, rows, now) {
    const retained = [...rows].filter(([, row]) => liveRequest(row, now)).sort(([first], [second]) => first < second ? -1 : 1);
    if (retained.length > maxRequesters) throw invalid();
    await storeRecord(tx, requests, key, retained);
  }

  async function savePending(tx, requesterId, request, expiresAtMs, now) {
    const rows = await loadRequests(tx);
    const previous = rows.get(requesterId);
    if (liveRequest(previous, now)) {
      if (previous.request.requestId === request.requestId) {
        return previous.expiresAtMs === expiresAtMs && JSON.stringify(previous.request) === JSON.stringify(request)
          ? { status: previous.confirmed ? 'confirmed' : 'duplicate' } : unavailable;
      }
      if (!previous.confirmed && previous.request.expectedRevision >= request.expectedRevision) return unavailable;
    }
    rows.set(requesterId, { version: 1, authorizationDigest, expiresAtMs, confirmed: false, request });
    await storeRequests(tx, rows, now);
    return { status: 'pending' };
  }

  function queueRequest({ input, expiresAtMs, requireCurrent }) {
    if (deviceId === authorization.writerDeviceId || !positive(expiresAtMs) || expiresAtMs > authorization.validUntilMs ||
        typeof requireCurrent !== 'function') return Promise.resolve(unavailable);
    const request = readOwnPresenceRequest(input);
    const selected = Object.freeze({ profileId, deviceId, request, expiresAtMs });
    return transaction(() => requireCurrent(selected), async (tx, previous, now) => {
      if (now >= expiresAtMs || request.expectedRevision !== revisionFloor(previous)) return unavailable;
      const result = await savePending(tx, deviceId, request, expiresAtMs, now);
      // A pending local policy change must not leave an earlier Paw action
      // eligible for reporting if the request later expires without confirmation.
      if (result.status === 'pending') {
        const activity = await loadRecord(tx, localActivity, key, readLocalActivityRecord);
        if (activity && !activity.retired) await storeRecord(tx, localActivity, key,
          { ...activity, retired: true, checkedAtMs: Math.max(now, activity.checkedAtMs) });
      }
      return result;
    }, () => expiresAtMs);
  }

  function readPending({ requesterId = deviceId, requireCurrent }) {
    if (!isId(requesterId) || requesterId === authorization.writerDeviceId ||
        (deviceId !== requesterId && deviceId !== authorization.writerDeviceId)) return Promise.resolve(unavailable);
    return transaction(requireCurrent, async (tx, _previous, now) => {
      const row = (await loadRequests(tx)).get(requesterId);
      return liveRequest(row, now) ? { status: row.confirmed ? 'confirmed' : 'pending',
        request: row.request, expiresAtMs: row.expiresAtMs } : unavailable;
    });
  }

  function confirmPending({ requesterId, requestId, requireCurrent }) {
    if (deviceId !== authorization.writerDeviceId || !isId(requesterId) || requesterId === deviceId ||
        typeof requireCurrent !== 'function') return Promise.resolve(unavailable);
    let confirmBy = authorization.validUntilMs;
    const selected = Object.freeze({ profileId, deviceId, requesterId, requestId });
    return transaction(() => requireCurrent(selected), async (tx, previous, now, order) => {
      const rows = await loadRequests(tx);
      const row = rows.get(requesterId);
      if (!liveRequest(row, now) || row.request.requestId !== requestId) return unavailable;
      confirmBy = row.expiresAtMs;
      const { expectedRevision, mode, shareLastActivity } = row.request;
      const policy = readOwnPresencePolicy({ revision: expectedRevision + 1, mode, shareLastActivity });
      if (row.confirmed) return order === 0 && samePolicy(previous.policy, policy) ? { status: 'confirmed', policy } : unavailable;
      if (revisionFloor(previous) !== expectedRevision) return stale;
      rows.set(requesterId, { ...row, confirmed: true });
      await storeRequests(tx, rows, now);
      await save(tx, previous, policy, now);
      return { status: 'confirmed', policy };
    }, () => confirmBy);
  }

  function assertRequestTransportCurrent(capability, role, requireCurrent, deadline) {
    const transport = readOwnDeviceSyncAuthority(capability);
    if (!transport || capability.role !== role || capability.deviceId !== deviceId || capability.context.profileId !== profileId ||
        capability.context.rosterHead !== authorization.rosterHead || capability.context.recipientDeviceId !== authorization.writerDeviceId ||
        transport.current() !== true) throw new ScopeLost();
    return assertCurrent(requireCurrent, deadline);
  }

  async function readRequestForSend(tx, { capability, requireCurrent, expiresAtMs, operationId }) {
    assertRequestTransportCurrent(capability, 'sender', requireCurrent, expiresAtMs);
    const row = (await loadRequests(tx)).get(deviceId);
    const now = assertRequestTransportCurrent(capability, 'sender', requireCurrent, expiresAtMs);
    return liveRequest(row, now) && !row.confirmed && row.request.requestId === operationId && expiresAtMs <= row.expiresAtMs
      ? row.request : null;
  }

  async function stageReceivedRequest(tx, { capability, reference, plaintext, requireCurrent }) {
    const deadline = reference?.expiresAtMs;
    assertRequestTransportCurrent(capability, 'recipient', requireCurrent, deadline);
    const request = decodeOwnPresenceRequestEnvelope(capability.context, authorization, reference, plaintext);
    const previous = await load(tx);
    const now = assertRequestTransportCurrent(capability, 'recipient', requireCurrent, deadline);
    const order = compareAuthority(previous);
    if (order === null || order < 0 || previous?.quarantined || previous && now < previous.observedAtMs) throw new ScopeLost();
    const confirmedRevision = revisionFloor(previous);
    if (request.expectedRevision < confirmedRevision) return stale;
    if (request.expectedRevision !== confirmedRevision) return unavailable;
    return savePending(tx, capability.context.senderDeviceId, request, deadline, now);
  }

  async function readConfirmationForSend(tx, { capability, requireCurrent, expiresAtMs, operationId }) {
    assertTransportCurrent(capability, 'sender', requireCurrent, expiresAtMs);
    const row = (await loadRequests(tx)).get(capability.context.recipientDeviceId);
    const now = assertTransportCurrent(capability, 'sender', requireCurrent, expiresAtMs);
    return liveRequest(row, now) && row.confirmed && row.request.requestId === operationId && expiresAtMs <= row.expiresAtMs
      ? row.request : null;
  }

  async function stageReceivedConfirmation(tx, { capability, reference, plaintext, requireCurrent }) {
    const deadline = reference?.expiresAtMs;
    assertTransportCurrent(capability, 'recipient', requireCurrent, deadline);
    const request = decodeOwnPresenceConfirmation(capability.context, authorization, reference, plaintext);
    const rows = await loadRequests(tx);
    const row = rows.get(deviceId);
    const previous = await load(tx);
    const now = assertTransportCurrent(capability, 'recipient', requireCurrent, deadline);
    if (!liveRequest(row, now) || deadline > row.expiresAtMs ||
        JSON.stringify(row.request) !== JSON.stringify(request)) return stale;
    const order = compareAuthority(previous);
    if (order === null || order < 0 || previous?.quarantined || previous && now < previous.observedAtMs) throw new ScopeLost();
    const policy = readOwnPresencePolicy({ revision: request.expectedRevision + 1, mode: request.mode,
      shareLastActivity: request.shareLastActivity });
    if (previous?.policy.revision === policy.revision && order > 0) return stale;
    if (previous?.policy.revision === policy.revision && !samePolicy(previous.policy, policy)) {
      await save(tx, previous, policy, now, true);
      return quarantined;
    }
    if (row.confirmed) return { status: 'duplicate' };
    if (!previous || policy.revision > previous.policy.revision) await save(tx, previous, policy, now);
    rows.set(deviceId, { ...row, confirmed: true });
    await storeRequests(tx, rows, now);
    return { status: 'confirmed' };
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

  // Trusted Main Paw actions only, never transport/focus/system-idle events.
  // Local storage does not create an observation from a policy or route read.
  async function activityPermission(tx, previous, requireCurrent) {
    const pending = deviceId === authorization.writerDeviceId ? null : (await loadRequests(tx)).get(deviceId);
    const now = assertCurrent(requireCurrent);
    return previous && !previous.quarantined && compareAuthority(previous) === 0 &&
      previous.policy.revision >= authorization.minimumRevision && previous.policy.mode !== 'invisible' &&
      now >= previous.observedAtMs && !(liveRequest(pending, now) && !pending.confirmed)
      ? { policy: previous.policy, confirmedAtMs: Math.max(previous.observedAtMs,
        pending && pending.authorizationDigest === authorizationDigest && !pending.confirmed ? pending.expiresAtMs - 1 : 0), now } : null;
  }

  function recordLocalActivity({ activityAtMs, maxAgeMs, maxActivityAgeMs, requireCurrent, verifyPublisher = () => true }) {
    if (![activityAtMs, maxAgeMs, maxActivityAgeMs].every(positive) ||
        typeof requireCurrent !== 'function' || typeof verifyPublisher !== 'function') return Promise.resolve(unavailable);
    const expiresAtMs = Math.min(authorization.validUntilMs, activityAtMs + Math.min(maxAgeMs, Number.MAX_SAFE_INTEGER - activityAtMs));
    if (expiresAtMs <= activityAtMs) return Promise.resolve(unavailable);
    return transaction(requireCurrent, async (tx, previous) => {
      if (await verifyPublisher(tx) !== true) return unavailable;
      const row = await loadLocalActivity(tx);
      const permission = await activityPermission(tx, previous, requireCurrent);
      if (!permission || activityAtMs <= permission.confirmedAtMs || activityAtMs > permission.now ||
          permission.now >= expiresAtMs || row && (permission.now < row.checkedAtMs ||
            row.authorizationRevision > authorization.authorizationRevision ||
            row.authorizationRevision === authorization.authorizationRevision && row.authorizationDigest !== authorizationDigest ||
            row.policyRevision > permission.policy.revision || activityAtMs < row.activityAtMs)) return unavailable;
      if (row?.activityAtMs === activityAtMs) {
        return !row.retired && row.authorizationDigest === authorizationDigest && row.policyRevision === permission.policy.revision &&
          permission.now < row.expiresAtMs ? { status: 'duplicate', sequence: row.sequence } : unavailable;
      }
      const sequence = (row?.sequence ?? 0) + 1;
      if (!positive(sequence)) throw invalid();
      const retryFloorAtMs = row?.retired ? row.checkedAtMs : row?.retryFloorAtMs;
      if (retryFloorAtMs && activityAtMs <= retryFloorAtMs) return unavailable;
      const activityExpiresAtMs = Math.min(expiresAtMs, activityAtMs + Math.min(maxActivityAgeMs, Number.MAX_SAFE_INTEGER - activityAtMs));
      await storeRecord(tx, localActivity, key, { version: 1, authorizationRevision: authorization.authorizationRevision,
        authorizationDigest, policyRevision: permission.policy.revision, sequence, activityAtMs,
        checkedAtMs: permission.now, expiresAtMs, activityExpiresAtMs, retired: false,
        ...(retryFloorAtMs && { retryFloorAtMs }) });
      return { status: 'recorded', sequence };
    }, () => expiresAtMs);
  }

  async function readLocalActivityFromTransaction(tx, { requireCurrent, capActivityDeadline = false }) {
    const startedAt = assertCurrent(requireCurrent);
    const previous = await load(tx);
    const row = await loadLocalActivity(tx);
    const permission = await activityPermission(tx, previous, requireCurrent);
    if (!permission || !row || row.retired || row.authorizationDigest !== authorizationDigest ||
        row.policyRevision !== permission.policy.revision || row.activityAtMs <= permission.confirmedAtMs ||
        permission.now < startedAt || permission.now < row.checkedAtMs || permission.now < row.activityAtMs) return null;
    let now = permission.now;
    let floor = row.checkedAtMs;
    const crosses = at => row.expiresAtMs <= at && row.expiresAtMs > floor ||
      row.activityExpiresAtMs <= at && row.activityExpiresAtMs > floor;
    let returnedAt;
    for (;;) {
      if (crosses(now)) {
        // A caller can still abort the transaction after this observation.
        // Keep the floor for a new policy instance and write it on the next access.
        activityFloors.set(key, Math.max(now, activityFloors.get(key) ?? 0));
        await storeRecord(tx, localActivity, key, { ...row, checkedAtMs: now });
        floor = now;
      }
      returnedAt = assertCurrent(requireCurrent);
      if (!crosses(returnedAt)) break;
      now = returnedAt;
    }
    if (returnedAt >= row.expiresAtMs) return null;
    const disclose = permission.policy.shareLastActivity && returnedAt < row.activityExpiresAtMs;
    // A packet carrying last activity must not outlive the locally approved
    // disclosure window, even if a transport uses a different age limit.
    const expiresAtMs = capActivityDeadline && disclose ? row.activityExpiresAtMs : row.expiresAtMs;
    return Object.freeze({ policyRevision: row.policyRevision, sequence: row.sequence, observedAtMs: row.activityAtMs,
      expiresAtMs, status: 'available', ...(disclose && { lastActivityAtMs: row.activityAtMs }) });
  }

  async function permitsActivityRetryFromTransaction(tx, { policyRevision, observedAtMs, sharesTimestamp, expiresAtMs, requireCurrent }) {
    assertCurrent(requireCurrent, expiresAtMs);
    const previous = await load(tx);
    const row = await loadLocalActivity(tx);
    const permission = await activityPermission(tx, previous, requireCurrent);
    const now = assertCurrent(requireCurrent, expiresAtMs);
    return !!(permission && row && !row.retired && row.authorizationDigest === authorizationDigest &&
      permission.policy.revision === policyRevision && row.policyRevision === policyRevision &&
      observedAtMs > Math.max(permission.confirmedAtMs, row.retryFloorAtMs ?? 0) && observedAtMs <= row.activityAtMs &&
      row.checkedAtMs <= now && now < row.expiresAtMs && (!sharesTimestamp || permission.policy.shareLastActivity));
  }

  function assertPublicationCurrent(requireCurrent) {
    if (deviceId !== authorization.writerDeviceId) throw new ScopeLost();
    return assertCurrent(requireCurrent);
  }

  async function readContactPublicationFromTransaction(tx, { requireCurrent, activityAtMs }) {
    if (deviceId !== authorization.writerDeviceId) return null;
    assertCurrent(requireCurrent);
    const previous = await load(tx);
    const now = assertCurrent(requireCurrent);
    if (activityAtMs !== undefined && (!positive(activityAtMs) || activityAtMs <= (previous?.observedAtMs ?? 0))) return null;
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

  const service = Object.freeze({ authorization, assertTransportCurrent, confirm, readConfirmed, readRevision, readForSendFromTransaction,
    assertPublicationCurrent, readContactPublicationFromTransaction, recordLocalActivity, readLocalActivityFromTransaction,
    permitsActivityRetryFromTransaction,
    stageReceivedFromTransaction, queueRequest, readPending, confirmPending, readRequestForSend, stageReceivedRequest,
    assertRequestTransportCurrent, readConfirmationForSend, stageReceivedConfirmation });
  policyServices.add(service);
  return service;
}

const isFriendsOwnPresencePolicy = service => policyServices.has(service);

async function readProtectedPresenceRevision(tx, profileId, deviceId) {
  const raw = await tx.getState(namespace, `${profileId}.${deviceId}`);
  if (raw === null) return 0;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > maxRecordBytes) throw invalid();
    const stored = readRecord(JSON.parse(raw.toString('utf8')));
    if (JSON.stringify(stored) !== raw.toString('utf8') || stored.quarantined) throw invalid();
    return stored.policy.revision;
  } finally { if (Buffer.isBuffer(raw)) raw.fill(0); }
}

module.exports = { createFriendsOwnPresencePolicy, isFriendsOwnPresencePolicy, readProtectedPresenceRevision };
