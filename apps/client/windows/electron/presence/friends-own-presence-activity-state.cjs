'use strict';

const { createHash } = require('node:crypto');
const { readOwnDeviceSyncContext, sameOwnDeviceSyncContext, readOwnDeviceSyncAuthority } = require('../friends-own-device-sync-authority.cjs');
const { readSignedRosterDevice } = require('../dm-roster-reader.cjs');
const { friendsProfileIdForRoot } = require('../friends-root-public.cjs');
const { friendsProtectedStoreIdentity } = require('../friends-protected-store-identity.cjs');
const { aggregateDMPresence } = require('./dm-presence-observation.cjs');
const { isFriendsOwnPresencePolicy } = require('./friends-own-presence-policy.cjs');
const { ownPresenceAuthorizationDigest, readOwnPresenceActivity,
  decodeOwnPresenceActivityEnvelope } = require('./dm-own-presence-policy-envelope.cjs');

const namespace = 'own-presence-activity';
const maxReporters = 9; // The designated publisher is the tenth possible device.
const maxStoredBytes = 16 * 1024;
const pendingExpiryByStorage = new WeakMap();
const id = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const unavailable = Object.freeze({ status: 'unavailable' });
const stale = Object.freeze({ status: 'stale' });
const invalid = () => Object.assign(new Error('Invalid protected own-device presence observation'),
  { code: 'DM_OWN_PRESENCE_ACTIVITY_INVALID' });
const exact = (value, fields) => !!value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));

// The policy service is Main-only and comes from the current verified publisher
// provider. The caller must hold the same own-device authority.withCurrent
// fence and protected transaction (including its synchronous commit guard).
// Nothing in this store creates a transport, publisher assignment or external
// publication. Missing observations are never offline evidence.
function createFriendsOwnPresenceActivityState({ policy, storage, maxAgeMs, maxFutureSkewMs, maxActivityAgeMs }) {
  if (!isFriendsOwnPresencePolicy(policy) || !positive(maxAgeMs) || !positive(maxActivityAgeMs) ||
      !Number.isSafeInteger(maxFutureSkewMs) || maxFutureSkewMs < 0) throw invalid();

  const auth = policy.authorization;
  const authorizationDigest = ownPresenceAuthorizationDigest(auth);
  const key = auth.profileId + '.' + auth.writerDeviceId;
  const storageIdentity = storage && friendsProtectedStoreIdentity(storage);
  const pendingExpiry = () => {
    const pending = storageIdentity && pendingExpiryByStorage.get(storageIdentity);
    return pending?.key === key ? pending : null;
  };
  function expiryFloor(policyRevision) {
    const pending = pendingExpiry();
    return pending?.authorizationRevision === auth.authorizationRevision &&
      pending.authorizationDigest === authorizationDigest && pending.policyRevision === policyRevision ? pending.at : 0;
  }
  function rememberExpiry(policyRevision, at) {
    if (!storageIdentity) return;
    const pending = pendingExpiry();
    if (pending && (pending.authorizationRevision > auth.authorizationRevision ||
        pending.authorizationRevision === auth.authorizationRevision &&
        (pending.authorizationDigest !== authorizationDigest || pending.policyRevision > policyRevision) ||
        expiryFloor(policyRevision) >= at)) return;
    // Keep the observed boundary across an aborted outer transaction and the
    // next projection. A successful guarded writer also records it on disk.
    pendingExpiryByStorage.set(storageIdentity, { key, authorizationRevision: auth.authorizationRevision,
      authorizationDigest, policyRevision, at });
  }

  function readRecord(input) {
    if (!exact(input, ['version', 'authorizationRevision', 'authorizationDigest', 'policyRevision',
      'observedAtMs', 'reports']) || input.version !== 1 || !positive(input.authorizationRevision) ||
      !id(input.authorizationDigest) || !positive(input.policyRevision) || !positive(input.observedAtMs) ||
      !Array.isArray(input.reports) || input.reports.length > maxReporters) throw invalid();
    let last = '';
    const reports = input.reports.map(entry => {
      if (!Array.isArray(entry) || entry.length !== 2 || !id(entry[0]) || entry[0] <= last) throw invalid();
      const [deviceId, row] = entry;
      last = deviceId;
      if (!exact(row, ['context', 'payloadDigest', 'report']) || !id(row.payloadDigest)) throw invalid();
      const context = readOwnDeviceSyncContext(row.context);
      const report = readOwnPresenceActivity(row.report);
      if (!context || context.profileId !== auth.profileId || context.recipientDeviceId !== auth.writerDeviceId ||
          context.senderDeviceId !== deviceId || report.policyRevision !== input.policyRevision ||
          report.expiresAtMs > context.expiresAtMs) throw invalid();
      return [deviceId, { context, payloadDigest: row.payloadDigest, report }];
    });
    return { version: 1, authorizationRevision: input.authorizationRevision, authorizationDigest: input.authorizationDigest,
      policyRevision: input.policyRevision, observedAtMs: input.observedAtMs, reports };
  }

  async function load(tx) {
    const raw = await tx.getState(namespace, key);
    if (raw === null) return null;
    let canonical;
    try {
      if (!Buffer.isBuffer(raw) || !raw.length || raw.length > maxStoredBytes) throw invalid();
      const record = readRecord(JSON.parse(raw.toString('utf8')));
      canonical = Buffer.from(JSON.stringify(record));
      if (!canonical.equals(raw)) throw invalid();
      return record;
    } catch { throw invalid(); }
    finally { if (Buffer.isBuffer(raw)) raw.fill(0); canonical?.fill(0); }
  }

  async function save(tx, record) {
    const encoded = Buffer.from(JSON.stringify(record));
    try {
      if (encoded.length > maxStoredBytes) throw invalid();
      await tx.putState(namespace, key, encoded);
    } finally { encoded.fill(0); }
  }

  function assertTransportCurrent(capability, requireCurrent, deadline) {
    return policy.assertRequestTransportCurrent(capability, 'recipient', requireCurrent, deadline);
  }

  function compare(record, policyRevision) {
    if (!record) return 1;
    if (record.authorizationRevision > auth.authorizationRevision || record.policyRevision > policyRevision ||
        record.authorizationRevision === auth.authorizationRevision && record.authorizationDigest !== authorizationDigest) return -1;
    return record.authorizationRevision === auth.authorizationRevision && record.policyRevision === policyRevision ? 0 : 1;
  }

  async function confirmedPolicy(tx, report, requireCurrent) {
    const confirmed = await policy.readContactPublicationFromTransaction(tx, {
      requireCurrent, activityAtMs: report.lastActivityAtMs ?? report.observedAtMs,
    });
    return confirmed?.revision === report.policyRevision && confirmed.mode !== 'invisible' &&
      (!Object.hasOwn(report, 'lastActivityAtMs') || confirmed.shareLastActivity === true) ? confirmed : null;
  }

  async function stageReceivedFromTransaction(tx, { capability, reference, plaintext, requireCurrent }) {
    const deadline = reference?.expiresAtMs;
    const startedAt = assertTransportCurrent(capability, requireCurrent, deadline);
    const report = decodeOwnPresenceActivityEnvelope(capability.context, auth, reference, plaintext);
    const record = await load(tx);
    const confirmed = await confirmedPolicy(tx, report, requireCurrent);
    const now = assertTransportCurrent(capability, requireCurrent, deadline);
    if (now < startedAt || now < expiryFloor(report.policyRevision) || record && now < record.observedAtMs) return unavailable;
    if (report.observedAtMs - now > maxFutureSkewMs || report.expiresAtMs - report.observedAtMs > maxAgeMs) throw invalid();
    if (!confirmed) return stale;
    const order = compare(record, report.policyRevision);
    if (order < 0) return unavailable;
    // Keep every sequence floor, even after expiry, until a verified new
    // policy/assignment supersedes it. A route change alone cannot reset it.
    const rows = new Map(order === 0 ? record.reports : []);
    const deviceId = capability.context.senderDeviceId;
    const previous = rows.get(deviceId);
    const payloadDigest = createHash('sha256').update(plaintext).digest('hex');
    if (previous) {
      if (report.sequence < previous.report.sequence) return stale;
      if (report.sequence === previous.report.sequence) {
        if (!sameOwnDeviceSyncContext(previous.context, capability.context) || previous.payloadDigest !== payloadDigest) throw invalid();
        return { status: 'duplicate' };
      }
      if (report.observedAtMs < previous.report.observedAtMs) return stale;
    }
    rows.set(deviceId, { context: capability.context, payloadDigest, report });
    if (rows.size > maxReporters) throw invalid();
    await save(tx, { version: 1, authorizationRevision: auth.authorizationRevision, authorizationDigest,
      policyRevision: report.policyRevision, observedAtMs: now,
      reports: [...rows].sort(([left], [right]) => left < right ? -1 : 1) });
    assertTransportCurrent(capability, requireCurrent, deadline);
    return { status: 'applied' };
  }

  async function readReportFromTransaction(tx, { capability, requireCurrent }) {
    // Use the route deadline, not the observation deadline, to retire expired
    // observations durably while the exact own-device route is still current.
    const deadline = capability?.context?.expiresAtMs;
    assertTransportCurrent(capability, requireCurrent, deadline);
    const record = await load(tx);
    if (!record || compare(record, record.policyRevision) !== 0) return null;
    const row = new Map(record.reports).get(capability.context.senderDeviceId);
    if (!row || !sameOwnDeviceSyncContext(row.context, capability.context)) return null;
    const { report } = row;
    const confirmed = await confirmedPolicy(tx, report, requireCurrent);
    let now = assertTransportCurrent(capability, requireCurrent, deadline);
    if (!confirmed || now < record.observedAtMs) return null;
    let floor = record.observedAtMs;
    const remembered = expiryFloor(record.policyRevision);
    if (remembered > floor) {
      await save(tx, { ...record, observedAtMs: remembered });
      floor = remembered;
    }
    if (now < floor) return null;
    const crossesBoundary = at => report.expiresAtMs <= at && report.expiresAtMs > floor ||
      Object.hasOwn(report, 'lastActivityAtMs') && at - report.lastActivityAtMs > maxActivityAgeMs &&
        floor - report.lastActivityAtMs <= maxActivityAgeMs;
    let returnedAt;
    for (;;) {
      if (crossesBoundary(now)) {
        rememberExpiry(record.policyRevision, now);
        await save(tx, { ...record, observedAtMs: now });
        floor = now;
      }
      returnedAt = assertTransportCurrent(capability, requireCurrent, deadline);
      if (!crossesBoundary(returnedAt)) break;
      now = returnedAt;
    }
    if (report.expiresAtMs <= returnedAt || report.observedAtMs - returnedAt > maxFutureSkewMs ||
        report.expiresAtMs - report.observedAtMs > maxAgeMs) return null;
    const activity = report.lastActivityAtMs;
    return Object.freeze({ status: report.status, observedAtMs: report.observedAtMs, expiresAtMs: report.expiresAtMs,
      ...(confirmed.shareLastActivity && positive(activity) && activity <= returnedAt &&
        returnedAt - activity <= maxActivityAgeMs && { lastActivityAtMs: activity }) });
  }

  // The trusted Main owner holds the current signed roster and route fences
  // throughout this transaction. Capabilities are optional per remote device:
  // a missing or revoked route is missing evidence, not a smaller roster.
  // localObservation is supplied only by the publisher's verified local source.
  // This is a private projection, not permission to publish it to contacts.
  async function projectFromTransaction(tx, { profileKey, roster, capabilities, localObservation, requireCurrent }) {
    const startedAt = policy.assertPublicationCurrent(requireCurrent);
    const device = readSignedRosterDevice({ pinnedRoot: profileKey, proof: roster, deviceId: auth.writerDeviceId, nowMs: startedAt });
    if (friendsProfileIdForRoot(profileKey) !== auth.profileId || device?.rosterHead !== auth.rosterHead ||
        device.expiresAtMs < auth.validUntilMs) return unavailable;
    const eligible = new Set(roster.record.devices.map(entry => entry.deviceId));
    if (!Array.isArray(capabilities) || capabilities.length > maxReporters) throw invalid();
    const routes = new Map();
    for (const capability of capabilities) {
      const authority = readOwnDeviceSyncAuthority(capability);
      const context = capability?.context;
      if (!authority || capability.role !== 'recipient' || capability.deviceId !== auth.writerDeviceId ||
          context.profileId !== auth.profileId || context.rosterHead !== auth.rosterHead ||
          context.recipientDeviceId !== auth.writerDeviceId || !eligible.has(context.senderDeviceId) ||
          routes.has(context.senderDeviceId)) throw invalid();
      routes.set(context.senderDeviceId, { capability, authority });
    }

    const record = await load(tx);
    const confirmed = await policy.readContactPublicationFromTransaction(tx, { requireCurrent });
    const checkedAt = policy.assertPublicationCurrent(requireCurrent);
    if (!confirmed || confirmed.mode === 'invisible' || checkedAt < startedAt ||
        record && checkedAt < record.observedAtMs || compare(record, confirmed.revision) < 0) return unavailable;
    const currentRecord = compare(record, confirmed.revision) === 0;
    const rows = new Map(currentRecord ? record.reports : []);
    const candidates = [];
    // Persist expiry for previously accepted reports even if their route is
    // already gone. Only the live candidates below contribute to a projection.
    const storedDeadlines = [...rows].filter(([deviceId]) => eligible.has(deviceId))
      .map(([, row]) => ({ body: row.report, deadline: row.report.expiresAtMs }));
    async function addCandidate(report, route) {
      if (report.policyRevision !== confirmed.revision ||
          report.expiresAtMs - report.observedAtMs > maxAgeMs ||
          report.observedAtMs - checkedAt > maxFutureSkewMs ||
          !await confirmedPolicy(tx, report, requireCurrent)) return;
      candidates.push({ body: report, route,
        deadline: Math.min(report.expiresAtMs, route?.capability.context.expiresAtMs ?? auth.validUntilMs,
          auth.validUntilMs, device.expiresAtMs) });
    }
    for (const [deviceId, route] of routes) {
      const row = rows.get(deviceId);
      if (row && sameOwnDeviceSyncContext(row.context, route.capability.context) && route.authority.current() === true) {
        assertTransportCurrent(route.capability, requireCurrent, route.capability.context.expiresAtMs);
        await addCandidate(row.report, route);
      }
    }
    if (localObservation != null) await addCandidate(readOwnPresenceActivity(localObservation), null);

    // Reuse the durable clock boundary rule from the restored aggregation.
    // Even an expiry crossed during an asynchronous state write must not be
    // revived by a later wall-clock rollback.
    let now = policy.assertPublicationCurrent(requireCurrent);
    if (now < checkedAt) return unavailable;
    let floor = record?.observedAtMs ?? 0;
    const saveFloor = observedAtMs => save(tx, { version: 1, authorizationRevision: auth.authorizationRevision,
      authorizationDigest, policyRevision: confirmed.revision, observedAtMs, reports: [...rows] });
    const remembered = expiryFloor(confirmed.revision);
    if (remembered > floor) {
      await saveFloor(remembered);
      floor = remembered;
    }
    if (now < floor) return unavailable;
    const deadlines = [...storedDeadlines, ...candidates];
    const crossesBoundary = at => deadlines.some(({ body, deadline }) => deadline <= at && deadline > floor ||
      Object.hasOwn(body, 'lastActivityAtMs') && at - body.lastActivityAtMs > maxActivityAgeMs &&
        floor - body.lastActivityAtMs <= maxActivityAgeMs);
    let returnedAt;
    let liveCandidates;
    for (;;) {
      if (crossesBoundary(now)) {
        rememberExpiry(confirmed.revision, now);
        await saveFloor(now);
        floor = now;
      }
      liveCandidates = candidates.filter(({ route }) => !route || route.authority.current() === true);
      // Route checks can also observe a later clock; sample the projection
      // time after them, then retire any newly crossed boundaries.
      returnedAt = policy.assertPublicationCurrent(requireCurrent);
      if (!crossesBoundary(returnedAt)) break;
      now = returnedAt;
    }
    const fresh = liveCandidates.filter(({ body, deadline }) => deadline > returnedAt &&
      body.observedAtMs - returnedAt <= maxFutureSkewMs);
    const aggregate = aggregateDMPresence(fresh.map(({ body }) => body), eligible.size, returnedAt, maxActivityAgeMs);
    if (aggregate.status === 'unavailable') return unavailable;
    const status = aggregate.status === 'offline' ? 'offline'
      : confirmed.mode === 'dnd' ? 'dnd' : confirmed.mode === 'away' ? 'away' : aggregate.status;
    const activity = confirmed.shareLastActivity ? aggregate.lastActivityAtMs : undefined;
    const expiresAtMs = Math.min(...fresh.map(({ deadline }) => deadline),
      activity === undefined ? Infinity : Math.min(Number.MAX_SAFE_INTEGER, activity + maxActivityAgeMs + 1));
    return Object.freeze({ status, expiresAtMs, ...(activity !== undefined && { lastActivityAtMs: activity }) });
  }

  return Object.freeze({ assertTransportCurrent, stageReceivedFromTransaction, readReportFromTransaction, projectFromTransaction });
}

module.exports = { createFriendsOwnPresenceActivityState };
