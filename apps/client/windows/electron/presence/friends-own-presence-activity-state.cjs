'use strict';

const { createHash } = require('node:crypto');
const { readOwnDeviceSyncContext, sameOwnDeviceSyncContext } = require('../friends-own-device-sync-authority.cjs');
const { isFriendsOwnPresencePolicy } = require('./friends-own-presence-policy.cjs');
const { ownPresenceAuthorizationDigest, readOwnPresenceActivity,
  decodeOwnPresenceActivityEnvelope } = require('./dm-own-presence-policy-envelope.cjs');

const namespace = 'own-presence-activity';
const maxReporters = 9; // The designated publisher is the tenth possible device.
const maxStoredBytes = 16 * 1024;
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
function createFriendsOwnPresenceActivityState({ policy, maxAgeMs, maxFutureSkewMs, maxActivityAgeMs }) {
  if (!isFriendsOwnPresencePolicy(policy) || !positive(maxAgeMs) || !positive(maxActivityAgeMs) ||
      !Number.isSafeInteger(maxFutureSkewMs) || maxFutureSkewMs < 0) throw invalid();

  const auth = policy.authorization;
  const authorizationDigest = ownPresenceAuthorizationDigest(auth);
  const key = auth.profileId + '.' + auth.writerDeviceId;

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
    if (now < startedAt || record && now < record.observedAtMs) return unavailable;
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
    const crossesBoundary = at => report.expiresAtMs <= at && report.expiresAtMs > floor ||
      Object.hasOwn(report, 'lastActivityAtMs') && at - report.lastActivityAtMs > maxActivityAgeMs &&
        floor - report.lastActivityAtMs <= maxActivityAgeMs;
    let returnedAt;
    for (;;) {
      if (crossesBoundary(now)) {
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

  return Object.freeze({ assertTransportCurrent, stageReceivedFromTransaction, readReportFromTransaction });
}

module.exports = { createFriendsOwnPresenceActivityState };
