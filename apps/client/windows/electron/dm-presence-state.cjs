'use strict';

const { createHash } = require('node:crypto');
const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { decodeDMPresenceEnvelope, readDMPresenceBody } = require('./dm-presence-envelope.cjs');

const headNamespace = 'dm-presence-head';
const clockNamespace = 'dm-presence-clock';
const maxRecordBytes = 1024;
const maxDevices = 10;
const identifier = /^[a-f0-9]{64}(?![\s\S])/;
const isId = value => typeof value === 'string' && identifier.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const unavailable = Object.freeze({ status: 'unavailable' });
const leaseFields = ['originAuthorization', 'recipientAuthorization', 'validThroughMs'];
const invalid = () => Object.assign(new Error('Invalid protected Friends presence data'), { code: 'DM_PRESENCE_STATE_INVALID' });

class ScopeRetired extends Error {}

function exact(value, fields) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
}

function verifyAuthority(input) {
  if (!exact(input, ['friendshipEpoch', 'devices']) || !positive(input.friendshipEpoch) || !Array.isArray(input.devices) ||
      input.devices.length > maxDevices) throw invalid();
  const devices = new Map();
  for (const device of input.devices) {
    if (!exact(device, ['peerDeviceId', 'lease']) || !isId(device.peerDeviceId) || devices.has(device.peerDeviceId)) throw invalid();
    const { lease } = device;
    if (lease !== null && (!exact(lease, leaseFields) || !isId(lease.originAuthorization) ||
        !isId(lease.recipientAuthorization) || !positive(lease.validThroughMs))) throw invalid();
    devices.set(device.peerDeviceId, lease === null ? null : Object.freeze({ ...lease }));
  }
  return { devices, friendshipEpoch: input.friendshipEpoch };
}

function authorizations({ originAuthorization, recipientAuthorization }) { return { originAuthorization, recipientAuthorization }; }
function matchingLease(head, lease) {
  return head.originAuthorization === lease.originAuthorization && head.recipientAuthorization === lease.recipientAuthorization;
}

function readClockRecord(value) {
  if (value?.version !== 1 || !positive(value.friendshipEpoch) || !positive(value.observedAtMs)) throw invalid();
  return { version: 1, friendshipEpoch: value.friendshipEpoch, observedAtMs: value.observedAtMs };
}

function readHeadRecord(value) {
  if (value?.version !== 1 || !positive(value.friendshipEpoch) || !isId(value.originAuthorization) ||
      !isId(value.recipientAuthorization) || !isId(value.payloadDigest)) throw invalid();
  return { version: 1, friendshipEpoch: value.friendshipEpoch, ...authorizations(value),
    payloadDigest: value.payloadDigest, body: readDMPresenceBody(value.body) };
}

async function readRecord(tx, namespace, key, validate) {
  const value = await tx.getState(namespace, key);
  if (value === null) return null;
  try {
    if (!Buffer.isBuffer(value) || !value.length || value.length > maxRecordBytes) throw invalid();
    const parsed = validate(JSON.parse(value.toString('utf8')));
    const expected = Buffer.from(JSON.stringify(parsed), 'utf8');
    try {
      if (!value.equals(expected)) throw invalid();
    } finally {
      expected.fill(0);
    }
    return parsed;
  } catch {
    throw invalid();
  } finally {
    if (Buffer.isBuffer(value)) value.fill(0);
  }
}

async function writeRecord(tx, namespace, key, record) {
  const encoded = Buffer.from(JSON.stringify(record), 'utf8');
  try {
    if (encoded.length > maxRecordBytes) throw invalid();
    await tx.putState(namespace, key, encoded);
  } finally {
    encoded.fill(0);
  }
}

// Shared projection for already qualified, distinct device observations. The
// caller supplies the complete eligible roster size, including missing reports.
function aggregateDMPresence(fresh, eligibleCount, now, maxActivityAgeMs) {
  const status = fresh.some(body => body.status === 'dnd') ? 'dnd'
    : fresh.some(body => body.status === 'available') ? 'available'
      : fresh.some(body => body.status === 'away') ? 'away'
        : fresh.length > 0 && fresh.length === eligibleCount && fresh.every(body => body.status === 'offline') ? 'offline' : 'unavailable';
  if (status === 'unavailable') return unavailable;
  const recentActivity = fresh.filter(body => body.lastActivityAtMs <= now && now - body.lastActivityAtMs <= maxActivityAgeMs);
  const lastActivityAtMs = Math.max(0, ...recentActivity.map(body => body.lastActivityAtMs));
  return { status, ...(lastActivityAtMs && { lastActivityAtMs }) };
}

// This stores only observations already established by a trusted Signal lane.
// authorize runs in the protected writer and supplies all eligible current
// devices, with null leases for those whose exact authorized routes are unknown.
// The caller rechecks that local authority synchronously at the SQLite commit.
function createDMPresenceState({ profileId, deviceId, storage, authorize, maxAgeMs, maxFutureSkewMs, maxActivityAgeMs,
  clock = Date.now }) {
  if (!isId(profileId) || !isId(deviceId) || typeof storage?.transaction !== 'function' ||
      typeof authorize !== 'function' || typeof clock !== 'function' || !positive(maxAgeMs) ||
      !Number.isSafeInteger(maxFutureSkewMs) || maxFutureSkewMs < 0 || !positive(maxActivityAgeMs)) throw invalid();

  function guard(requireCurrent) {
    if (typeof requireCurrent !== 'function') throw invalid();
    return () => {
      if (requireCurrent() !== true) throw new ScopeRetired();
    };
  }

  function checkedNow(check) {
    check();
    const time = clock();
    if (!positive(time)) throw invalid();
    return time;
  }

  async function currentAuthority(tx, peerId, check) {
    check();
    const raw = await authorize({ tx, profileId, deviceId, peerId });
    check();
    return raw == null ? null : verifyAuthority(raw);
  }

  function clockKey(peerId) { return `${profileId}.${deviceId}.${peerId}`; }
  function headKey(peerId, peerDeviceId) { return `${clockKey(peerId)}.${peerDeviceId}`; }
  function updateClock(tx, peerId, friendshipEpoch, observedAtMs) {
    return writeRecord(tx, clockNamespace, clockKey(peerId), { version: 1, friendshipEpoch, observedAtMs });
  }

  async function stageFromTransaction(tx, { address: input, plaintext, expiresAtMs, requireCurrent }) {
    const check = guard(requireCurrent);
    let address;
    try { address = copyDMAddress(input); } catch { throw invalid(); }
    if (!Object.values(address).every(isId) || address.recipientProfileId !== profileId ||
        address.recipientDeviceId !== deviceId || address.senderProfileId === profileId || !positive(expiresAtMs)) throw invalid();
    const { senderProfileId: peerId, senderDeviceId: peerDeviceId } = address;
    const authority = await currentAuthority(tx, peerId, check);
    const lease = authority?.devices.get(peerDeviceId);
    const now = checkedNow(check);
    if (!lease || authority.friendshipEpoch > now || lease.validThroughMs < expiresAtMs || expiresAtMs <= now) return unavailable;
    const { friendshipEpoch } = authority;
    const binding = authorizations(lease);
    const body = decodeDMPresenceEnvelope(address, plaintext, binding);
    if (body.expiresAtMs !== expiresAtMs || body.observedAtMs - now > maxFutureSkewMs ||
        body.expiresAtMs - body.observedAtMs > maxAgeMs) throw invalid();
    const protectedClock = await readRecord(tx, clockNamespace, clockKey(peerId), readClockRecord);
    if (protectedClock && (protectedClock.friendshipEpoch > friendshipEpoch || protectedClock.observedAtMs > now)) return unavailable;
    const key = headKey(peerId, peerDeviceId);
    const previous = await readRecord(tx, headNamespace, key, readHeadRecord);
    if (previous && (previous.friendshipEpoch > friendshipEpoch ||
        previous.friendshipEpoch < friendshipEpoch && matchingLease(previous, lease))) return unavailable;
    const payloadDigest = createHash('sha256').update(plaintext).digest('hex');
    check();
    if (previous?.friendshipEpoch === friendshipEpoch) {
      if (body.sequence < previous.body.sequence) return { status: 'stale' };
      if (body.sequence === previous.body.sequence) {
        if (!matchingLease(previous, lease) || previous.payloadDigest !== payloadDigest) throw invalid();
        return { status: 'duplicate' };
      }
      // A later sequence cannot revise the sender's authenticated time
      // backwards even within the separately allowed local clock skew.
      if (body.observedAtMs < previous.body.observedAtMs) return { status: 'stale' };
    }
    await writeRecord(tx, headNamespace, key, { version: 1, friendshipEpoch, ...binding, payloadDigest, body });
    await updateClock(tx, peerId, friendshipEpoch, now);
    const settled = checkedNow(check);
    if (settled < now || settled >= expiresAtMs) throw new ScopeRetired();
    return { status: 'applied' };
  }

  async function projectFromTransaction(tx, { peerId, requireCurrent }) {
    if (!isId(peerId) || peerId === profileId) throw invalid();
    const check = guard(requireCurrent);
    const authority = await currentAuthority(tx, peerId, check);
    if (!authority) return unavailable;
    const { friendshipEpoch, devices } = authority;
    const protectedClock = await readRecord(tx, clockNamespace, clockKey(peerId), readClockRecord);
    if (!protectedClock || protectedClock.friendshipEpoch > friendshipEpoch) return unavailable;
    const at = checkedNow(check);
    if (at < protectedClock.observedAtMs || friendshipEpoch > at) return unavailable;
    if (protectedClock.friendshipEpoch < friendshipEpoch) {
      await updateClock(tx, peerId, friendshipEpoch, at);
      check();
      return unavailable;
    }
    const candidates = [];
    for (const [peerDeviceId, lease] of devices) {
      if (!lease) continue;
      const head = await readRecord(tx, headNamespace, headKey(peerId, peerDeviceId), readHeadRecord);
      if (!head || head.friendshipEpoch !== friendshipEpoch || !matchingLease(head, lease)) continue;
      candidates.push({ body: head.body, deadline: Math.min(head.body.expiresAtMs, lease.validThroughMs) });
    }
    let now = checkedNow(check);
    if (now < at) return unavailable;
    // Persist every newly observed elapsed boundary before projecting it.
    // Time can cross another boundary during the protected clock write.
    // Each write retires at least one of the finite candidate boundaries.
    let floor = protectedClock.observedAtMs;
    const crossesBoundary = time => candidates.some(({ body, deadline }) =>
      deadline <= time && deadline > floor ||
      Object.hasOwn(body, 'lastActivityAtMs') && time - body.lastActivityAtMs > maxActivityAgeMs &&
        floor - body.lastActivityAtMs <= maxActivityAgeMs);
    let returnedAt;
    for (;;) {
      if (crossesBoundary(now)) {
        await updateClock(tx, peerId, friendshipEpoch, now);
        floor = now;
      }
      returnedAt = checkedNow(check);
      if (returnedAt < now) return unavailable;
      if (!crossesBoundary(returnedAt)) break;
      now = returnedAt;
    }
    const fresh = candidates.filter(({ body, deadline }) => deadline > returnedAt && body.observedAtMs - returnedAt <= maxFutureSkewMs)
      .map(({ body }) => body);
    return aggregateDMPresence(fresh, devices.size, returnedAt, maxActivityAgeMs);
  }

  async function project(input) {
    const check = guard(input.requireCurrent);
    try {
      return await storage.transaction(tx => projectFromTransaction(tx, input), check);
    } catch (error) {
      if (error instanceof ScopeRetired) return unavailable;
      throw error;
    }
  }

  return Object.freeze({ stageFromTransaction, projectFromTransaction, project });
}

module.exports = { createDMPresenceState, aggregateDMPresence };
