'use strict';

const { createHash } = require('node:crypto');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');

const namespace = 'friends-own-invite';
const temporaryNamespace = 'friends-temp-own-invite';
const temporaryFields = ['serverId', 'endpointId', 'authorityId', 'relayId', 'generationId'];
const pageSize = 32;
const idBytes = 32;
const emptySlot = '0'.repeat(idBytes * 2);
const isId = value => typeof value === 'string' && value.length === idBytes * 2 && !/[^a-f0-9]/.test(value);
const isCodeId = value => isId(value) && value !== emptySlot;
const positive = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => new Error('Invalid protected Friends invite journal');

class InviteStale extends Error {}

function liveGuard(requireCurrent) {
  if (typeof requireCurrent !== 'function') throw invalid();
  return () => {
    try {
      if (requireCurrent() === true) return;
    } catch { /* A revoked document lease may throw. */ }
    throw new InviteStale();
  };
}

function scopeFor(profileId, deviceId, route, temporaryRoom) {
  if (temporaryRoom !== undefined) {
    if (route !== undefined || !temporaryRoom || typeof temporaryRoom !== 'object' || Array.isArray(temporaryRoom) ||
        Object.keys(temporaryRoom).length !== temporaryFields.length ||
        !temporaryFields.every(field => Object.hasOwn(temporaryRoom, field))) return null;
    const { serverId, endpointId, authorityId, relayId, generationId } = temporaryRoom;
    if (typeof serverId !== 'string' || serverId.length !== 32 || /[^a-f0-9]/.test(serverId) ||
        ![endpointId, authorityId, relayId, generationId].every(isId)) return null;
    const room = { serverId, endpointId, authorityId, relayId, generationId };
    const roomDigest = createHash('sha256').update('pawtalk-private-temporary-own-invite-v1\0')
      .update(JSON.stringify(room)).digest('hex');
    return { profileId, deviceId, temporaryRoom: room, namespace: temporaryNamespace, prefix: `${profileId}.${deviceId}.${roomDigest}` };
  }
  const normalized = readPrivateContactCardRoutes([route])?.[0];
  if (!normalized || !isId(normalized.generationId)) return null;
  const routeDigest = createHash('sha256').update(JSON.stringify(normalized)).digest('hex');
  return { profileId, deviceId, route: normalized, namespace, prefix: `${profileId}.${deviceId}.${routeDigest}` };
}

const pageKey = ({ prefix }, page) => `${prefix}.p${page}`;
const codeKey = ({ prefix }, codeId) => `${prefix}.c${codeId}`;
const headKey = ({ prefix }) => `${prefix}.head`;

async function readCount(tx, scope) {
  const bytes = await tx.getState(scope.namespace, headKey(scope));
  if (bytes === null) return 0;
  try {
    if (bytes.length !== 8) throw invalid();
    const count = Number(bytes.readBigUInt64BE());
    if (!positive(count)) throw invalid();
    return count;
  } finally {
    bytes.fill(0);
  }
}

async function writeCount(tx, scope, count) {
  const bytes = Buffer.alloc(8);
  try {
    bytes.writeBigUInt64BE(BigInt(count));
    await tx.putState(scope.namespace, headKey(scope), bytes);
  } finally {
    bytes.fill(0);
  }
}

async function readPage(tx, scope, page, size) {
  const bytes = await tx.getState(scope.namespace, pageKey(scope, page));
  if (bytes === null && size === 0) return Buffer.alloc(0);
  if (size === 0 || bytes?.length !== size * idBytes) {
    bytes?.fill(0);
    throw invalid();
  }
  return bytes;
}

function encode(scope, { codeId, ordinal, createdAtMs, expiresAtMs }) {
  const binding = scope.temporaryRoom ? { temporaryRoom: scope.temporaryRoom } : { route: scope.route };
  return Buffer.from(JSON.stringify({ version: 1, profileId: scope.profileId, deviceId: scope.deviceId, ...binding,
    codeId, ordinal, createdAtMs, expiresAtMs }), 'utf8');
}

async function readRecord(tx, scope, codeId) {
  const bytes = await tx.getState(scope.namespace, codeKey(scope, codeId));
  if (bytes === null) return null;
  let canonical;
  try {
    if (bytes.length > 1024) throw invalid();
    const input = JSON.parse(bytes.toString('utf8'));
    const { ordinal, createdAtMs, expiresAtMs } = input;
    if (!Number.isSafeInteger(ordinal) || ordinal < 0 || !positive(createdAtMs) ||
        (expiresAtMs !== null && (!positive(expiresAtMs) || expiresAtMs <= createdAtMs))) throw invalid();
    const entry = { codeId, ordinal, createdAtMs, expiresAtMs };
    canonical = encode(scope, entry);
    if (!bytes.equals(canonical)) throw invalid();
    return entry;
  } catch {
    throw invalid();
  } finally {
    canonical?.fill(0);
    bytes.fill(0);
  }
}

async function writeRecord(tx, scope, entry) {
  const bytes = encode(scope, entry);
  try {
    if (bytes.length > 1024) throw invalid();
    await tx.putState(scope.namespace, codeKey(scope, entry.codeId), bytes);
  } finally {
    bytes.fill(0);
  }
}

async function readSlot(tx, scope, entry) {
  const count = await readCount(tx, scope);
  if (entry.ordinal >= count) throw invalid();
  const page = Math.floor(entry.ordinal / pageSize);
  const offset = (entry.ordinal % pageSize) * idBytes;
  const bytes = await readPage(tx, scope, page, Math.min(pageSize, count - page * pageSize));
  if (bytes.toString('hex', offset, offset + idBytes) !== entry.codeId) {
    bytes.fill(0);
    throw invalid();
  }
  return { page, offset, bytes };
}

// Only trusted callers may reserve a fresh random issue ID or remove it after
// definite non-delivery or successful revocation. This journal stores no bearer.
function createFriendsOwnInviteStore({ storage, profileId, deviceId }) {
  if (typeof storage?.transaction !== 'function' || !isId(profileId) || !isId(deviceId)) throw invalid();

  async function currentTransaction(requireCurrent, staleResult, work) {
    const requireLive = liveGuard(requireCurrent);
    try {
      return await storage.transaction(async tx => {
        requireLive();
        await tx.readInboxActivityHead({ profileId });
        requireLive();
        const result = await work(tx, requireLive);
        requireLive();
        return result;
      }, requireLive);
    } catch (error) {
      if (error instanceof InviteStale) return staleResult;
      throw error;
    }
  }

  async function reserve({ route, temporaryRoom, codeId, createdAtMs, requireCurrent }) {
    const scope = scopeFor(profileId, deviceId, route, temporaryRoom);
    if (!scope || !isCodeId(codeId) || !positive(createdAtMs)) return false;
    return currentTransaction(requireCurrent, false, async tx => {
      const existing = await readRecord(tx, scope, codeId);
      if (existing) {
        (await readSlot(tx, scope, existing)).bytes.fill(0);
        return false;
      }
      const count = await readCount(tx, scope);
      if (count === Number.MAX_SAFE_INTEGER) throw invalid();
      const page = Math.floor(count / pageSize);
      const previous = await readPage(tx, scope, page, count % pageSize);
      const bytes = Buffer.concat([previous, Buffer.from(codeId, 'hex')]);
      try {
        await writeRecord(tx, scope, { codeId, ordinal: count, createdAtMs, expiresAtMs: null });
        await tx.putState(scope.namespace, pageKey(scope, page), bytes);
        await writeCount(tx, scope, count + 1);
        return true;
      } finally {
        previous.fill(0);
        bytes.fill(0);
      }
    });
  }

  async function update({ route, temporaryRoom, codeId, expiresAtMs, requireCurrent }, remove) {
    const scope = scopeFor(profileId, deviceId, route, temporaryRoom);
    if (!scope || !isCodeId(codeId) || (!remove && !positive(expiresAtMs))) return false;
    return currentTransaction(requireCurrent, false, async tx => {
      const entry = await readRecord(tx, scope, codeId);
      if (!entry) return false;
      const { page, offset, bytes } = await readSlot(tx, scope, entry);
      try {
        if (remove) {
          // Keep ordinal positions across revocation so existing cursors do
          // not skip any later reservation. Clear the old ID from the page.
          bytes.fill(0, offset, offset + idBytes);
          await tx.putState(scope.namespace, pageKey(scope, page), bytes);
          await tx.removeState(scope.namespace, codeKey(scope, codeId));
          return true;
        }
        if (entry.expiresAtMs !== null) return entry.expiresAtMs === expiresAtMs;
        if (expiresAtMs <= entry.createdAtMs) return false;
        await writeRecord(tx, scope, { ...entry, expiresAtMs });
        return true;
      } finally {
        bytes.fill(0);
      }
    });
  }

  async function list({ route, temporaryRoom, cursor = null, requireCurrent }) {
    const scope = scopeFor(profileId, deviceId, route, temporaryRoom);
    const page = cursor ?? 0;
    if (!scope || !Number.isSafeInteger(page) || page < 0) throw invalid();
    const start = page * pageSize;
    if (!Number.isSafeInteger(start)) throw invalid();
    const requireLive = liveGuard(requireCurrent);
    const result = await currentTransaction(requireCurrent, null, async (tx, check) => {
      const count = await readCount(tx, scope);
      if (start >= count) return { items: [], nextCursor: null };
      const size = Math.min(pageSize, count - start);
      const bytes = await readPage(tx, scope, page, size);
      try {
        const items = [];
        for (let index = 0; index < size; index++) {
          check();
          const codeId = bytes.toString('hex', index * idBytes, (index + 1) * idBytes);
          if (codeId === emptySlot) continue;
          const entry = await readRecord(tx, scope, codeId);
          if (entry?.ordinal !== start + index) throw invalid();
          items.push({ codeId, createdAtMs: entry.createdAtMs, expiresAtMs: entry.expiresAtMs });
        }
        return { items, nextCursor: count - start > size ? page + 1 : null };
      } finally {
        bytes.fill(0);
      }
    });
    try {
      requireLive();
      return result;
    } catch (error) {
      if (error instanceof InviteStale) return null;
      throw error;
    }
  }

  return Object.freeze({ reserve, markIssued: input => update(input, false), remove: input => update(input, true), list });
}

module.exports = { createFriendsOwnInviteStore };
