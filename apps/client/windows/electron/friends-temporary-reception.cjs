'use strict';

const namespace = 'friends-temp-reception';
const maximumRooms = 32;
const maximumRecordBytes = 16 * 1024;
const expectedFields = ['endpointId', 'authorityId', 'relayId', 'generationId'];
const hex = (value, length) => typeof value === 'string' && value.length === length && !/[^a-f0-9]/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => new Error('Invalid temporary Friends reception');

function normalize({ serverId, expected, validUntilMs } = {}) {
  if (!hex(serverId, 32) || !time(validUntilMs) || !expected || Reflect.ownKeys(expected).length !== expectedFields.length ||
      !expectedFields.every(field => Object.hasOwn(expected, field) && hex(expected[field], 64))) throw invalid();
  return { serverId, expected: Object.fromEntries(expectedFields.map(field => [field, expected[field]])), validUntilMs };
}

const encode = rooms => Buffer.from(JSON.stringify({ version: 1, rooms }));

async function readRooms(tx, deviceId) {
  if (!hex(deviceId, 64)) throw invalid();
  const raw = await tx.getState(namespace, deviceId);
  if (raw === null) return [];
  let canonical;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > maximumRecordBytes) throw invalid();
    const parsed = JSON.parse(raw.toString('utf8'));
    if (parsed.version !== 1 || !Array.isArray(parsed.rooms) || parsed.rooms.length > maximumRooms) throw invalid();
    const rooms = parsed.rooms.map(normalize);
    if (rooms.some((room, index) => index > 0 && rooms[index - 1].serverId >= room.serverId)) throw invalid();
    canonical = encode(rooms);
    if (!raw.equals(canonical)) throw invalid();
    return rooms;
  } finally {
    canonical?.fill(0);
    if (Buffer.isBuffer(raw)) raw.fill(0);
  }
}

async function activateTemporaryFriendsReception({ scope, temporaryRoute, validUntilMs, requireCurrent, clock = Date.now }) {
  const { storage, localDeviceId: deviceId, profileId, signal } = scope;
  const selected = normalize({ ...temporaryRoute, validUntilMs });
  const check = () => {
    const at = clock();
    if (!time(at) || at >= validUntilMs || signal?.aborted || scope.requireCurrent() !== true || requireCurrent() !== true) throw invalid();
    return at;
  };
  try {
    return await storage.transaction(async tx => {
      await tx.readInboxActivityHead({ profileId });
      const current = await readRooms(tx, deviceId);
      const nowMs = check();
      const prev = current.find(room => room.serverId === selected.serverId);
      if (prev && expectedFields.every(field => prev.expected[field] === selected.expected[field])) {
        selected.validUntilMs = Math.max(prev.validUntilMs, selected.validUntilMs);
      }
      const rooms = current.filter(room => room.serverId !== selected.serverId && room.validUntilMs > nowMs);
      if (rooms.length >= maximumRooms) return false;
      rooms.push(selected);
      rooms.sort((left, right) => left.serverId.localeCompare(right.serverId));
      const bytes = encode(rooms);
      try { await tx.putState(namespace, deviceId, bytes); }
      finally { bytes.fill(0); }
      return true;
    }, check);
  } catch {
    return false;
  }
}

async function readTemporaryFriendsReception({ storage, deviceId, nowMs, requireCurrent }) {
  if (!time(nowMs) || requireCurrent() !== true) return [];
  return storage.transaction(async tx => {
    const rooms = await readRooms(tx, deviceId);
    if (requireCurrent() !== true) return [];
    return rooms.filter(room => room.validUntilMs > nowMs);
  });
}

module.exports = { activateTemporaryFriendsReception, readTemporaryFriendsReception };
