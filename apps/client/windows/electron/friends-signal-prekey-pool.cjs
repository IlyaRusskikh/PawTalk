'use strict';

const { createHash, randomInt } = require('node:crypto');
const { provisionDMSignalPreKeys } = require('./dm-signal-binding.cjs');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { readFriendsSignalIdentity } = require('./friends-signal-local-setup.cjs');
const { parseFriendsSignalPreKeyProof } = require('./friends-signal-prekey.cjs');

const namespace = 'friends-signal-prekey-pool';
const temporaryNamespace = 'friends-temp-signal-prekey-pool';
const counterNamespace = 'friends-signal-prekey-counter';
const keyIdMax = 0xffffffff;
const allocationAttempts = 128;
const maxRecordBytes = 4096;
const emptyDeviceSignature = Buffer.alloc(64).toString('base64url');
const protectedKeyTypes = ['prekey-ec-id', 'prekey-pq-id', 'prekey-signed', 'prekey-ec-spent', 'prekey-pq-spent',
  'prekey-ec', 'prekey-pq', 'prekey-pq-pair'];
const isId = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;

class StalePool extends Error {}

function invalidPool() { return new Error('Invalid protected Friends Signal prekey pool'); }

function readTemporaryRoom(input) {
  if (!input || typeof input !== 'object' || Array.isArray(input) || Object.keys(input).length !== 3 ||
      !['endpointId', 'relayId', 'generationId'].every(field => Object.hasOwn(input, field) &&
        isId(input[field]) && input[field].length === 64)) return null;
  const { endpointId, relayId, generationId } = input;
  return { endpointId, relayId, generationId };
}

function scopeFor(profileId, deviceId, input, temporaryRoom, slot, authorityId) {
  const temporary = temporaryRoom !== undefined;
  const route = temporary ? readTemporaryRoom(temporaryRoom) : readPrivateContactCardRoutes([input])?.[0];
  if ((temporary && input !== undefined) || !route || ![profileId, deviceId, route.generationId, authorityId].every(isId) ||
      !Number.isSafeInteger(slot) || slot < 0) {
    throw new TypeError('Invalid Friends Signal prekey pool scope');
  }
  const local = { profileId, deviceId };
  const device = `${profileId}.${deviceId}`;
  const routeHash = createHash('sha256').update(JSON.stringify(route)).digest('hex');
  return { local, device, route, temporary, authorityId, key: `${device}.${routeHash}.${slot}` };
}

function validateFields(input, scope) {
  if (!input || typeof input !== 'object' || Array.isArray(input) || Object.hasOwn(input, 'signature')) return null;
  // Use the wire parser for exact fields and encodings. A device signature is
  // added only by the publication authority after preparation has committed.
  const parsed = parseFriendsSignalPreKeyProof({ ...input, signature: emptyDeviceSignature });
  if (!parsed || parsed.profileId !== scope.local.profileId || parsed.deviceId !== scope.local.deviceId ||
      parsed.relayId !== scope.route.relayId || parsed.generationId !== scope.route.generationId) return null;
  const { signature: _signature, ...fields } = parsed;
  return Object.freeze(fields);
}

function encode(scope, fields, published, authorityId = scope.authorityId) {
  const binding = scope.temporary ? { temporaryRoom: scope.route } : { route: scope.route };
  return Buffer.from(JSON.stringify({ version: 1, ...binding, authorityId, fields, published }), 'utf8');
}

async function readPool(tx, scope) {
  const raw = await tx.getState(scope.temporary ? temporaryNamespace : namespace, scope.key);
  if (raw === null) return null;
  let canonical;
  try {
    if (raw.length > maxRecordBytes) throw invalidPool();
    const input = JSON.parse(raw.toString('utf8'));
    const authorityId = input?.authorityId;
    const published = input?.published;
    const fields = validateFields(input?.fields, scope);
    if (!fields || !isId(authorityId) || typeof published !== 'boolean') throw invalidPool();
    canonical = encode(scope, fields, published, authorityId);
    if (!raw.equals(canonical)) throw invalidPool();
    return { authorityId, fields, published };
  } catch {
    throw invalidPool();
  } finally {
    raw.fill(0);
    canonical?.fill(0);
  }
}

async function writePool(tx, scope, fields, published) {
  const raw = encode(scope, fields, published);
  try { await tx.putState(scope.temporary ? temporaryNamespace : namespace, scope.key, raw); }
  finally { raw.fill(0); }
}

async function transaction(storage, requireCurrent, unavailable, work) {
  if (typeof storage?.transaction !== 'function' || typeof requireCurrent !== 'function') {
    throw new TypeError('Current Friends Signal authority required');
  }
  function fence() {
    try { if (requireCurrent() === true) return; } catch { /* Treat a retired lease as stale. */ }
    throw new StalePool();
  }
  try {
    fence();
    const result = await storage.transaction(async tx => {
      fence();
      const result = await work(tx, fence);
      fence();
      return result;
    }, fence);
    fence();
    return result;
  } catch (error) {
    if (error instanceof StalePool) return unavailable;
    throw error;
  }
}

async function hasRow(tx, space, key) {
  const raw = await tx.getState(space, key);
  if (raw === null) return false;
  raw.fill(0);
  return true;
}

async function marker(tx, namespace, key) {
  const raw = await tx.getState(namespace, key);
  if (raw === null) return false;
  try {
    if (raw.length !== 1 || raw[0] !== 1) throw invalidPool();
    return true;
  } finally { raw.fill(0); }
}

async function storedKey(tx, space, key, type) {
  const raw = await tx.getState(space, key);
  if (raw === null) throw invalidPool();
  try { return type.deserialize(raw); }
  finally { raw.fill(0); }
}

const publicKey = value => Buffer.from(value.publicKey().serialize()).toString('base64url');
const keySignature = value => Buffer.from(value.signature()).toString('base64url');

async function pairAvailable(api, tx, scope, fields) {
  const ecKey = `${scope.device}:${fields.ecPreKeyId}`;
  const signedKey = `${scope.device}:${fields.signedPreKeyId}`;
  const pqKey = `${scope.device}:${fields.pqPreKeyId}`;
  if (!await marker(tx, 'prekey-ec-id', ecKey) || !await marker(tx, 'prekey-pq-id', pqKey)) throw invalidPool();
  if (await marker(tx, 'prekey-ec-spent', ecKey) || await marker(tx, 'prekey-pq-spent', pqKey)) return false;
  const binding = await tx.getState('prekey-pq-pair', pqKey);
  try {
    if (binding?.length !== 8 || binding.readUInt32BE(0) !== fields.ecPreKeyId ||
        binding.readUInt32BE(4) !== fields.signedPreKeyId) throw invalidPool();
  } finally { binding?.fill(0); }
  const ec = await storedKey(tx, 'prekey-ec', ecKey, api.PreKeyRecord);
  const signed = await storedKey(tx, 'prekey-signed', signedKey, api.SignedPreKeyRecord);
  const pq = await storedKey(tx, 'prekey-pq', pqKey, api.KyberPreKeyRecord);
  if (ec.id() !== fields.ecPreKeyId || publicKey(ec) !== fields.ecPreKeyPublic ||
      signed.id() !== fields.signedPreKeyId || publicKey(signed) !== fields.signedPreKeyPublic ||
      keySignature(signed) !== fields.signedPreKeySignature || pq.id() !== fields.pqPreKeyId ||
      publicKey(pq) !== fields.pqPreKeyPublic || keySignature(pq) !== fields.pqPreKeySignature) throw invalidPool();
  return true;
}

async function allocateIds(tx, scope, fence) {
  const raw = await tx.getState(counterNamespace, scope.device);
  let cursor = 0;
  try {
    if (raw !== null) {
      if (raw.length !== 4 || !raw.readUInt32BE()) throw invalidPool();
      cursor = raw.readUInt32BE();
    }
  } finally { raw?.fill(0); }
  const ids = [];
  for (let attempt = 0; attempt < allocationAttempts && cursor < keyIdMax && ids.length < 3; attempt++) {
    // A legacy device may already own a long contiguous prefix. Keep the
    // scan bounded without getting stuck retrying those same IDs forever.
    if (attempt === allocationAttempts / 2 && cursor <= keyIdMax - 4 * allocationAttempts) {
      cursor = randomInt(cursor + allocationAttempts, cursor + Math.floor((keyIdMax - cursor) / 2));
    }
    const key = `${scope.device}:${++cursor}`;
    fence();
    let used = false;
    for (const space of protectedKeyTypes) {
      if (await hasRow(tx, space, key)) { used = true; break; }
    }
    if (!used) ids.push(cursor);
  }
  if (ids.length !== 3) throw new Error('Friends Signal prekey IDs unavailable');
  const updated = Buffer.alloc(4);
  try {
    updated.writeUInt32BE(cursor);
    await tx.putState(counterNamespace, scope.device, updated);
  } finally { updated.fill(0); }
  return ids;
}

async function prepareFriendsSignalPreKey({ api, storage, profileId, deviceId, route, temporaryRoom, authorityId, rosterHead,
  expiresAtMs, nowMs, requireCurrent, slot = 0 }) {
  const scope = scopeFor(profileId, deviceId, route, temporaryRoom, slot, authorityId);
  if (!isId(rosterHead) || !isTime(nowMs) || !isTime(expiresAtMs) || expiresAtMs <= nowMs) throw new TypeError('Invalid Friends Signal prekey window');
  return transaction(storage, requireCurrent, null, async (tx, fence) => {
    const identity = await readFriendsSignalIdentity(api, tx, scope.local);
    if (!identity) return null;
    const existing = await readPool(tx, scope);
    const current = existing?.fields;
    if (current && (current.signalPublicKey !== identity.signalPublicKey || current.registrationId !== identity.registrationId)) throw invalidPool();
    if (current?.expiresAtMs > nowMs && existing.authorityId === authorityId && current.rosterHead === rosterHead &&
        await pairAvailable(api, tx, scope, current)) {
      return current.expiresAtMs <= expiresAtMs ? { fields: current, published: existing.published } : null;
    }

    const [ecId, signedId, pqId] = await allocateIds(tx, scope, fence);
    fence();
    const ecKey = api.PrivateKey.generate();
    const signedKey = api.PrivateKey.generate();
    const kyberKey = api.KEMKeyPair.generate();
    const signedPublic = signedKey.getPublicKey();
    const ec = api.PreKeyRecord.new(ecId, ecKey.getPublicKey(), ecKey);
    const signed = api.SignedPreKeyRecord.new(signedId, nowMs, signedPublic, signedKey, identity.privateKey.sign(signedPublic.serialize()));
    const kyber = api.KyberPreKeyRecord.new(pqId, nowMs, kyberKey, identity.privateKey.sign(kyberKey.getPublicKey().serialize()));
    const fields = validateFields({ version: 1, relayId: scope.route.relayId, generationId: scope.route.generationId,
      profileId, deviceId, rosterHead, expiresAtMs, registrationId: identity.registrationId, signalPublicKey: identity.signalPublicKey,
      signedPreKeyId: signedId, signedPreKeyPublic: publicKey(signed), signedPreKeySignature: keySignature(signed),
      ecPreKeyId: ecId, ecPreKeyPublic: publicKey(ec), pqPreKeyId: pqId, pqPreKeyPublic: publicKey(kyber),
      pqPreKeySignature: keySignature(kyber), classification: 'ordinary' }, scope);
    if (!fields) throw invalidPool();
    await provisionDMSignalPreKeys(tx, scope.local, { ec, signed, kyber });
    await writePool(tx, scope, fields, false);
    return { fields, published: false };
  });
}

async function markFriendsSignalPreKeyPublished({ storage, route, temporaryRoom, authorityId, fields: input, slot = 0, requireCurrent }) {
  const scope = scopeFor(input?.profileId, input?.deviceId, route, temporaryRoom, slot, authorityId);
  const fields = validateFields(input, scope);
  if (!fields) return false;
  return transaction(storage, requireCurrent, false, async tx => {
    await tx.readInboxActivityHead({ profileId: scope.local.profileId });
    const current = await readPool(tx, scope);
    if (!current || current.authorityId !== authorityId || JSON.stringify(current.fields) !== JSON.stringify(fields)) return false;
    if (!current.published) await writePool(tx, scope, fields, true);
    return true;
  });
}

module.exports = { prepareFriendsSignalPreKey, markFriendsSignalPreKeyPublished };
