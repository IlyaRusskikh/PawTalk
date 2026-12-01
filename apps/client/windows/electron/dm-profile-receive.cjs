'use strict';

const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { decodeDMProfileEnvelope, dmProfileKind, dmProfilePayloadCeiling, normalizeDMProfileDetails } = require('./dm-profile-envelope.cjs');

const envelopeNamespace = 'dm-profile-envelope';
const headNamespace = 'dm-profile-head';
const scopeFields = ['profileId', 'deviceId', 'peerId', 'peerDeviceId'];
const identifier = /^[a-f0-9]{64}(?![\s\S])/;
const isId = value => typeof value === 'string' && identifier.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => Object.assign(new Error('Invalid protected Friends profile state or authorization'), { code: 'DM_PROFILE_RECEIVE_INVALID' });
const reply = (status, duplicate = false) => ({ kind: dmProfileKind, status, duplicate });
const headKey = scope => scopeFields.map(field => scope[field]).join('.');
const markerSize = 137;
const maxRecentEnvelopes = 64;
const headLimit = dmProfilePayloadCeiling + 512;

function qualifyAddress(input) {
  let address;
  try { address = copyDMAddress(input); } catch { throw invalid(); }
  if (!Object.values(address).every(isId)) throw invalid();
  return address;
}

function copyScope(input) {
  if (!input || typeof input !== 'object' || Reflect.ownKeys(input).length !== scopeFields.length ||
      !scopeFields.every(field => Object.hasOwn(input, field) && isId(input[field])) || input.profileId === input.peerId) throw invalid();
  return Object.freeze(Object.fromEntries(scopeFields.map(field => [field, input[field]])));
}

function scopeFor(address) {
  return copyScope({ profileId: address.recipientProfileId, deviceId: address.recipientDeviceId,
    peerId: address.senderProfileId, peerDeviceId: address.senderDeviceId });
}

function sameBinding(left, right) {
  return left.originAuthorization === right.originAuthorization && left.recipientAuthorization === right.recipientAuthorization;
}

function copyBinding(input) {
  if (!positive(input?.friendshipEpoch) || !isId(input.originAuthorization) || !isId(input.recipientAuthorization)) throw invalid();
  return { friendshipEpoch: input.friendshipEpoch, originAuthorization: input.originAuthorization,
    recipientAuthorization: input.recipientAuthorization };
}

async function readHead(tx, scope) {
  const bytes = await tx.getState(headNamespace, headKey(scope));
  if (bytes === null) return null;
  try {
    if (!Buffer.isBuffer(bytes) || bytes.length === 0 || bytes.length > headLimit) throw invalid();
    const saved = JSON.parse(bytes.toString('utf8'));
    if (saved?.version !== 1 || !positive(saved.revision) || headKey(copyScope(saved.scope)) !== headKey(scope)) throw invalid();
    const canonical = { version: 1, scope, ...copyBinding(saved), revision: saved.revision,
      details: normalizeDMProfileDetails(saved.details) };
    const encoded = Buffer.from(JSON.stringify(canonical), 'utf8');
    try { if (!bytes.equals(encoded)) throw invalid(); } finally { encoded.fill(0); }
    return canonical;
  } catch {
    throw invalid();
  } finally {
    if (Buffer.isBuffer(bytes)) bytes.fill(0);
  }
}

function validateMarker(record) {
  if (!Buffer.isBuffer(record) || record.length !== markerSize || record[0] !== 1 ||
      !positive(Number(record.readBigUInt64BE(1)))) throw invalid();
}

async function readReservations(tx, scope) {
  const bytes = await tx.getState(envelopeNamespace, headKey(scope));
  if (bytes === null) return Buffer.alloc(0);
  try {
    if (!Buffer.isBuffer(bytes) || bytes.length === 0 || bytes.length % markerSize ||
        bytes.length > markerSize * maxRecentEnvelopes) throw invalid();
    const distinct = new Set();
    for (let offset = 0; offset < bytes.length; offset += markerSize) {
      const marker = bytes.subarray(offset, offset + markerSize);
      validateMarker(marker);
      const envelopeId = marker.toString('hex', 9, 41);
      if (distinct.has(envelopeId)) throw invalid();
      distinct.add(envelopeId);
    }
    return bytes;
  } catch (error) {
    if (Buffer.isBuffer(bytes)) bytes.fill(0);
    throw error;
  }
}

function findReservation(bytes, envelopeId) {
  for (let offset = 0; offset < bytes.length; offset += markerSize) {
    if (bytes.toString('hex', offset + 9, offset + 41) === envelopeId) return bytes.subarray(offset, offset + markerSize);
  }
  return null;
}

// The envelope dispatcher checks this reservation even if the current route no
// longer allows profile exchange. The caller owns the returned Buffer.
async function readDMProfileEnvelopeRecord(tx, input) {
  if (typeof tx.getState !== 'function') return null;
  const address = qualifyAddress(input);
  if (address.senderProfileId === address.recipientProfileId) return null;
  const bytes = await readReservations(tx, scopeFor(address));
  try {
    const row = findReservation(bytes, address.envelopeId);
    return row === null ? null : Buffer.from(row);
  } finally {
    bytes.fill(0);
  }
}

function matchingRetry(record, address, binding, packetDigest) {
  validateMarker(record);
  if (Number(record.readBigUInt64BE(1)) !== binding.friendshipEpoch ||
      record.toString('hex', 9, 41) !== address.envelopeId || record.toString('hex', 41, 73) !== packetDigest ||
      record.toString('hex', 73, 105) !== binding.originAuthorization ||
      record.toString('hex', 105, 137) !== binding.recipientAuthorization) throw invalid();
  return reply('duplicate', true);
}

// Stage and retry run inside the transaction which owns the authenticated
// Signal decrypt. Authorization supplies the current directional consent and
// local friendship epoch. Nothing here trusts a route from the plaintext.
function createDMProfileReceiver({ profileId, deviceId, storage, maxPayloadBytes = dmProfilePayloadCeiling,
  requireCurrent, authorizePeer, contactPresence }) {
  if (!isId(profileId) || !isId(deviceId) || typeof storage?.transaction !== 'function' ||
      !positive(maxPayloadBytes) || maxPayloadBytes > dmProfilePayloadCeiling ||
      typeof requireCurrent !== 'function' || typeof authorizePeer !== 'function' ||
      (contactPresence !== undefined && (typeof contactPresence.apply !== 'function' || typeof contactPresence.read !== 'function'))) throw invalid();

  function check(scope) {
    if (scope.profileId !== profileId || scope.deviceId !== deviceId || requireCurrent(scope) !== true) throw invalid();
  }

  async function authorize(tx, scope, address) {
    check(scope);
    await tx.readInboxActivityHead({ profileId: scope.profileId });
    check(scope);
    const authorized = await authorizePeer({ tx, scope, address });
    check(scope);
    return authorized == null ? null : copyBinding(authorized);
  }

  async function authorizeAddress(tx, input, packetDigest) {
    const address = qualifyAddress(input);
    if (!isId(packetDigest)) throw invalid();
    const scope = scopeFor(address);
    const binding = await authorize(tx, scope, address);
    if (binding === null) throw invalid();
    return { address, scope, binding };
  }

  async function stage(tx, input, plaintext, packetDigest) {
    const { address, scope, binding } = await authorizeAddress(tx, input, packetDigest);
    const recent = await readReservations(tx, scope);
    try {
      check(scope);
      const existing = findReservation(recent, address.envelopeId);
      if (existing !== null) return matchingRetry(existing, address, binding, packetDigest);
      const applied = await apply(tx, address, scope, binding, plaintext);
      const status = typeof applied === 'string' ? applied : applied.status;
      await reserve(tx, scope, recent, address.envelopeId, binding, packetDigest);
      check(scope);
      return { ...reply(status, status === 'duplicate'), ...(applied.contactPresenceChanged === true && { contactPresenceChanged: true }) };
    } finally {
      recent.fill(0);
    }
  }

  async function apply(tx, address, scope, binding, plaintext) {
    const { originAuthorization, recipientAuthorization } = binding;
    const { revision, details, presence } = decodeDMProfileEnvelope(address, plaintext,
      { originAuthorization, recipientAuthorization, maxPayloadBytes }, Boolean(contactPresence));
    if (presence) {
      const status = await contactPresence.apply(tx, { ...scope, ...binding, requireCurrent: () => { check(scope); return true; } }, presence);
      return { status, contactPresenceChanged: status === 'applied' || status === 'suppressed' };
    }
    const prior = await readHead(tx, scope);
    check(scope);
    // A later friendship may use a new consent, but must not reactivate the old
    // consent or downgrade the storage to a previously observed friendship.
    if (prior && (prior.friendshipEpoch > binding.friendshipEpoch ||
        prior.friendshipEpoch !== binding.friendshipEpoch && sameBinding(prior, binding))) throw invalid();
    const head = prior?.friendshipEpoch === binding.friendshipEpoch ? prior : null;
    if (head?.revision === revision && JSON.stringify(head.details) !== JSON.stringify(details)) throw invalid();
    const status = head && revision < head.revision ? 'stale' : head?.revision === revision ? 'duplicate' : 'applied';
    if (status === 'applied' || (status === 'duplicate' && !sameBinding(head, binding))) {
      const record = Buffer.from(JSON.stringify({ version: 1, scope, ...binding, revision, details }), 'utf8');
      try { await tx.putState(headNamespace, headKey(scope), record); } finally { record.fill(0); }
    }
    return status;
  }

  async function retry(tx, input, record, packetDigest) {
    const { address, scope, binding } = await authorizeAddress(tx, input, packetDigest);
    const result = matchingRetry(record, address, binding, packetDigest);
    check(scope);
    return result;
  }

  async function readFromTransaction(tx, input) {
    const scope = copyScope(input);
    const binding = await authorize(tx, scope, null);
    if (binding === null) return null;
    const head = await readHead(tx, scope);
    check(scope);
    return head?.friendshipEpoch === binding.friendshipEpoch && sameBinding(head, binding)
      ? { revision: head.revision, details: head.details } : null;
  }

  async function readPresenceFromTransaction(tx, input) {
    if (!contactPresence) return null;
    const scope = copyScope(input);
    const binding = await authorize(tx, scope, null);
    return binding && contactPresence.read(tx, { ...scope, ...binding, requireCurrent: () => { check(scope); return true; } });
  }

  return Object.freeze({ stage, retry, readFromTransaction,
    read: input => storage.transaction(tx => readFromTransaction(tx, input)),
    ...(contactPresence && { readPresenceFromTransaction }) });
}

async function reserve(tx, scope, recent, envelopeId, binding, packetDigest) {
  // The durable head does not expire with old transport acknowledgments.
  const retained = recent.subarray(Math.max(0, recent.length - markerSize * (maxRecentEnvelopes - 1)));
  const bytes = Buffer.alloc(retained.length + markerSize);
  try {
    retained.copy(bytes);
    const marker = bytes.subarray(retained.length);
    marker[0] = 1;
    marker.writeBigUInt64BE(BigInt(binding.friendshipEpoch), 1);
    marker.write(envelopeId + packetDigest + binding.originAuthorization + binding.recipientAuthorization, 9, 'hex');
    await tx.putState(envelopeNamespace, headKey(scope), bytes);
  } finally {
    bytes.fill(0);
  }
}

module.exports = { createDMProfileReceiver, readDMProfileEnvelopeRecord };
