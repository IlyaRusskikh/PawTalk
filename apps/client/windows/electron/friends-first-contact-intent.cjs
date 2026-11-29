'use strict';

const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { contactCardLifetimeMs } = require('./friends-contact-exchange.cjs');
const { preparePrivateFriendRequest } = require('./friends-request-proof.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');

const namespace = 'friends-first-contact-intent';
const maxIntents = 32;
const maxIntentBytes = 10 * 1024;
const maxIndexBytes = maxIntents * (maxIntentBytes + 1) + 32;
const intentFields = [
  'localProfileId', 'localDeviceId', 'peerProfileId', 'peerDeviceId', 'relayId', 'generationId',
  'friendCode', 'proof', 'peerCard', 'expectedPairRevision', 'admissionExpiresAtMs', 'issuedNotBeforeMs',
];
const proofFields = ['requestId', 'senderProfileId', 'senderRoot', 'recipientProfileId', 'issuedAtMs', 'expiresAtMs', 'signature'];
const cardFields = ['version', 'profileId', 'profileRoot', 'issuedAtMs', 'expiresAtMs', 'purpose', 'routes', 'signature'];
const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;

function invalidIntent() {
  return new Error('Invalid pending Friends request intent');
}

function hasExactFields(value, fields) {
  return value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Object.keys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
}

function isEncodedBytes(value, length) {
  if (typeof value !== 'string' || value.length !== Math.ceil(length * 4 / 3)) return false;
  const bytes = Buffer.from(value, 'base64url');
  try {
    return bytes.length === length && bytes.toString('base64url') === value;
  } finally {
    bytes.fill(0);
  }
}

function readProof(value, localProfileId, peerProfileId) {
  if (!hasExactFields(value, proofFields)) throw invalidIntent();
  const { signature, ...fields } = value;
  const prepared = preparePrivateFriendRequest(fields);
  if (!prepared || fields.senderProfileId !== localProfileId || fields.recipientProfileId !== peerProfileId ||
      !isEncodedBytes(signature, 64)) throw invalidIntent();
  return Object.freeze({ ...prepared.proof, signature });
}

function readCard(card, peerProfileId) {
  if (!hasExactFields(card, cardFields)) throw invalidIntent();
  const { version, profileId, profileRoot, purpose, issuedAtMs, expiresAtMs, signature } = card;
  if (version !== 1 || profileId !== peerProfileId || friendsProfileIdForRoot(profileRoot) !== profileId ||
      !['friend-request', 'identity-only'].includes(purpose) || !isEncodedBytes(signature, 64) ||
      !isTime(issuedAtMs) || !isTime(expiresAtMs) || expiresAtMs <= issuedAtMs ||
      expiresAtMs - issuedAtMs > contactCardLifetimeMs) throw invalidIntent();
  const routes = readPrivateContactCardRoutes(card.routes);
  if (routes === null) throw invalidIntent();
  return Object.freeze({ version, profileId, profileRoot, issuedAtMs, expiresAtMs, purpose, routes, signature });
}

function readIntent(input) {
  if (!hasExactFields(input, intentFields)) throw invalidIntent();
  const { localProfileId, localDeviceId, peerProfileId, peerDeviceId, relayId, generationId,
    friendCode, expectedPairRevision, admissionExpiresAtMs, issuedNotBeforeMs } = input;
  if (![localProfileId, localDeviceId, peerProfileId, peerDeviceId, relayId, generationId].every(isId) ||
      localProfileId === peerProfileId || !isEncodedBytes(friendCode, 32) ||
      !Number.isSafeInteger(expectedPairRevision) || expectedPairRevision < 0 ||
      !isTime(admissionExpiresAtMs) || !isTime(issuedNotBeforeMs) || admissionExpiresAtMs <= issuedNotBeforeMs) {
    throw invalidIntent();
  }
  const proof = readProof(input.proof, localProfileId, peerProfileId);
  const peerCard = readCard(input.peerCard, peerProfileId);
  if (proof.issuedAtMs < issuedNotBeforeMs || proof.issuedAtMs >= admissionExpiresAtMs) throw invalidIntent();
  const intent = Object.freeze({ localProfileId, localDeviceId, peerProfileId, peerDeviceId, relayId, generationId,
    friendCode, proof, peerCard, expectedPairRevision, admissionExpiresAtMs, issuedNotBeforeMs });
  if (Buffer.byteLength(JSON.stringify(intent), 'utf8') > maxIntentBytes) throw invalidIntent();
  return intent;
}

function encode(intents) {
  return Buffer.from(JSON.stringify({ version: 1, intents }), 'utf8');
}

// The profile-owned bounded index and its records share a single protected
// row. Restart discovery observes exactly the same commit as intent creation.
async function readProfile(tx, profileId) {
  const raw = await tx.getState(namespace, profileId);
  if (raw === null) return [];
  try {
    if (raw.length > maxIndexBytes) throw invalidIntent();
    const index = JSON.parse(raw.toString('utf8'));
    if (!hasExactFields(index, ['version', 'intents']) || index.version !== 1 ||
        !Array.isArray(index.intents) || index.intents.length === 0 || index.intents.length > maxIntents) {
      throw invalidIntent();
    }
    const intents = [];
    let previous = '';
    for (const input of index.intents) {
      const intent = readIntent(input);
      if (intent.localProfileId !== profileId || intent.proof.requestId <= previous) throw invalidIntent();
      previous = intent.proof.requestId;
      intents.push(intent);
    }
    const canonical = encode(intents);
    try {
      if (!raw.equals(canonical)) throw invalidIntent();
    } finally {
      canonical.fill(0);
    }
    return intents;
  } catch {
    // Decoder errors must not expose a fragment of a protected row.
    throw invalidIntent();
  } finally {
    raw.fill(0);
  }
}

async function writeProfile(tx, profileId, intents) {
  if (intents.length === 0) {
    await tx.removeState(namespace, profileId);
    return;
  }
  const encoded = encode(intents);
  try {
    await tx.putState(namespace, profileId, encoded);
  } finally {
    encoded.fill(0);
  }
}

function sameIntent(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function expiration(intent) {
  return Math.min(intent.proof.expiresAtMs, intent.peerCard.expiresAtMs, intent.admissionExpiresAtMs);
}

async function saveFirstContactIntent({ storage, intent: input, now }) {
  const intent = readIntent(input);
  const requestId = intent.proof.requestId;
  return storage.transaction(async tx => {
    let intents = await readProfile(tx, intent.localProfileId);
    if (now) {
      const current = now();
      if (!isTime(current) || expiration(intent) <= current) return { status: 'intent-expired' };
      intents = intents.filter(record => expiration(record) > current);
    }
    const existing = intents.find(record => record.proof.requestId === requestId);
    if (existing) return { status: sameIntent(existing, intent) ? 'already-saved' : 'intent-conflict', requestId };
    if (intents.length >= maxIntents) return { status: 'intent-capacity', requestId };
    const index = intents.findIndex(record => record.proof.requestId > requestId);
    intents.splice(index === -1 ? intents.length : index, 0, intent);
    await writeProfile(tx, intent.localProfileId, intents);
    return { status: 'saved', requestId };
  });
}

async function readFirstContactIntentFromTransaction(tx, { localProfileId, requestId }) {
  if (!isId(localProfileId) || !isId(requestId)) throw invalidIntent();
  return (await readProfile(tx, localProfileId)).find(record => record.proof.requestId === requestId) ?? null;
}

async function loadFirstContactIntent({ storage, localProfileId, requestId }) {
  return storage.transaction(tx => readFirstContactIntentFromTransaction(tx, { localProfileId, requestId }));
}

async function listFirstContactIntents({ storage, localProfileId }) {
  if (!isId(localProfileId)) throw invalidIntent();
  return storage.transaction(async tx => (await readProfile(tx, localProfileId)).map(intent => Object.freeze({
    requestId: intent.proof.requestId, peerProfileId: intent.peerProfileId, peerDeviceId: intent.peerDeviceId,
    expiresAtMs: expiration(intent),
  })));
}

async function clearFirstContactIntent({ storage, intent: input }) {
  const intent = readIntent(input);
  return storage.transaction(async tx => {
    const intents = await readProfile(tx, intent.localProfileId);
    const index = intents.findIndex(record => record.proof.requestId === intent.proof.requestId);
    if (index === -1 || !sameIntent(intents[index], intent)) return false;
    intents.splice(index, 1);
    await writeProfile(tx, intent.localProfileId, intents);
    return true;
  });
}

module.exports = { saveFirstContactIntent, loadFirstContactIntent, listFirstContactIntents, clearFirstContactIntent,
  readFirstContactIntentFromTransaction };
