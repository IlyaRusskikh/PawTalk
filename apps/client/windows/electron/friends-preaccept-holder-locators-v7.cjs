'use strict';

const { createHash } = require('node:crypto');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { verifyFriendsSignalPreKeyProof } = require('./friends-signal-prekey.cjs');
const { inspectF7DecisionChainForRequest } = require('./friends-preaccept-transfer-submission-v7.cjs');

// Discovery metadata only. This ledger never supplies a current grant, roster,
// Host head, session or permission to send. All of those must be reacquired
// for every exact historical holder before a preaccept event leaves SQLCipher.
const namespace = 'friends-preaccept-holder-locators-v7';
const maxBytes = 2048;
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const tick = value => Number.isSafeInteger(value) && value > 0;
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');
const exact = (value, fields) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const scopeFields = ['localProfileId', 'peerProfileId', 'requestId', 'requestDigest'];
const fields = ['version', 'scope', 'deviceId', 'deviceKey', 'signalPublicKey',
  'rosterHead', 'route', 'sourceHead', 'expiresAtMs'];

function requestScope(request) {
  return { localProfileId: request.senderProfileId, peerProfileId: request.recipientProfileId,
    requestId: request.requestId, requestDigest: request.requestDigest };
}
function keyFor(scope, deviceId) {
  return createHash('sha256').update('pawtalk-friends-preaccept-holder-locator-v7\0')
    .update(JSON.stringify([...scopeFields.map(name => scope[name]), deviceId])).digest('hex');
}
function holderSources(record) {
  const result = new Map([[record.genesis.proof.holderDeviceId, {
    deviceKey: record.genesis.proof.holderDeviceKey,
    rosterHead: record.genesis.proof.rosterHead,
    sourceHead: digest(record.genesis.proof) }]]);
  for (const edge of record.transfers) {
    if (!result.has(edge.intent.toDeviceId)) result.set(edge.intent.toDeviceId, {
      deviceKey: edge.intent.toDeviceKey, rosterHead: edge.intent.rosterHead,
      sourceHead: digest(edge.confirmation) });
  }
  return result;
}
function normalized(value, scope, source) {
  if (!exact(value, fields) || value.version !== 1 ||
      !exact(value.scope, scopeFields) ||
      !scopeFields.every(name => value.scope[name] === scope[name]) ||
      value.deviceId !== source.deviceId || value.deviceKey !== source.deviceKey ||
      value.sourceHead !== source.sourceHead || value.rosterHead !== source.rosterHead ||
      !hex(value.rosterHead) ||
      !tick(value.expiresAtMs) || !hex(value.sourceHead) ||
      typeof value.signalPublicKey !== 'string') return null;
  const routes = readPrivateContactCardRoutes([value.route]);
  if (!routes || routes.length !== 1) return null;
  const signal = Buffer.from(value.signalPublicKey, 'base64url');
  if (signal.length !== 33 || signal[0] !== 0x05 ||
      signal.toString('base64url') !== value.signalPublicKey) return null;
  return { version: 1, scope, deviceId: value.deviceId, deviceKey: value.deviceKey,
    signalPublicKey: value.signalPublicKey, rosterHead: value.rosterHead,
    route: routes[0], sourceHead: value.sourceHead, expiresAtMs: value.expiresAtMs };
}
async function load(tx, scope, source) {
  const raw = await tx.getState(namespace, keyFor(scope, source.deviceId));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > maxBytes) throw new Error();
    const parsed = JSON.parse(raw.toString('utf8'));
    const value = normalized(parsed, scope, source);
    if (!value || !raw.equals(Buffer.from(JSON.stringify(value)))) throw new Error();
    return value;
  } catch { throw new Error('Invalid protected F7 holder locator'); }
  finally { raw.fill(0); }
}

// Invoke after the matching signed genesis/confirmation has been durably
// accepted, in the same protected transaction as the relationship transition.
// The caller must pass a currently verified roster device and pinned route.
async function saveVerifiedF7HolderLocatorFromTransaction(tx, { request, record,
  route, device, preKeyProof, nowMs }) {
  if (typeof tx?.getState !== 'function' || typeof tx?.insertState !== 'function' || !tick(nowMs)) {
    return { status: 'unavailable' };
  }
  const chain = inspectF7DecisionChainForRequest({ request, record });
  if (!chain || chain.epoch > 17 || nowMs >= request.expiresAtMs ||
      !hex(device?.deviceId) || !chain.historicalHolderDeviceIds.includes(device.deviceId)) {
    return { status: 'unavailable' };
  }
  const source = holderSources(record).get(device.deviceId);
  const routes = readPrivateContactCardRoutes([route]);
  if (!source || !routes || device.deviceKey !== source.deviceKey ||
      device.peerProfileId !== request.recipientProfileId) return { status: 'unavailable' };
  const proof = verifyFriendsSignalPreKeyProof({ proof: preKeyProof,
    route: routes[0], device, nowMs });
  if (!proof || proof.profileId !== request.recipientProfileId ||
      proof.deviceId !== device.deviceId || proof.rosterHead !== source.rosterHead) {
    return { status: 'unavailable' };
  }
  const scope = requestScope(request);
  const expected = { version: 1, scope, deviceId: device.deviceId,
    deviceKey: source.deviceKey, signalPublicKey: proof.signalPublicKey,
    rosterHead: proof.rosterHead, route: routes[0], sourceHead: source.sourceHead,
    expiresAtMs: request.expiresAtMs };
  const value = normalized(expected, scope, { ...source, deviceId: device.deviceId });
  const bytes = Buffer.from(JSON.stringify(value));
  try {
    if (!value || bytes.length > maxBytes) return { status: 'unavailable' };
    const existing = await load(tx, scope, { ...source, deviceId: device.deviceId });
    if (existing) return { status: JSON.stringify(existing) === bytes.toString('utf8') ?
      'already-recorded' : 'conflict' };
    await tx.insertState(namespace, keyFor(scope, device.deviceId), bytes);
    return { status: 'recorded' };
  } finally { bytes.fill(0); }
}

async function readCompleteF7HolderLocatorsFromTransaction(tx, { request, record, nowMs }) {
  if (typeof tx?.getState !== 'function' || !tick(nowMs)) return null;
  const chain = inspectF7DecisionChainForRequest({ request, record });
  if (!chain || chain.epoch > 17 || nowMs >= request.expiresAtMs) return null;
  const scope = requestScope(request);
  const sources = holderSources(record);
  const locators = [];
  for (const deviceId of chain.historicalHolderDeviceIds) {
    const source = sources.get(deviceId);
    if (!source) return null;
    const stored = await load(tx, scope, { ...source, deviceId });
    if (!stored || nowMs >= stored.expiresAtMs) return null;
    locators.push(Object.freeze({ ...stored, authoritative: false }));
  }
  return Object.freeze(locators);
}

module.exports = { saveVerifiedF7HolderLocatorFromTransaction,
  readCompleteF7HolderLocatorsFromTransaction };
