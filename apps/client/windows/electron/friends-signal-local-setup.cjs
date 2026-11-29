'use strict';

const { randomInt } = require('node:crypto');
const { provisionDMSignalIdentity, readDMLocalSignalIdentity } = require('./dm-signal-binding.cjs');

const initializationNamespace = 'friends-signal-local-init';
const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const invalidIdentity = () => Object.assign(new Error('Invalid protected Friends Signal identity'), { code: 'FRIENDS_SIGNAL_IDENTITY_INVALID' });
const unavailable = Object.freeze({ status: 'unavailable' });

class SetupStale extends Error {}

function identityScope({ profileId, deviceId } = {}) {
  if (!isId(profileId) || !isId(deviceId)) throw new TypeError('Invalid Friends Signal setup scope');
  return { profileId, deviceId };
}

const keyFor = ({ profileId, deviceId }) => `${profileId}.${deviceId}`;
const encodeReceipt = ({ profileId, deviceId }, { registrationId, signalPublicKey }) =>
  Buffer.from(JSON.stringify({ version: 1, profileId, deviceId, registrationId, signalPublicKey }), 'utf8');
const ready = ({ registrationId, signalPublicKey }) => ({ status: 'ready', registrationId, signalPublicKey });

async function readKnownIdentity(api, tx, scope) {
  if (typeof api?.PrivateKey?.deserialize !== 'function') throw new TypeError('Trusted Signal binding is required');
  await tx.readInboxActivityHead({ profileId: scope.profileId });
  const receipt = await tx.getState(initializationNamespace, keyFor(scope));
  let expected;
  try {
    let identity;
    try {
      identity = await readDMLocalSignalIdentity(api, tx, scope);
    } catch {
      throw invalidIdentity();
    }
    if (receipt === null) return { identity, recorded: false };
    if (!identity || !Buffer.isBuffer(receipt)) throw invalidIdentity();
    expected = encodeReceipt(scope, identity);
    if (!receipt.equals(expected)) throw invalidIdentity();
    return { identity, recorded: true };
  } finally {
    if (Buffer.isBuffer(receipt)) receipt.fill(0);
    expected?.fill(0);
  }
}

// Trusted main-process access for local prekey preparation. An existing
// unmarked legacy identity remains readable. Only setup can create one.
async function readFriendsSignalIdentity(api, tx, input) {
  return (await readKnownIdentity(api, tx, identityScope(input))).identity;
}

async function inspectFriendsSignalIdentity(api, tx, input) {
  const { identity, recorded } = await readKnownIdentity(api, tx, identityScope(input));
  if (recorded) return 'ready';
  return identity === null ? 'missing' : 'legacy';
}

async function ensureFriendsSignalIdentity({ api, storage, profileId, deviceId, requireCurrent, allowCreate = false }) {
  const scope = identityScope({ profileId, deviceId });
  if (typeof storage?.transaction !== 'function' || typeof requireCurrent !== 'function' || typeof allowCreate !== 'boolean' ||
      typeof api?.PrivateKey?.deserialize !== 'function' || (allowCreate && typeof api.PrivateKey.generate !== 'function')) {
    throw new TypeError('Trusted Signal setup is required');
  }
  function requireLive() {
    try {
      if (requireCurrent() === true) return;
    } catch { /* A revoked foreground or device lease can throw. */ }
    throw new SetupStale();
  }

  try {
    requireLive();
    const result = await storage.transaction(async tx => {
      requireLive();
      const { identity, recorded } = await readKnownIdentity(api, tx, scope);
      if (recorded) return ready(identity);
      if (identity === null && !allowCreate) return unavailable;
      let current = identity;
      if (current === null) {
        requireLive();
        const registrationId = randomInt(1, 0x4000);
        await provisionDMSignalIdentity(tx, { ...scope, registrationId }, api.PrivateKey.generate());
        current = await readDMLocalSignalIdentity(api, tx, scope);
        if (!current || current.registrationId !== registrationId) throw invalidIdentity();
      }
      // The marker and both identity rows commit together. If one or both
      // identity rows later disappear, the marker prevents a second setup.
      const receipt = encodeReceipt(scope, current);
      try {
        requireLive();
        await tx.insertState(initializationNamespace, keyFor(scope), receipt);
        requireLive();
      } finally {
        receipt.fill(0);
      }
      return ready(current);
    }, requireLive);
    requireLive();
    return result;
  } catch (error) {
    if (error instanceof SetupStale) return unavailable;
    throw error;
  }
}

module.exports = { ensureFriendsSignalIdentity, inspectFriendsSignalIdentity, readFriendsSignalIdentity };
