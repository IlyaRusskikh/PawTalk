'use strict';

const { createFriendsSignalPreKeyBundle } = require('./friends-signal-prekey-bundle.cjs');

const namespace = 'friends-sibling-bootstrap';
const isId = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const validTime = value => Number.isSafeInteger(value) && value > 0;
const keyFor = (profileId, digest) => profileId + '.' + digest;

async function saveSiblingBootstrap(tx, profileId, verified) {
  const { digest, expiresAtMs, identityProof, preKeyProof, peerDevice } = verified;
  const key = keyFor(profileId, digest);
  const initial = Buffer.from(JSON.stringify({ expiresAtMs, identityProof, preKeyProof, peerDevice }));
  const previous = await tx.getState(namespace, key);
  if (previous !== null) return Buffer.isBuffer(previous) && previous.equals(initial);
  await tx.insertState(namespace, key, initial);
  return true;
}

async function readSiblingBootstrap(tx, { api, profileId, digest, route, peerProfileId, peerDeviceId, peerRosterHead, pin, nowMs }) {
  const raw = await tx.getState(namespace, keyFor(profileId, digest));
  if (raw === null) return null;
  if (!Buffer.isBuffer(raw) || raw.length > 8192) throw new Error('Invalid protected Friends Signal bootstrap');
  const saved = JSON.parse(raw.toString('utf8'));
  if (isId(saved?.messageId) && Object.keys(saved).length === 1) return { messageId: saved.messageId };
  const { expiresAtMs, identityProof, preKeyProof, peerDevice } = saved ?? {};
  if (!validTime(expiresAtMs) || expiresAtMs <= nowMs || peerDevice?.deviceId !== peerDeviceId ||
      peerDevice?.peerProfileId !== peerProfileId || peerDevice?.rosterHead !== peerRosterHead) return null;
  const verified = createFriendsSignalPreKeyBundle({ api, route, device: peerDevice, identityProof, preKeyProof, nowMs });
  if (!verified || verified.expiresAtMs < expiresAtMs || Buffer.from(verified.publicKey.serialize()).toString('base64url') !== pin) {
    return null;
  }
  return { bundle: verified.bundle, expiresAtMs };
}

function settleSiblingBootstrap(tx, profileId, digest, messageId) {
  return tx.putState(namespace, keyFor(profileId, digest), Buffer.from(JSON.stringify({ messageId })));
}

module.exports = { saveSiblingBootstrap, readSiblingBootstrap, settleSiblingBootstrap };
