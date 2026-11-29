'use strict';

const { createFriendsSignalPreKeyBundle } = require('./friends-signal-prekey-bundle.cjs');
const { readOutgoingDMTextEvidenceFromTransaction } = require('./dm-outgoing-text.cjs');
const { siblingBootstrapEnvelopeId } = require('./friends-sibling-bootstrap-id.cjs');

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

async function readState(tx, profileId, digest) {
  const raw = await tx.getState(namespace, keyFor(profileId, digest));
  if (raw === null) return null;
  if (!Buffer.isBuffer(raw) || raw.length > 8192) throw new Error('Invalid protected Friends Signal bootstrap');
  return JSON.parse(raw.toString('utf8'));
}

function readStagedState(saved) {
  if (!isId(saved?.messageId)) return null;
  const { messageId, expiresAtMs, expiredAtMs } = saved;
  if (Object.keys(saved).length === 1) return { messageId };
  if (!validTime(expiresAtMs) || (expiredAtMs !== undefined && (!validTime(expiredAtMs) || expiredAtMs < expiresAtMs)) ||
      Object.keys(saved).length !== (expiredAtMs === undefined ? 2 : 3)) {
    throw new Error('Invalid protected Friends Signal bootstrap evidence');
  }
  return { messageId, expiresAtMs, ...(expiredAtMs !== undefined && { expiredAtMs }) };
}

async function readStagedSiblingBootstrap(tx, profileId, digest) {
  return readStagedState(await readState(tx, profileId, digest));
}

async function readSiblingBootstrap(tx, { api, profileId, digest, route, peerProfileId, peerDeviceId, peerRosterHead, pin, nowMs }) {
  const saved = await readState(tx, profileId, digest);
  const staged = readStagedState(saved);
  if (staged) return staged;
  const { expiresAtMs, identityProof, preKeyProof, peerDevice } = saved ?? {};
  if (!validTime(expiresAtMs) || expiresAtMs <= nowMs || peerDevice?.deviceId !== peerDeviceId ||
      peerDevice?.peerProfileId !== peerProfileId || peerDevice?.rosterHead !== peerRosterHead) return null;
  const verified = createFriendsSignalPreKeyBundle({ api, route, device: peerDevice, identityProof, preKeyProof, nowMs });
  if (!verified || verified.expiresAtMs < expiresAtMs || Buffer.from(verified.publicKey.serialize()).toString('base64url') !== pin) {
    return null;
  }
  return { bundle: verified.bundle, expiresAtMs };
}

function writeStagedState(tx, profileId, digest, staged) {
  return tx.putState(namespace, keyFor(profileId, digest), Buffer.from(JSON.stringify(staged)));
}

function settleSiblingBootstrap(tx, profileId, digest, messageId, expiresAtMs) {
  if (!isId(messageId) || !validTime(expiresAtMs)) throw new Error('Invalid Friends Signal bootstrap deadline');
  return writeStagedState(tx, profileId, digest, { messageId, expiresAtMs });
}

async function readSiblingBootstrapProgress(tx, { profileId, deviceId, peerProfileId, peerDeviceId, digest, generationId, nowMs }) {
  if (!validTime(nowMs)) throw new Error('Invalid Friends Signal bootstrap time');
  const staged = await readStagedSiblingBootstrap(tx, profileId, digest);
  if (!staged) return null;
  const address = { senderProfileId: profileId, senderDeviceId: deviceId,
    recipientProfileId: peerProfileId, recipientDeviceId: peerDeviceId };
  const envelopeId = siblingBootstrapEnvelopeId({ digest, generationId, ...address });
  const evidence = await readOutgoingDMTextEvidenceFromTransaction(tx, { ...address, envelopeId });
  if (!evidence || evidence.messageId !== staged.messageId ||
      (staged.expiresAtMs !== undefined && staged.expiresAtMs !== evidence.expiresAtMs)) return 'signal-recovery-required';
  if (evidence.acknowledged) return 'confirmed';
  if (staged.expiredAtMs !== undefined) return 'signal-recovery-required';
  if (nowMs < evidence.expiresAtMs) return 'awaiting-receipt';
  await writeStagedState(tx, profileId, digest, { messageId: staged.messageId,
    expiresAtMs: evidence.expiresAtMs, expiredAtMs: nowMs });
  return 'signal-recovery-required';
}

module.exports = { saveSiblingBootstrap, readSiblingBootstrap, settleSiblingBootstrap, readStagedSiblingBootstrap,
  readSiblingBootstrapProgress };
