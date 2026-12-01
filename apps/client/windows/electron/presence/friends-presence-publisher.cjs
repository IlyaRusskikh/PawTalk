'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../../shared/framing.mjs');
const { friendsProfileIdForRoot, verifyFriendsRootSignature } = require('../friends-root-public.cjs');
const { readSignedRosterDevice } = require('../dm-roster-reader.cjs');

const namespace = 'own-presence-publisher';
const verifiedDesignations = new WeakSet();
const fields = ['version', 'profileId', 'writerDeviceId', 'rosterHead', 'epoch', 'previous', 'minimumRevision', 'validFromMs', 'validUntilMs'];
const id = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const exact = (value, names) => value && typeof value === 'object' && Reflect.ownKeys(value).length === names.length &&
  names.every(name => Object.hasOwn(value, name));

function presencePublisherFrame(proof) {
  const { version, profileId, writerDeviceId, rosterHead, epoch, previous, minimumRevision, validFromMs, validUntilMs } = proof ?? {};
  if (version !== 1 || ![profileId, writerDeviceId, rosterHead].every(id) || !positive(epoch) ||
      (epoch === 1 ? previous !== null : !id(previous)) || !Number.isSafeInteger(minimumRevision) || minimumRevision < 0 ||
      !positive(validFromMs) || !positive(validUntilMs) || validFromMs >= validUntilMs) return null;
  return signatureFrame('pawtalk-friends-presence-publisher-v1', profileId, writerDeviceId, rosterHead, String(epoch),
    previous ?? '', String(minimumRevision), String(validFromMs), String(validUntilMs));
}

function verifyPresencePublisher({ proof, profileKey, roster, nowMs }) {
  if (!exact(proof, [...fields, 'signature']) || !positive(nowMs) ||
      proof.profileId !== friendsProfileIdForRoot(profileKey) || nowMs < proof.validFromMs || nowMs >= proof.validUntilMs) return null;
  const writer = readSignedRosterDevice({ pinnedRoot: profileKey, proof: roster, deviceId: proof.writerDeviceId, nowMs });
  if (!writer || writer.rosterHead !== proof.rosterHead || proof.validUntilMs > writer.expiresAtMs ||
      typeof proof.signature !== 'string' || proof.signature.length !== 86) return null;
  const frame = presencePublisherFrame(proof);
  const signature = Buffer.from(proof.signature, 'base64url');
  if (!frame || signature.toString('base64url') !== proof.signature || !verifyFriendsRootSignature(profileKey, frame, signature)) return null;
  const digest = createHash('sha256').update(frame).update(signature).digest('hex');
  const designation = Object.freeze({ digest, epoch: proof.epoch, previous: proof.previous, validFromMs: proof.validFromMs, authorization: Object.freeze({
    profileId: proof.profileId, writerDeviceId: proof.writerDeviceId, rosterHead: proof.rosterHead,
    authorizationId: digest, authorizationRevision: proof.epoch, minimumRevision: proof.minimumRevision, validUntilMs: proof.validUntilMs,
  }) });
  verifiedDesignations.add(designation);
  return designation;
}

function readHead(bytes) {
  if (bytes === null) return null;
  try {
    if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > 512) throw new Error('Invalid presence publisher checkpoint');
    const head = JSON.parse(bytes.toString('utf8'));
    if (!exact(head, ['epoch', 'digest', 'validUntilMs', 'minimumRevision', 'quarantined']) || !positive(head.epoch) ||
        !id(head.digest) || !positive(head.validUntilMs) || !Number.isSafeInteger(head.minimumRevision) ||
        head.minimumRevision < 0 || typeof head.quarantined !== 'boolean') throw new Error('Invalid presence publisher checkpoint');
    const canonical = Buffer.from(JSON.stringify({ epoch: head.epoch, digest: head.digest, validUntilMs: head.validUntilMs,
      minimumRevision: head.minimumRevision, quarantined: head.quarantined }));
    try { if (!bytes.equals(canonical)) throw new Error('Invalid presence publisher checkpoint'); } finally { canonical.fill(0); }
    return head;
  } finally { if (Buffer.isBuffer(bytes)) bytes.fill(0); }
}

async function observePresencePublisher(tx, designation, save) {
  if (!verifiedDesignations.has(designation)) return false;
  const { authorization, digest, epoch, previous, validFromMs } = designation;
  const key = authorization.profileId;
  const head = readHead(await tx.getState(namespace, key));
  if (head?.quarantined || (head && head.epoch > epoch)) return false;
  if (head?.epoch === epoch) {
    if (head.digest === digest) return true;
    if (save) await tx.putState(namespace, key, Buffer.from(JSON.stringify({ ...head, quarantined: true })));
    return false;
  }
  if (!save || (head ? epoch !== head.epoch + 1 || previous !== head.digest || validFromMs < head.validUntilMs ||
      authorization.minimumRevision < head.minimumRevision : epoch !== 1)) return false;
  await tx.putState(namespace, key, Buffer.from(JSON.stringify({ epoch, digest, validUntilMs: authorization.validUntilMs,
    minimumRevision: authorization.minimumRevision, quarantined: false })));
  return true;
}

module.exports = { observePresencePublisher, presencePublisherFrame, verifyPresencePublisher };
