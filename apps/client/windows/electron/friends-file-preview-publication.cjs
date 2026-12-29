'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { readDMLocalSignalPublicKey } = require('./dm-signal-binding.cjs');
const { readAuthenticatedDirectMailboxStorage } = require('./dm-relay-mailbox.cjs');
const { verifyFriendsFilePreviewAdvertisement } = require('./friends-read-receipt-capability.cjs');

const namespace = 'dm-file-preview-local';
const index = 'publications';
const maxEntries = 128;
const maxBytes = maxEntries * 1024;
const isId = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;

function scopeFromLease(lease) {
  const { localProfileId, localDeviceId, peerProfileId, peerDeviceId, route } = lease.context ?? {};
  const { relayId, generationId } = route ?? {};
  const { digest: consentDigest, receiveRevision: routeRevision } = lease.routeBinding ?? {};
  const ids = [localProfileId, localDeviceId, peerProfileId, peerDeviceId, relayId, generationId, consentDigest];
  if (!ids.every(isId) || localProfileId === peerProfileId || localDeviceId === peerDeviceId ||
      !positive(routeRevision) || !positive(lease.expiresAtMs) || lease.localPreviewDevice?.deviceId !== localDeviceId ||
      lease.localPreviewDevice.peerProfileId !== localProfileId || lease.localPreviewDevice.rosterHead !== lease.localRosterHead) return null;
  const key = createHash('sha256').update(signatureFrame('pawtalk-friends-file-preview-local-v1', ...ids, String(routeRevision))).digest('hex');
  return { key, localProfileId, localDeviceId, relayId, generationId, consentDigest, routeRevision };
}

async function readPublications(tx) {
  const bytes = await tx.getState(namespace, index);
  if (bytes === null) return [];
  try {
    if (!Buffer.isBuffer(bytes) || bytes.length > maxBytes) throw new Error('Invalid Friends preview publications');
    const records = JSON.parse(bytes.toString('utf8'));
    if (!Array.isArray(records) || records.length > maxEntries || records.some((entry, i) => !Array.isArray(entry) ||
        entry.length !== 2 || !isId(entry[0]) || i > 0 && records[i - 1][0] >= entry[0] ||
        !entry[1] || !positive(entry[1].issuedAtMs) || !positive(entry[1].expiresAtMs))) {
      throw new Error('Invalid Friends preview publications');
    }
    return records;
  } finally {
    bytes.fill(0);
  }
}

async function verifyAdvertisement(tx, { api, lease, scope, proof, nowMs }) {
  // A newly acquired lease can end earlier than the signed publication.
  // The exact route/revision key and the caller's current lease still gate use.
  if (!proof || nowMs >= lease.expiresAtMs) return null;
  const signalPublicKey = await readDMLocalSignalPublicKey(api, tx, { profileId: scope.localProfileId, deviceId: scope.localDeviceId });
  return verifyFriendsFilePreviewAdvertisement({ proof, device: lease.localPreviewDevice, peerProfileId: scope.localProfileId,
    signalPublicKey, relayId: scope.relayId, generationId: scope.generationId, nowMs,
    consentDigest: scope.consentDigest, routeRevision: scope.routeRevision });
}

function supportsPersistentFilePreview(lease, operation) {
  const { localProfileId, localDeviceId } = lease.context ?? {};
  return lease.mailbox?.supportsFilePreviewCapability === true &&
    readAuthenticatedDirectMailboxStorage(lease.mailbox, localProfileId, localDeviceId, operation) === 'persistent';
}

async function readLocalFriendsFilePreviewAdvertisement(tx, { api, lease, nowMs }) {
  const scope = scopeFromLease(lease);
  if (!scope) return null;
  const proof = (await readPublications(tx)).find(([key]) => key === scope.key)?.[1];
  return verifyAdvertisement(tx, { api, lease, scope, proof, nowMs });
}

async function publishFriendsFilePreview({ api, lease, storage, signal, requireCurrent, clock = Date.now, supported = true }) {
  const scope = scopeFromLease(lease);
  const { mailbox } = lease;
  if (!scope || !supportsPersistentFilePreview(lease, 'receive') || typeof lease.issueFilePreviewCapability !== 'function' ||
      typeof lease.issueSignalIdentityProof !== 'function' || typeof lease.verifyPair !== 'function') return null;
  let observedAt = 0;
  function current() {
    const now = clock();
    if (signal?.aborted || requireCurrent() !== true || lease.requireCurrent() !== true ||
        !positive(now) || now < observedAt || now >= lease.expiresAtMs) return false;
    observedAt = now;
    return true;
  }
  if (!current()) return null;
  const issue = { api, signal, routeExpiresAtMs: lease.expiresAtMs, requireRoute: current };
  const identity = await lease.issueSignalIdentityProof(issue);
  const proof = await lease.issueFilePreviewCapability({ ...issue,
    previewBinding: { consentDigest: scope.consentDigest, routeRevision: scope.routeRevision, supported } });
  if (!current() || !proof || proof.expiresAtMs > lease.expiresAtMs || proof.supported !== supported ||
      identity?.profileId !== scope.localProfileId ||
      identity.deviceId !== scope.localDeviceId || identity.rosterHead !== proof.rosterHead ||
      identity.signalPublicKey !== proof.signalPublicKey) return null;

  async function check(tx) {
    return current() && await lease.verifyPair(tx) === true &&
      !!await verifyAdvertisement(tx, { api, lease, scope, proof, nowMs: observedAt }) && current() && observedAt < proof.expiresAtMs;
  }
  async function publish(action) {
    let started = false;
    await action({ signal, withSend: start => lease.withCurrent(() => storage.transaction(async tx => {
      if (!await check(tx)) return;
      started = true;
      start();
    })) });
    return started && current() && observedAt < proof.expiresAtMs;
  }
  const persist = () => lease.withCurrent(() => storage.transaction(async tx => {
    if (!await check(tx)) return null;
    const records = await readPublications(tx);
    const previous = records.find(([key]) => key === scope.key)?.[1];
    if (previous?.issuedAtMs >= proof.issuedAtMs) {
      return JSON.stringify(previous) === JSON.stringify(proof) ? proof : null;
    }
    const active = records.filter(([key, record]) => key !== scope.key && record.expiresAtMs > observedAt);
    if (active.length >= maxEntries) return null;
    active.push([scope.key, proof]);
    active.sort(([left], [right]) => left < right ? -1 : 1);
    const bytes = Buffer.from(JSON.stringify(active));
    try {
      if (bytes.length > maxBytes) return null;
      await tx.putState(namespace, index, bytes);
      if (!current() || observedAt >= proof.expiresAtMs) throw new Error('Friends preview publication authority expired');
      return proof;
    } finally {
      bytes.fill(0);
    }
  }));
  // Local withdrawal wins even if the Relay never replies. Positive support
  // becomes eligible only once the protected publisher receives acceptance.
  if (!supported && !await persist()) return null;
  let publicationStage = 'identity';
  try {
    if (!await publish(guard => mailbox.publishSignalIdentity(identity, guard))) return null;
    publicationStage = 'preview';
    if (!await publish(guard => mailbox.publishFilePreviewCapability({ proof }, guard))) return null;
  } catch (error) {
    if (process.env.PAWTALK_FRIENDS_STOCK_QA === 'qualified-native-candidate') {
      console.error(`FRIENDS_STOCK_QA_PREVIEW rejected_stage=${publicationStage} code=${error?.code ?? error?.name ?? 'unknown'}`);
    }
    throw error;
  }
  return supported ? persist() : proof;
}

module.exports = { readLocalFriendsFilePreviewAdvertisement, publishFriendsFilePreview, supportsPersistentFilePreview };
