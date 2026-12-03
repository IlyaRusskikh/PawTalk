'use strict';

const { observePresencePublisher } = require('./friends-presence-publisher.cjs');
const { readContactPresence } = require('./dm-contact-presence-envelope.cjs');

const namespace = 'friends-contact-presence';
const maxBytes = 17 * 1024;
const verifiedObservations = new WeakMap();
const id = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => Object.assign(new Error('Invalid protected Friends contact presence'), { code: 'DM_CONTACT_PRESENCE_INVALID' });

function address(scope) {
  const { profileId, deviceId, peerId, peerDeviceId, originAuthorization, recipientAuthorization, friendshipEpoch, requireCurrent } = scope;
  if (![profileId, deviceId, peerId, peerDeviceId, originAuthorization, recipientAuthorization].every(id) ||
      profileId === peerId || !positive(friendshipEpoch) || typeof requireCurrent !== 'function') throw invalid();
  return { profileId, deviceId, peerId, peerDeviceId, originAuthorization, recipientAuthorization, friendshipEpoch, requireCurrent };
}

function keyFor({ profileId, deviceId, peerId }) {
  return profileId + '.' + deviceId + '.' + peerId;
}

function authorizedBinding(scope) {
  return { peerDeviceId: scope.peerDeviceId, originAuthorization: scope.originAuthorization,
    recipientAuthorization: scope.recipientAuthorization, friendshipEpoch: scope.friendshipEpoch };
}

function sameBinding(left, right) {
  return left.peerDeviceId === right.peerDeviceId && left.originAuthorization === right.originAuthorization &&
    left.recipientAuthorization === right.recipientAuthorization && left.friendshipEpoch === right.friendshipEpoch;
}

function samePolicy(left, right) {
  return left.mode === right.mode && left.shareLastActivity === right.shareLastActivity;
}

async function load(tx, key) {
  const raw = await tx.getState(namespace, key);
  if (raw === null) return null;
  let encoded;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > maxBytes) throw invalid();
    const saved = JSON.parse(raw.toString('utf8'));
    const { peerDeviceId, originAuthorization, recipientAuthorization, friendshipEpoch,
      observedLocallyAtMs, quarantined } = saved;
    if (saved.version !== 1 || ![peerDeviceId, originAuthorization, recipientAuthorization].every(id) ||
        !positive(friendshipEpoch) || !positive(observedLocallyAtMs) || typeof quarantined !== 'boolean') throw invalid();
    const canonical = { version: 1, peerDeviceId, originAuthorization, recipientAuthorization, friendshipEpoch,
      observedLocallyAtMs, quarantined, presence: readContactPresence(saved.presence) };
    encoded = Buffer.from(JSON.stringify(canonical));
    if (!raw.equals(encoded)) throw invalid();
    return canonical;
  } finally { if (Buffer.isBuffer(raw)) raw.fill(0); encoded?.fill(0); }
}

async function write(tx, key, record) {
  const bytes = Buffer.from(JSON.stringify(record));
  try {
    if (bytes.length > maxBytes) throw invalid();
    await tx.putState(namespace, key, bytes);
  } finally { bytes.fill(0); }
}

async function retireExpired(tx, key, saved, at) {
  if (saved.observedLocallyAtMs < saved.presence.expiresAtMs) {
    await write(tx, key, { ...saved, observedLocallyAtMs: at, presence: { ...saved.presence, lastActivityAtMs: null } });
  }
  return null;
}

// verifyPublisher must use the exact current authenticated peer key and
// signed roster and return the branded verified designation, not parsed data.
function createContactPresenceState({ verifyPublisher, clock = Date.now }) {
  if (typeof verifyPublisher !== 'function' || typeof clock !== 'function') throw invalid();

  async function checkPublisher(tx, scope, presence, now, save) {
    const claim = presence.publisherProofs.at(-1);
    if (claim.profileId !== scope.peerId || claim.writerDeviceId !== scope.peerDeviceId || scope.requireCurrent() !== true) return null;
    const publisher = await verifyPublisher({ publisherProofs: presence.publisherProofs, peerId: scope.peerId,
      peerDeviceId: scope.peerDeviceId, nowMs: now });
    const authority = publisher?.authorization;
    if (authority?.profileId !== scope.peerId || authority.writerDeviceId !== scope.peerDeviceId ||
        authority.rosterHead !== claim.rosterHead || presence.policyRevision < authority.minimumRevision ||
        presence.expiresAtMs > authority.validUntilMs || scope.requireCurrent() !== true) return null;
    return observePresencePublisher(tx, publisher, save);
  }

  async function apply(tx, input, payload) {
    const scope = address(input);
    const presence = readContactPresence(payload);
    const key = keyFor(scope);
    const startedAt = clock();
    if (!positive(startedAt) || startedAt < presence.observedAtMs || scope.requireCurrent() !== true) throw invalid();
    const previous = await load(tx, key);
    if (previous && (startedAt < previous.observedLocallyAtMs || scope.friendshipEpoch < previous.friendshipEpoch ||
        (scope.friendshipEpoch > previous.friendshipEpoch && previous.originAuthorization === scope.originAuthorization &&
          previous.recipientAuthorization === scope.recipientAuthorization))) throw invalid();
    const publisherCurrent = await checkPublisher(tx, scope, presence, startedAt, true);
    // The verified pulse can expire while its authority is being checked.
    // Use the later observation for retention and reject a clock rollback
    // inside this transaction, including any publisher checkpoint changes.
    const now = clock();
    if (!positive(now) || now < startedAt || scope.requireCurrent() !== true || publisherCurrent === null) throw invalid();
    if (!publisherCurrent) return 'suppressed';
    const head = previous?.friendshipEpoch === scope.friendshipEpoch ? previous : null;
    const last = head?.presence;
    if (last && last.policyRevision > presence.policyRevision) return 'stale';
    const sameRevision = last?.policyRevision === presence.policyRevision;
    if (sameRevision && (head.quarantined || !samePolicy(last, presence))) {
      // Conflicting authenticated policy at one revision cannot reveal a
      // previously cached activity value. A newer revision can clear this.
      if (!head.quarantined) {
        await write(tx, key, { ...head, observedLocallyAtMs: now, quarantined: true,
          presence: { ...last, lastActivityAtMs: null } });
      }
      return 'suppressed';
    }
    if (sameRevision && last.observedAtMs >= presence.observedAtMs) return 'stale';
    // Even an expired view can remove an older activity value under a newer
    // current policy. Its absolute status lease is never extended.
    const retained = now < presence.expiresAtMs ? presence : { ...presence, lastActivityAtMs: null };
    await write(tx, key, { version: 1, ...authorizedBinding(scope), observedLocallyAtMs: now, quarantined: false, presence: retained });
    if (scope.requireCurrent() !== true) throw invalid();
    return 'applied';
  }

  async function read(tx, input) {
    const scope = address(input);
    if (scope.requireCurrent() !== true) return null;
    const key = keyFor(scope);
    const saved = await load(tx, key);
    const now = clock();
    if (!saved || saved.quarantined || !positive(now) || now < saved.observedLocallyAtMs || !sameBinding(saved, scope) ||
        scope.requireCurrent() !== true) return null;
    const { presence } = saved;
    if (now >= presence.expiresAtMs) return retireExpired(tx, key, saved, now);
    const publisherCurrent = await checkPublisher(tx, scope, presence, now, false);
    // Verification and protected storage reads can cross the signed expiry.
    // Persist the observed expiration before returning, even if the publisher
    // check failed, so a later clock rollback cannot revive the old pulse.
    const returnedAt = clock();
    if (!positive(returnedAt) || returnedAt < now || scope.requireCurrent() !== true) return null;
    if (returnedAt >= presence.expiresAtMs) return retireExpired(tx, key, saved, returnedAt);
    if (!publisherCurrent) return null;
    const observation = Object.freeze({ mode: presence.mode, lastActivityAtMs: presence.shareLastActivity ? presence.lastActivityAtMs : null,
      expiresAtMs: presence.expiresAtMs });
    verifiedObservations.set(observation, { key, binding: authorizedBinding(scope), observedAtMs: presence.observedAtMs,
      policyRevision: presence.policyRevision, publisherSignature: presence.publisherProofs.at(-1).signature });
    return observation;
  }

  async function retire(tx, input, observation, at) {
    const scope = address(input);
    const key = keyFor(scope);
    const witness = verifiedObservations.get(observation);
    if (!witness || witness.key !== key || !sameBinding(scope, witness.binding) || !positive(at) ||
        at < observation.expiresAtMs || scope.requireCurrent() !== true) return false;
    const saved = await load(tx, key);
    const presence = saved?.presence;
    if (!saved || saved.quarantined || !sameBinding(saved, scope) || presence.expiresAtMs !== observation.expiresAtMs ||
        presence.observedAtMs !== witness.observedAtMs || presence.policyRevision !== witness.policyRevision ||
        presence.publisherProofs.at(-1).signature !== witness.publisherSignature || scope.requireCurrent() !== true) return false;
    await retireExpired(tx, key, saved, at);
    if (scope.requireCurrent() !== true) throw invalid();
    return true;
  }

  return Object.freeze({ apply, read, retire });
}

module.exports = { createContactPresenceState };
