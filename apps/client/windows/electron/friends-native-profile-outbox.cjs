'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { createDMSignalBinding, readDMLocalSignalRegistration } = require('./dm-signal-binding.cjs');
const { dmProfilePayloadCeiling, encodeDMProfileEnvelope, normalizeDMProfileDetails } = require('./dm-profile-envelope.cjs');
const { outgoingAcceptanceKey } = require('./dm-outgoing-history.cjs');
const { submitStagedRelayDMInteractive } = require('./dm-relay-interactive-outbox-worker.cjs');
const { readAuthenticatedDirectMailboxRoute } = require('./dm-relay-mailbox.cjs');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { nativeInteractiveScope } = require('./friends-native-interactive-scope.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');

const publications = 'dm-friends-profile-outbox';
const payloads = 'dm-friends-profile-ciphertext';
const indices = 'dm-friends-profile-pending';
const acceptances = 'dm-outgoing-relay-accepted';
const unavailable = Object.freeze({ status: 'unavailable' });
const id = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const operation = value => typeof value === 'string' && value.length === 32 && !/[^a-f0-9]/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const maxTargets = 10;
const maxCiphertextBytes = 256 * 1024;
const routeFields = ['relayId', 'generationId', 'origin', 'tlsFingerprint'];
const publicationFields = ['version', 'operationId', 'revision', 'pairRevision', 'friendSinceMs', 'selectionRevision',
  'rosterHead', 'route', 'detailsDigest', 'expiresAtMs', 'targets'];
const targetFields = ['deviceId', 'pin', 'digest', 'sendRevision', 'receiveRevision', 'envelopeId', 'packetDigest'];

class PublicationRevoked extends Error {}

function corrupted() { return new Error('Invalid protected Friends profile outbox'); }
function exact(value, fields) {
  return value && typeof value === 'object' && !Array.isArray(value) &&
    Reflect.ownKeys(value).length === fields.length && fields.every(key => Object.hasOwn(value, key));
}

function readRoute(value) {
  const route = readPrivateContactCardRoutes([value])?.[0];
  return route && id(route.generationId) ? route : null;
}

function sameRoute(left, right) {
  return right && routeFields.every(key => left[key] === right[key]);
}

function samePublication(left, right) {
  return right && sameRoute(left.route, right.route) &&
    publicationFields.every(key => key === 'route' || key === 'targets' || left[key] === right[key]);
}

function pinBytes(pin) {
  if (typeof pin !== 'string' || pin.length !== 44) return null;
  const bytes = Buffer.from(pin, 'base64url');
  if (bytes.length === 33 && bytes[0] === 5 && bytes.toString('base64url') === pin) return bytes;
  bytes.fill(0);
  return null;
}

function readPinnedPeer(api, pin) {
  const bytes = pinBytes(pin);
  if (!bytes) return null;
  try {
    const key = api.PublicKey.deserialize(bytes);
    return Buffer.from(key.serialize()).equals(bytes) ? key : null;
  } catch {
    return null;
  } finally {
    bytes.fill(0);
  }
}

function ownerKey({ profileId, deviceId }) { return `${profileId}.${deviceId}`; }
function publicationKey(owner, peerId) { return `${ownerKey(owner)}.${peerId}`; }
function addressFor({ profileId, deviceId }, peerId, target) {
  return { senderProfileId: profileId, senderDeviceId: deviceId, recipientProfileId: peerId,
    recipientDeviceId: target.deviceId, envelopeId: target.envelopeId };
}

async function readPublication(tx, owner, peerId) {
  const raw = await tx.getState(publications, publicationKey(owner, peerId));
  if (raw === null) return null;
  if (!Buffer.isBuffer(raw)) throw corrupted();
  try {
    if (raw.length > 12 * 1024) throw corrupted();
    const row = JSON.parse(raw.toString('utf8'));
    if (!exact(row, publicationFields) || row.version !== 1 || !operation(row.operationId) ||
        ![row.revision, row.pairRevision, row.friendSinceMs, row.selectionRevision, row.expiresAtMs].every(positive) ||
        !id(row.detailsDigest) || !id(row.rosterHead) || !readRoute(row.route) ||
        !Array.isArray(row.targets) || row.targets.length < 1 || row.targets.length > maxTargets) throw corrupted();
    let previous = '';
    for (const target of row.targets) {
      if (!exact(target, targetFields) || ![target.deviceId, target.digest, target.envelopeId, target.packetDigest].every(id) ||
          !positive(target.sendRevision) || !positive(target.receiveRevision) || previous >= target.deviceId) throw corrupted();
      const bytes = pinBytes(target.pin);
      if (!bytes) throw corrupted();
      bytes.fill(0);
      previous = target.deviceId;
    }
    return row;
  } finally {
    raw.fill(0);
  }
}

async function readPendingPeers(tx, owner, maximum) {
  const row = await tx.getState(indices, ownerKey(owner));
  if (row === null) return [];
  if (!Buffer.isBuffer(row)) throw corrupted();
  try {
    if (!row.length || row.length % 32 !== 0 || row.length > maximum * 32) throw corrupted();
    const peers = [];
    for (let offset = 0; offset < row.length; offset += 32) {
      const peerId = row.toString('hex', offset, offset + 32);
      if (peerId === owner.profileId || (peers.length && peerId <= peers.at(-1))) throw corrupted();
      peers.push(peerId);
    }
    return peers;
  } finally {
    row.fill(0);
  }
}

async function readAcceptance(tx, address) {
  const value = await tx.getState(acceptances, outgoingAcceptanceKey(address));
  if (value === null) return false;
  if (!Buffer.isBuffer(value) || value.length !== 1 || value[0] !== 1) throw corrupted();
  return true;
}

async function pendingTargets(tx, owner, peerId, row) {
  const pending = [];
  for (const target of row.targets) {
    const address = addressFor(owner, peerId, target);
    if (!await readAcceptance(tx, address)) pending.push(target);
  }
  return pending;
}

async function pairCurrent(tx, storage, { profileId, peerId, pairRevision, friendSinceMs }, nowMs) {
  const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
  const pair = (await pairs.readPairFromTransaction(tx, profileId, peerId))?.pair;
  return !!pair && !pair.blocked && pair.revision === pairRevision && pair.friendSinceMs === friendSinceMs && pair.changedAtMs <= nowMs;
}

function validateScope({ storage, profileId, peerId, pairRevision, friendSinceMs, signal, requireCurrent }) {
  return id(profileId) && id(peerId) && profileId !== peerId && positive(pairRevision) && positive(friendSinceMs) &&
    typeof storage?.transaction === 'function' && signal && typeof requireCurrent === 'function';
}

function createNativeFriendsProfileOutbox({ api, devices, withRecipients, acquireRoute, ttlMs, pageLimit,
  maxPendingEnvelopes, maxPayloadBytes, supportsPeer, clock = Date.now }) {
  if (typeof api?.PublicKey?.deserialize !== 'function' || typeof devices?.get !== 'function' ||
      [withRecipients, acquireRoute, supportsPeer, clock].some(method => typeof method !== 'function') ||
      ![ttlMs, pageLimit, maxPendingEnvelopes, maxPayloadBytes].every(positive) ||
      pageLimit > maxPendingEnvelopes || maxPendingEnvelopes > 128 || maxPayloadBytes > dmProfilePayloadCeiling) {
    throw new TypeError('Trusted Friends profile outbox configuration is required');
  }

  async function getOwner(profileId, live) {
    if (!id(profileId) || !live()) return null;
    const local = await devices.get(profileId);
    return live() && local?.profileId === profileId && id(local.deviceId)
      ? Object.freeze({ profileId, deviceId: local.deviceId }) : null;
  }

  function timeGuard(live) {
    let last = 0;
    return (deadline = Infinity) => {
      const at = clock();
      if (!live() || !positive(at) || at < last || at >= deadline) throw new PublicationRevoked();
      last = at;
      return at;
    };
  }

  async function readProgress(input) {
    if (!validateScope(input)) return unavailable;
    const { storage, profileId, peerId, pairRevision, friendSinceMs, signal, requireCurrent } = input;
    const live = () => !signal.aborted && requireCurrent() === true;
    const owner = await getOwner(profileId, live);
    if (!owner) return unavailable;
    const time = timeGuard(live);
    try {
      return await storage.transaction(async tx => {
        if (!await pairCurrent(tx, storage, input, time())) return unavailable;
        const row = await readPublication(tx, owner, peerId);
        if (!row || row.pairRevision !== pairRevision || row.friendSinceMs !== friendSinceMs) {
          time();
          return { status: 'ready', revision: row?.revision ?? 0, delivery: 'none' };
        }
        const pending = await pendingTargets(tx, owner, peerId, row);
        const at = time();
        return { status: 'ready', revision: row.revision,
          delivery: pending.length ? (at < row.expiresAtMs ? 'queued' : 'expired') : 'relay-accepted' };
      });
    } catch (error) {
      if (error instanceof PublicationRevoked) return unavailable;
      throw error;
    }
  }

  async function stage(input) {
    if (!validateScope(input) || !operation(input.operationId) || !Number.isSafeInteger(input.expectedRevision) ||
        input.expectedRevision < 0 || typeof input.storage?.delivery !== 'function') return unavailable;
    const { storage, profileId, peerId, pairRevision, friendSinceMs, signal, requireCurrent, operationId, expectedRevision } = input;
    let details;
    try { details = normalizeDMProfileDetails(input.details); } catch { return unavailable; }
    const detailsDigest = digest(JSON.stringify(details));
    const live = () => !signal.aborted && requireCurrent() === true;
    const owner = await getOwner(profileId, live);
    if (!owner) return unavailable;
    try {
      return await withRecipients({ storage, profileId, peerId, expectedPairRevision: pairRevision,
        friendSinceMs, signal, requireCurrent: live, reconcileMissing: false }, async set => {
        const { localDeviceId, selectionRevision, rosterHead, targets, verifyTargets } = set;
        const route = readRoute(set.route);
        if (localDeviceId !== owner.deviceId || !positive(selectionRevision) || !id(rosterHead) || !route ||
            !Array.isArray(targets) || !targets.length || targets.length > maxTargets ||
            typeof set.requireCurrent !== 'function' || typeof verifyTargets !== 'function') return unavailable;
        const chosen = new Map();
        for (const target of targets) {
          const { peerDeviceId: deviceId, pin, routeBinding, expiresAtMs } = target;
          const scope = nativeInteractiveScope({ context: { localProfileId: profileId, localDeviceId, peerProfileId: peerId,
            peerDeviceId: deviceId, route }, routeBinding }, true);
          const publicKey = readPinnedPeer(api, pin);
          if (!scope || !publicKey || !positive(expiresAtMs) || !positive(routeBinding.receiveRevision) || chosen.has(deviceId)) return unavailable;
          chosen.set(deviceId, { scope, publicKey, expiresAtMs,
            binding: { deviceId, pin, digest: routeBinding.digest, sendRevision: routeBinding.sendRevision,
              receiveRevision: routeBinding.receiveRevision } });
        }
        const devicesToSend = [...chosen.keys()].sort();
        const current = () => live() && set.requireCurrent() === true &&
          [...chosen.values()].every(({ scope }) => supportsPeer(scope.permission) === true);
        const time = timeGuard(current);
        const routeDeadline = Math.min(...[...chosen.values()].map(target => target.expiresAtMs));
        const expiresAtMs = Math.min(routeDeadline, time(routeDeadline) + ttlMs);
        const delivery = storage.delivery(tx => {
          let registration;
          return { async encryptMessage(address, plaintext) {
            const recipient = chosen.get(address.recipientDeviceId);
            if (!recipient) throw new PublicationRevoked();
            registration ??= readDMLocalSignalRegistration(tx, owner);
            const bind = createDMSignalBinding({ api, local: { ...owner, registrationId: await registration },
              peer: { profileId: peerId, deviceId: address.recipientDeviceId, publicKey: recipient.publicKey } });
            return bind(tx).encryptMessage(address, plaintext, { requireWhisper: true });
          } };
        });
        return delivery.transaction(async tx => {
          if (!await pairCurrent(tx, storage, input, time(expiresAtMs)) || !await verifyTargets(tx)) throw new PublicationRevoked();
          const existing = await readPublication(tx, owner, peerId);
          const revision = expectedRevision + 1;
          if (!positive(revision)) return unavailable;
          if (existing?.operationId === operationId) {
            if (existing.revision !== revision || existing.detailsDigest !== detailsDigest || existing.pairRevision !== pairRevision ||
                existing.friendSinceMs !== friendSinceMs || existing.selectionRevision !== selectionRevision ||
                existing.rosterHead !== rosterHead || !sameRoute(existing.route, route) || existing.expiresAtMs > routeDeadline ||
                existing.targets.length !== devicesToSend.length || existing.targets.some((target, index) =>
                  target.deviceId !== devicesToSend[index] || Object.entries(chosen.get(target.deviceId).binding)
                    .some(([key, value]) => target[key] !== value))) return unavailable;
            time(existing.expiresAtMs);
            const pending = await pendingTargets(tx, owner, peerId, existing);
            for (const target of existing.targets) await readCiphertext(tx, addressFor(owner, peerId, target), target);
            time(existing.expiresAtMs);
            return { status: 'already-staged', revision, delivery: pending.length ? 'queued' : 'relay-accepted' };
          }
          if ((existing?.revision ?? 0) !== expectedRevision) return unavailable;
          const peers = [];
          let pendingCount = 0;
          for (const peer of await readPendingPeers(tx, owner, maxPendingEnvelopes)) {
            if (peer === peerId) continue;
            const row = await readPublication(tx, owner, peer);
            if (!row) throw corrupted();
            const at = time(expiresAtMs);
            if (row.expiresAtMs <= at || !await pairCurrent(tx, storage, {
              profileId, peerId: peer, pairRevision: row.pairRevision, friendSinceMs: row.friendSinceMs,
            }, at)) continue;
            const pending = await pendingTargets(tx, owner, peer, row);
            if (!pending.length) continue;
            peers.push(peer);
            pendingCount += pending.length;
          }
          if (pendingCount + devicesToSend.length > maxPendingEnvelopes) return unavailable;
          const addressed = [];
          for (const deviceId of devicesToSend) {
            time(expiresAtMs);
            const recipient = chosen.get(deviceId);
            const envelopeId = randomBytes(32).toString('hex');
            const address = addressFor(owner, peerId, { deviceId, envelopeId });
            const key = outgoingAcceptanceKey(address);
            const { originAuthorization, recipientAuthorization } = recipient.scope;
            const plaintext = encodeDMProfileEnvelope(address, { revision, details },
              { originAuthorization, recipientAuthorization, maxPayloadBytes });
            try {
              const packet = await tx.encryptMessage(address, plaintext);
              if (!Buffer.isBuffer(packet) || !packet.length || packet.length > maxCiphertextBytes) throw corrupted();
              await tx.insertState(payloads, key, packet);
              addressed.push({ ...recipient.binding, envelopeId, packetDigest: digest(packet) });
            } finally {
              plaintext.fill(0);
            }
          }
          if (existing) {
            for (const target of existing.targets) {
              const key = outgoingAcceptanceKey(addressFor(owner, peerId, target));
              await tx.removeState(payloads, key);
              await tx.removeState(acceptances, key);
            }
          }
          const row = { version: 1, operationId, revision, pairRevision, friendSinceMs, selectionRevision,
            rosterHead, route, detailsDigest, expiresAtMs, targets: addressed };
          await tx.putState(publications, publicationKey(owner, peerId), Buffer.from(JSON.stringify(row)));
          await tx.putState(indices, ownerKey(owner), Buffer.from([...peers, peerId].sort().join(''), 'hex'));
          time(expiresAtMs);
          return { status: 'staged', revision, delivery: 'queued' };
        }, () => time(expiresAtMs));
      }) ?? unavailable;
    } catch (error) {
      if (error instanceof PublicationRevoked || error?.code === 'DM_PROFILE_ENVELOPE_INVALID') return unavailable;
      throw error;
    }
  }

  async function readCiphertext(tx, address, target) {
    const bytes = await tx.getState(payloads, outgoingAcceptanceKey(address));
    if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > maxCiphertextBytes || digest(bytes) !== target.packetDigest) throw corrupted();
    return bytes;
  }

  async function submit(storage, owner, peerId, row, target, signal, live, time) {
    const address = addressFor(owner, peerId, target);
    const lease = await acquireRoute({ profileId: owner.profileId, peerId, peerDeviceId: target.deviceId,
      route: row.route, storage, signal, requireCurrent: live });
    if (!lease) return false;
    try {
      const scope = nativeInteractiveScope(lease, true);
      const { context, routeBinding } = lease;
      const current = () => live() && lease.requireCurrent() === true && supportsPeer(scope.permission) === true &&
        sameRoute(row.route, readAuthenticatedDirectMailboxRoute(lease.mailbox, owner.profileId, owner.deviceId, 'send'));
      if (!scope || context.localProfileId !== owner.profileId || context.localDeviceId !== owner.deviceId ||
          context.peerProfileId !== peerId || context.peerDeviceId !== target.deviceId ||
          context.friendSinceMs !== row.friendSinceMs || context.pairRevision !== row.pairRevision ||
          context.selectionRevision !== row.selectionRevision || !sameRoute(row.route, context.route) ||
          lease.peerDevice?.rosterHead !== row.rosterHead || lease.pin !== target.pin ||
          routeBinding.digest !== target.digest || routeBinding.sendRevision !== target.sendRevision ||
          routeBinding.receiveRevision !== target.receiveRevision || !positive(lease.expiresAtMs) ||
          lease.expiresAtMs < row.expiresAtMs || !current()) return false;
      const guards = {
        address, mailbox: lease.mailbox, relayId: row.route.relayId, generationId: row.route.generationId,
        routeRevision: target.sendRevision, requireCurrent: current, withCurrent: work => lease.withCurrent(work),
        async readPrepared(tx, supplied) {
          if (!current() || Object.keys(address).some(key => supplied[key] !== address[key])) return null;
          const latest = await readPublication(tx, owner, peerId);
          const boundTarget = latest?.targets.find(value => value.deviceId === target.deviceId);
          // The row may be replaced while the authenticated upload is pending.
          if (!samePublication(row, latest) || targetFields.some(key => boundTarget?.[key] !== target[key]) ||
              !await pairCurrent(tx, storage, { profileId: owner.profileId, peerId,
                pairRevision: row.pairRevision, friendSinceMs: row.friendSinceMs }, time(row.expiresAtMs)) ||
              await readAcceptance(tx, address) || !current()) return null;
          const ciphertext = await readCiphertext(tx, address, target);
          return { ciphertext, expiresAtMs: row.expiresAtMs, receiptDigest: null };
        },
      };
      const result = await submitStagedRelayDMInteractive({ storage, outbox: guards, route: guards, address,
        expiresAtMs: row.expiresAtMs, mayProceed: live, signal, now: clock });
      return result.status === 'relay-accepted';
    } finally {
      await lease.release?.();
    }
  }

  async function processPage({ storage, profileId, signal, requireCurrent, after = null }) {
    if (typeof storage?.transaction !== 'function' || !signal || typeof requireCurrent !== 'function' ||
        (after !== null && !id(after))) return { retry: false, nextAfter: null };
    const live = () => !signal.aborted && requireCurrent() === true;
    const owner = await getOwner(profileId, live);
    if (!owner) return { retry: false, nextAfter: null };
    const time = timeGuard(live);
    const descriptors = await storage.transaction(async tx => {
      time();
      const ids = (await readPendingPeers(tx, owner, maxPendingEnvelopes)).filter(peerId => after === null || peerId > after);
      const rows = [];
      for (const peerId of ids.slice(0, pageLimit)) {
        const row = await readPublication(tx, owner, peerId);
        if (!row) throw corrupted();
        if (row.expiresAtMs > time() && await pairCurrent(tx, storage, { profileId, peerId,
          pairRevision: row.pairRevision, friendSinceMs: row.friendSinceMs }, time())) {
          rows.push({ peerId, row, targets: await pendingTargets(tx, owner, peerId, row) });
        }
      }
      return { rows, nextAfter: ids.length > pageLimit ? ids[pageLimit - 1] : null };
    });
    let retry = false;
    for (const { peerId, row, targets } of descriptors.rows) {
      for (const target of targets) {
        if (!live()) return { retry: false, nextAfter: null };
        try {
          if (time() < row.expiresAtMs && !await submit(storage, owner, peerId, row, target, signal, live, time)) retry = true;
        } catch {
          retry = true;
        }
      }
    }
    return live() ? { retry, nextAfter: descriptors.nextAfter } : { retry: false, nextAfter: null };
  }

  return Object.freeze({ readProgress, stage, processPage });
}

module.exports = { createNativeFriendsProfileOutbox };
