'use strict';

const { createHash, randomBytes } = require('node:crypto');
const { createDMSignalBinding, readDMLocalSignalRegistration } = require('./dm-signal-binding.cjs');
const { dmProfilePayloadCeiling, encodeDMProfileEnvelope, normalizeDMProfileDetails } = require('./dm-profile-envelope.cjs');
const { outgoingAcceptanceKey, removeOutgoingAcceptance } = require('./dm-outgoing-history.cjs');
const { submitStagedRelayDMInteractive } = require('./dm-relay-interactive-outbox-worker.cjs');
const { readAuthenticatedDirectMailboxRoute } = require('./dm-relay-mailbox.cjs');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { nativeInteractiveScope } = require('./friends-native-interactive-scope.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { contactPresenceMaxAgeMs, encodeContactPresence, readContactPresence } = require('./presence/dm-contact-presence-envelope.cjs');
const { readOwnPresencePolicy } = require('./presence/dm-own-presence-policy-envelope.cjs');

const profileLane = Object.freeze({ publications: 'dm-friends-profile-outbox',
  payloads: 'dm-friends-profile-ciphertext', indices: 'dm-friends-profile-pending' });
const presenceLane = Object.freeze({ publications: 'dm-contact-presence-outbox',
  payloads: 'dm-contact-presence-ciphertext', indices: 'dm-contact-presence-pending' });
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
const reportModes = new Set(['available', 'away', 'dnd']);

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
  return right && left.policyBinding === right.policyBinding && left.activityBinding === right.activityBinding &&
    left.clockFloorAtMs === right.clockFloorAtMs &&
    sameRoute(left.route, right.route) &&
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

async function readPublication(tx, lane, owner, peerId) {
  const raw = await tx.getState(lane.publications, publicationKey(owner, peerId));
  if (raw === null) return null;
  if (!Buffer.isBuffer(raw)) throw corrupted();
  try {
    if (raw.length > 12 * 1024) throw corrupted();
    const row = JSON.parse(raw.toString('utf8'));
    const presence = lane === presenceLane;
    const aggregate = presence && row?.version === 3;
    const hasClockFloor = aggregate && Object.hasOwn(row, 'clockFloorAtMs');
    if (!exact(row, presence ? [...publicationFields, 'policyBinding', ...(aggregate ? ['activityBinding'] : []),
      ...(hasClockFloor ? ['clockFloorAtMs'] : [])] : publicationFields) ||
        row.version !== (aggregate ? 3 : presence ? 2 : 1) || (presence && !id(row.policyBinding)) ||
        (aggregate && !id(row.activityBinding)) || (hasClockFloor && !positive(row.clockFloorAtMs)) || !operation(row.operationId) ||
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

function terminalPublication(row) {
  return row.clockFloorAtMs >= row.expiresAtMs;
}

function livePublication(row, at) {
  return !terminalPublication(row) && at >= (row.clockFloorAtMs ?? 0) && at < row.expiresAtMs;
}

async function observeAggregateExpiry(tx, owner, peerId, row, at) {
  if (row?.version !== 3 || terminalPublication(row) || at < row.expiresAtMs) return row;
  const retired = { ...row, clockFloorAtMs: at };
  await tx.putState(presenceLane.publications, publicationKey(owner, peerId), Buffer.from(JSON.stringify(retired)));
  return retired;
}

async function readPendingPeers(tx, lane, owner, maximum) {
  const row = await tx.getState(lane.indices, ownerKey(owner));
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
  maxPendingEnvelopes, maxPayloadBytes, supportsPeer, contactPresence, clock = Date.now }) {
  if (typeof api?.PublicKey?.deserialize !== 'function' || typeof devices?.get !== 'function' ||
      [withRecipients, acquireRoute, supportsPeer, clock].some(method => typeof method !== 'function') ||
      ![ttlMs, pageLimit, maxPendingEnvelopes, maxPayloadBytes].every(positive) ||
      pageLimit > maxPendingEnvelopes || maxPendingEnvelopes > 128 || maxPayloadBytes > dmProfilePayloadCeiling ||
      (contactPresence !== undefined && (typeof contactPresence?.open !== 'function' || ttlMs > contactPresenceMaxAgeMs))) {
    throw new TypeError('Trusted Friends profile outbox configuration is required');
  }
  const lane = contactPresence ? presenceLane : profileLane;

  async function openContact(input, owner, live) {
    const source = await contactPresence.open({ ...input, deviceId: owner.deviceId, requireCurrent: live });
    const claim = source?.publisherProofs?.at?.(-1);
    if (claim?.profileId !== owner.profileId || claim.writerDeviceId !== owner.deviceId ||
        !positive(claim.validUntilMs) || typeof source.current !== 'function' || typeof source.readPolicy !== 'function' || !source.current()) return null;
    return { source, claim };
  }

  async function currentContactPolicy(tx, opened, live) {
    const { source, claim } = opened;
    const requireCurrent = () => live() && source.current() === true;
    if (!requireCurrent()) return null;
    const raw = await source.readPolicy(tx, { requireCurrent });
    if (!raw || !requireCurrent()) return null;
    const policy = readOwnPresencePolicy(raw);
    // Do not queue a special privacy packet: an existing observation expires.
    if (policy.mode === 'invisible' || policy.revision < claim.minimumRevision) return null;
    const binding = digest(JSON.stringify([claim.signature, policy.revision, policy.mode, policy.shareLastActivity]));
    return { policy, binding };
  }

  async function currentContactActivity(tx, opened, publication, live, localRosterHead, time) {
    const { source, claim } = opened;
    const requireCurrent = () => live() && source.current() === true;
    if (!id(localRosterHead) || claim.rosterHead !== localRosterHead || !requireCurrent()) return null;
    const observed = await source.readActivity(tx, { requireCurrent, localRosterHead });
    const activityIncluded = observed != null && Object.hasOwn(observed, 'lastActivityAtMs');
    const checkedAt = time();
    if (!requireCurrent() || !exact(observed, ['status', 'expiresAtMs', ...(activityIncluded ? ['lastActivityAtMs'] : [])]) ||
        !reportModes.has(observed.status) || !positive(observed.expiresAtMs) || observed.expiresAtMs <= checkedAt ||
        (activityIncluded && (!positive(observed.lastActivityAtMs) || observed.lastActivityAtMs > checkedAt))) return null;
    const lastActivityAtMs = publication.policy.shareLastActivity && activityIncluded ? observed.lastActivityAtMs : null;
    // The dynamic observation authorizes a pulse. Its mode still comes from
    // confirmed policy, whose revision is checked independently by the peer.
    const expiresAtMs = observed.expiresAtMs;
    const binding = digest(JSON.stringify([localRosterHead, observed.status, expiresAtMs, lastActivityAtMs]));
    return { binding, expiresAtMs, lastActivityAtMs };
  }

  async function getOwner(profileId, live) {
    if (!id(profileId) || !live()) return null;
    const local = await devices.get(profileId);
    return live() && local?.profileId === profileId && id(local.deviceId)
      ? Object.freeze({ profileId, deviceId: local.deviceId }) : null;
  }

  function timeGuard(live, observe) {
    let last = 0;
    return (deadline = Infinity) => {
      const at = clock();
      if (!live() || !positive(at) || at < last) throw new PublicationRevoked();
      observe?.(at);
      if (at >= deadline) throw new PublicationRevoked();
      last = at;
      return at;
    };
  }

  async function persistAggregateExpiry(storage, owner, peerId, row, at, live, target) {
    if (!at || !live()) return;
    try {
      await storage.transaction(async tx => {
        const latest = await readPublication(tx, lane, owner, peerId);
        if (!live() || !samePublication(row, latest)) return;
        if (target) {
          const boundTarget = latest.targets.find(value => value.deviceId === target.deviceId);
          if (targetFields.some(key => boundTarget?.[key] !== target[key])) return;
        }
        await observeAggregateExpiry(tx, owner, peerId, latest, at);
      }, () => { if (!live()) throw new PublicationRevoked(); });
    } catch (error) {
      if (!(error instanceof PublicationRevoked)) throw error;
    }
  }

  async function readProgress(input) {
    if (!validateScope(input)) return unavailable;
    const { storage, profileId, peerId, pairRevision, friendSinceMs, signal, requireCurrent } = input;
    const live = () => !signal.aborted && requireCurrent() === true;
    const owner = await getOwner(profileId, live);
    if (!owner) return unavailable;
    const time = timeGuard(live);
    let observedExpiry = false;
    try {
      return await storage.transaction(async tx => {
        if (!await pairCurrent(tx, storage, input, time())) return unavailable;
        const stored = await readPublication(tx, lane, owner, peerId);
        const row = stored?.version === 3 ? await observeAggregateExpiry(tx, owner, peerId, stored, time()) : stored;
        observedExpiry = row !== stored;
        if (!row || row.pairRevision !== pairRevision || row.friendSinceMs !== friendSinceMs) {
          time();
          return { status: 'ready', revision: row?.revision ?? 0, delivery: 'none' };
        }
        const pending = await pendingTargets(tx, owner, peerId, row);
        const at = time();
        const latest = await observeAggregateExpiry(tx, owner, peerId, row, at);
        observedExpiry ||= latest !== row;
        if (!terminalPublication(latest) && at < (latest.clockFloorAtMs ?? 0)) return unavailable;
        const active = livePublication(latest, at);
        return { status: 'ready', revision: row.revision,
          delivery: pending.length ? (active ? 'queued' : 'expired') : 'relay-accepted',
          ...(input.includeLiveDeadline === true && contactPresence && active && { liveUntilMs: latest.expiresAtMs }) };
      }, () => { if (observedExpiry && !live()) throw new PublicationRevoked(); });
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
    if (!contactPresence) {
      try { details = normalizeDMProfileDetails(input.details); } catch { return unavailable; }
    }
    const live = () => !signal.aborted && requireCurrent() === true;
    const owner = await getOwner(profileId, live);
    if (!owner) return unavailable;
    let stagingRow;
    let crossedAt;
    try {
      if (contactPresence) {
        // Record an observed expiry even if a replacement cannot obtain
        // publication authority or has no fresh aggregate evidence.
        const mayReplace = await storage.transaction(async tx => {
          if (!live()) throw new PublicationRevoked();
          const stored = await readPublication(tx, lane, owner, peerId);
          if (stored?.version !== 3) return true;
          const at = timeGuard(live)();
          const current = await observeAggregateExpiry(tx, owner, peerId, stored, at);
          return at >= (current.clockFloorAtMs ?? 0);
        }, () => { if (!live()) throw new PublicationRevoked(); });
        if (!mayReplace) return unavailable;
      }
      const publisher = contactPresence && await openContact(input, owner, live);
      if (contactPresence && !publisher) return unavailable;
      return await withRecipients({ storage, profileId, peerId, expectedPairRevision: pairRevision,
        friendSinceMs, signal, requireCurrent: live, reconcileMissing: false }, async set => {
        const { localDeviceId, selectionRevision, rosterHead, localRosterHead, targets, verifyTargets } = set;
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
        const current = () => live() && (!publisher || publisher.source.current() === true) && set.requireCurrent() === true &&
          [...chosen.values()].every(({ scope }) => supportsPeer(scope.permission) === true);
        const time = timeGuard(current, at => {
          if (stagingRow?.version === 3 && !terminalPublication(stagingRow) && at >= stagingRow.expiresAtMs) crossedAt = at;
        });
        const routeDeadline = Math.min(publisher?.claim.validUntilMs ?? Infinity, ...[...chosen.values()].map(target => target.expiresAtMs));
        const startedAtMs = time(routeDeadline);
        let expiresAtMs = Math.min(routeDeadline, startedAtMs + ttlMs);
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
          const existing = await readPublication(tx, lane, owner, peerId);
          stagingRow = existing;
          if (existing?.version === 3) {
            const currentAt = time(expiresAtMs);
            if (await observeAggregateExpiry(tx, owner, peerId, existing, currentAt) !== existing ||
                currentAt < (existing.clockFloorAtMs ?? 0)) return unavailable;
          }
          const publication = publisher && await currentContactPolicy(tx, publisher, current);
          if (publisher && !publication) return unavailable;
          const aggregated = publisher && typeof publisher.source.readActivity === 'function';
          const activity = aggregated && await currentContactActivity(tx, publisher, publication, current, localRosterHead, time);
          const checkedAt = activity || existing?.version === 3 ? time(expiresAtMs) : startedAtMs;
          if (existing?.version === 3 && await observeAggregateExpiry(tx, owner, peerId, existing, checkedAt) !== existing) return unavailable;
          if (aggregated && !activity) return unavailable;
          const observedAtMs = activity ? checkedAt : startedAtMs;
          if (activity) expiresAtMs = Math.min(expiresAtMs, activity.expiresAtMs);
          if (expiresAtMs <= observedAtMs) return unavailable;
          let lastActivityAtMs = null;
          if (publication?.policy.shareLastActivity) {
            lastActivityAtMs = activity ? activity.lastActivityAtMs : typeof publisher.source.readLastActivity === 'function'
              ? publisher.source.readLastActivity(publication.policy) : publisher.source.lastActivityAtMs;
          }
          const presence = publication && readContactPresence({ publisherProofs: publisher.source.publisherProofs,
            policyRevision: publication.policy.revision, mode: publication.policy.mode, shareLastActivity: publication.policy.shareLastActivity,
            lastActivityAtMs: positive(lastActivityAtMs) && lastActivityAtMs <= observedAtMs ? lastActivityAtMs : null, observedAtMs, expiresAtMs });
          const detailsDigest = digest(JSON.stringify(presence || details));
          const revision = expectedRevision + 1;
          if (!positive(revision)) return unavailable;
          const matchesExisting = existing &&
            (publication ? existing.policyBinding === publication.binding : existing.detailsDigest === detailsDigest) &&
            existing.activityBinding === (activity ? activity.binding : undefined) &&
            existing.pairRevision === pairRevision && existing.friendSinceMs === friendSinceMs &&
            existing.selectionRevision === selectionRevision && existing.rosterHead === rosterHead &&
            sameRoute(existing.route, route) && existing.expiresAtMs <= Math.min(routeDeadline, activity?.expiresAtMs ?? Infinity) &&
            existing.targets.length === devicesToSend.length && existing.targets.every((target, index) =>
              target.deviceId === devicesToSend[index] && Object.entries(chosen.get(target.deviceId).binding)
                .every(([key, value]) => target[key] === value));
          async function reuseExisting(pending) {
            for (const target of existing.targets) await readCiphertext(tx, addressFor(owner, peerId, target), target);
            if (existing.version === 3 && await observeAggregateExpiry(tx, owner, peerId, existing, time()) !== existing) return unavailable;
            expiresAtMs = Math.min(expiresAtMs, existing.expiresAtMs);
            time(expiresAtMs);
            return { status: 'already-staged', revision: existing.revision, delivery: pending.length ? 'queued' : 'relay-accepted' };
          }
          if (existing?.operationId === operationId) {
            if (existing.revision !== revision || !matchesExisting || terminalPublication(existing)) return unavailable;
            time(existing.expiresAtMs);
            return reuseExisting(await pendingTargets(tx, owner, peerId, existing));
          }
          if ((existing?.revision ?? 0) !== expectedRevision) return unavailable;
          if (activity && matchesExisting && livePublication(existing, checkedAt)) {
            // Worker renewals use new operation IDs. Retain the exact live
            // queued pulse instead of spending a Signal step on equivalent work.
            const pending = await pendingTargets(tx, owner, peerId, existing);
            if (pending.length || expiresAtMs <= existing.expiresAtMs) return reuseExisting(pending);
          }
          const peers = [];
          let pendingCount = 0;
          for (const peer of await readPendingPeers(tx, lane, owner, maxPendingEnvelopes)) {
            if (peer === peerId) continue;
            const row = await readPublication(tx, lane, owner, peer);
            if (!row) throw corrupted();
            const at = time(expiresAtMs);
            const latest = await observeAggregateExpiry(tx, owner, peer, row, at);
            if (!livePublication(latest, at) || !await pairCurrent(tx, storage, {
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
            const binding = { originAuthorization, recipientAuthorization, maxPayloadBytes };
            const plaintext = presence ? encodeContactPresence(address, { revision, presence }, binding)
              : encodeDMProfileEnvelope(address, { revision, details }, binding);
            try {
              const packet = await tx.encryptMessage(address, plaintext);
              if (!Buffer.isBuffer(packet) || !packet.length || packet.length > maxCiphertextBytes) throw corrupted();
              await tx.insertState(lane.payloads, key, packet);
              addressed.push({ ...recipient.binding, envelopeId, packetDigest: digest(packet) });
            } finally {
              plaintext.fill(0);
            }
          }
          if (existing) {
            for (const target of existing.targets) {
              const key = outgoingAcceptanceKey(addressFor(owner, peerId, target));
              await tx.removeState(lane.payloads, key);
              await removeOutgoingAcceptance(tx, key);
            }
          }
          const row = { version: activity ? 3 : presence ? 2 : 1, operationId, revision, pairRevision, friendSinceMs, selectionRevision,
            rosterHead, route, detailsDigest, expiresAtMs, targets: addressed, ...(presence && { policyBinding: publication.binding }),
            ...(activity && { activityBinding: activity.binding,
              ...(existing?.clockFloorAtMs && { clockFloorAtMs: existing.clockFloorAtMs }) }) };
          await tx.putState(lane.publications, publicationKey(owner, peerId), Buffer.from(JSON.stringify(row)));
          await tx.putState(lane.indices, ownerKey(owner), Buffer.from([...peers, peerId].sort().join(''), 'hex'));
          time(expiresAtMs);
          return { status: 'staged', revision, delivery: 'queued' };
        }, () => time(expiresAtMs));
      }) ?? unavailable;
    } catch (error) {
      if (error instanceof PublicationRevoked || ['DM_PROFILE_ENVELOPE_INVALID', 'DM_CONTACT_PRESENCE_INVALID',
        'DM_OWN_PRESENCE_POLICY_SCOPE_LOST'].includes(error?.code)) return unavailable;
      throw error;
    } finally {
      await persistAggregateExpiry(storage, owner, peerId, stagingRow, crossedAt, live);
    }
  }

  async function readCiphertext(tx, address, target) {
    const bytes = await tx.getState(lane.payloads, outgoingAcceptanceKey(address));
    if (!Buffer.isBuffer(bytes) || !bytes.length || bytes.length > maxCiphertextBytes || digest(bytes) !== target.packetDigest) throw corrupted();
    return bytes;
  }

  async function submit(storage, owner, peerId, row, target, signal, live, time, sendClock) {
    const address = addressFor(owner, peerId, target);
    const publisher = contactPresence && await openContact({ storage, profileId: owner.profileId, peerId, signal }, owner, live);
    if (contactPresence && (!publisher || (typeof publisher.source.readActivity === 'function') !== Boolean(row.activityBinding) ||
        !await storage.transaction(async tx =>
      (await currentContactPolicy(tx, publisher, live))?.binding === row.policyBinding))) return true;
    const lease = await acquireRoute({ profileId: owner.profileId, peerId, peerDeviceId: target.deviceId,
      route: row.route, storage, signal, requireCurrent: live });
    if (!lease) return false;
    try {
      const scope = nativeInteractiveScope(lease, true);
      const { context, routeBinding } = lease;
      const current = () => live() && (!publisher || publisher.source.current() === true) &&
        lease.requireCurrent() === true && supportsPeer(scope.permission) === true &&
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
          const latest = await readPublication(tx, lane, owner, peerId);
          const boundTarget = latest?.targets.find(value => value.deviceId === target.deviceId);
          // The row may be replaced while the authenticated upload is pending.
          const at = row.version === 3 ? sendClock() : time(row.expiresAtMs);
          if (!samePublication(row, latest) || !livePublication(latest, at) || targetFields.some(key => boundTarget?.[key] !== target[key]) ||
              !await pairCurrent(tx, storage, { profileId: owner.profileId, peerId,
                pairRevision: row.pairRevision, friendSinceMs: row.friendSinceMs }, at) ||
              await readAcceptance(tx, address) || !current()) return null;
          if (publisher) {
            const publication = await currentContactPolicy(tx, publisher, current);
            if (publication?.binding !== row.policyBinding) return null;
            if (row.activityBinding) {
              const activity = await currentContactActivity(tx, publisher, publication, current, lease.localRosterHead, sendClock);
              if (!activity || activity.binding !== row.activityBinding || row.expiresAtMs > activity.expiresAtMs) return null;
            }
          }
          const ciphertext = await readCiphertext(tx, address, target);
          if (row.version === 3) {
            if (!livePublication(row, sendClock())) return null;
          } else time(row.expiresAtMs);
          return { ciphertext, expiresAtMs: row.expiresAtMs, receiptDigest: null };
        },
      };
      const result = await submitStagedRelayDMInteractive({ storage, outbox: guards, route: guards, address,
        expiresAtMs: row.expiresAtMs, mayProceed: live, signal, now: sendClock });
      return result.status === 'relay-accepted';
    } finally {
      await lease.release?.();
    }
  }

  async function processPage({ storage, profileId, signal, requireCurrent, after = null, onlyPeers = null }) {
    if (typeof storage?.transaction !== 'function' || !signal || typeof requireCurrent !== 'function' ||
        (after !== null && !id(after)) || (onlyPeers !== null &&
          (!contactPresence || after !== null || !Array.isArray(onlyPeers) || onlyPeers.length > pageLimit || !onlyPeers.every(id)))) {
      return { retry: false, nextAfter: null };
    }
    const live = () => !signal.aborted && requireCurrent() === true;
    const owner = await getOwner(profileId, live);
    if (!owner) return { retry: false, nextAfter: null };
    const time = timeGuard(live);
    let observedExpiry = false;
    const descriptors = await storage.transaction(async tx => {
      time();
      const ids = (await readPendingPeers(tx, lane, owner, maxPendingEnvelopes))
        .filter(peerId => onlyPeers ? onlyPeers.includes(peerId) : after === null || peerId > after);
      const rows = [];
      for (const peerId of ids.slice(0, pageLimit)) {
        const stored = await readPublication(tx, lane, owner, peerId);
        if (!stored) throw corrupted();
        const at = time();
        const row = await observeAggregateExpiry(tx, owner, peerId, stored, at);
        observedExpiry ||= row !== stored;
        if (livePublication(row, at) && await pairCurrent(tx, storage, { profileId, peerId,
          pairRevision: row.pairRevision, friendSinceMs: row.friendSinceMs }, time())) {
          rows.push({ peerId, row, targets: await pendingTargets(tx, owner, peerId, row) });
        }
      }
      return { rows, nextAfter: ids.length > pageLimit ? ids[pageLimit - 1] : null };
    }, () => { if (observedExpiry && !live()) throw new PublicationRevoked(); });
    let retry = false;
    for (const { peerId, row, targets } of descriptors.rows) {
      for (const target of targets) {
        if (!live()) return { retry: false, nextAfter: null };
        let crossedAt;
        const sendClock = row.version === 3 ? () => {
          const at = time();
          if (at >= row.expiresAtMs) crossedAt = at;
          return at;
        } : clock;
        try {
          const at = row.version === 3 ? sendClock() : time();
          if (livePublication(row, at) && !await submit(storage, owner, peerId, row, target, signal, live, time, sendClock)) retry = true;
          if (row.version === 3) sendClock();
        } catch {
          retry = true;
        } finally {
          await persistAggregateExpiry(storage, owner, peerId, row, crossedAt, live, target);
        }
        if (crossedAt) break;
      }
    }
    return live() ? { retry, nextAfter: descriptors.nextAfter } : { retry: false, nextAfter: null };
  }

  return Object.freeze({ readProgress, stage, processPage });
}

module.exports = { createNativeFriendsProfileOutbox };
