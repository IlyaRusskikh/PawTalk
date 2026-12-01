'use strict';

const { readAuthenticatedDirectMailboxRoute } = require('./dm-relay-mailbox.cjs');
const { readProposedRelayRoute, sameProposalRoute } = require('./dm-relay-route-proposal.cjs');
const { readDMLocalSignalPublicKey } = require('./dm-signal-binding.cjs');
const { readSignedRosterDevice } = require('./dm-roster-reader.cjs');
const { friendsStandbyProposalCapability, friendsStandbyTextCapability,
  verifyFriendsStandbyCapability } = require('./friends-read-receipt-capability.cjs');

const evidence = new WeakMap();
const namespace = 'friends-standby-capability';
const id = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);
const stamp = value => Number.isSafeInteger(value) && value > 0;

function openScope({ lease, storage, feature, signal, clock = Date.now }, localOnly = false) {
  const standby = feature === friendsStandbyTextCapability;
  if ((!standby && feature !== friendsStandbyProposalCapability) || standby !== Boolean(lease?.carrier) ||
      typeof clock !== 'function' || typeof storage?.transaction !== 'function' || typeof lease?.requireCurrent !== 'function') return null;
  const carrier = standby ? lease.carrier : lease;
  const { localProfileId: profileId, localDeviceId: deviceId, peerProfileId, peerDeviceId } = carrier.context ?? {};
  const { mailbox, routeBinding } = lease;
  const { peerDevice, pin } = carrier;
  const route = readProposedRelayRoute(standby ? lease.route : carrier.context?.route);
  const verifyLease = standby ? tx => lease.verify(tx) : tx => lease.verifyPair(tx);
  const withAuthority = standby ? work => lease.withAuthority(work) : work => lease.withCurrent(work);
  if (!route || (standby && sameProposalRoute(route, carrier.context?.route)) ||
      ![profileId, deviceId, peerProfileId, peerDeviceId, routeBinding?.digest, peerDevice?.rosterHead].every(id) ||
      profileId === peerProfileId || peerDevice.peerProfileId !== peerProfileId || peerDevice.deviceId !== peerDeviceId ||
      ![lease.expiresAtMs, peerDevice.expiresAtMs, routeBinding.sendRevision, routeBinding.receiveRevision].every(stamp) ||
      typeof pin !== 'string' || (localOnly ? !standby || mailbox != null : mailbox?.supportsStandbyCapability !== true) ||
      (standby ? typeof lease.verify !== 'function' || typeof lease.withAuthority !== 'function'
        : typeof lease.verifyPair !== 'function' || typeof lease.withCurrent !== 'function')) return null;

  const deadline = Math.min(lease.expiresAtMs, peerDevice.expiresAtMs);
  let observedAt = 0;
  function current() {
    try {
      const now = clock();
      if (!stamp(now) || now < observedAt || now >= deadline || signal?.aborted || lease.signal?.aborted || lease.requireCurrent() !== true ||
          (!localOnly && (!sameProposalRoute(route, readAuthenticatedDirectMailboxRoute(mailbox, profileId, deviceId, 'send')) ||
            !sameProposalRoute(route, readAuthenticatedDirectMailboxRoute(mailbox, profileId, deviceId, 'receive'))))) return false;
      observedAt = now;
      return true;
    } catch { return false; }
  }
  const verify = async tx => current() && await verifyLease(tx) === true && current();
  const withState = work => withAuthority(() => storage.transaction(async tx => await verify(tx) ? work(tx) : null, () => {
    if (!current()) throw new Error('Standby capability authority changed');
  }));
  function control(extra = () => true) {
    return { signal, withSend: start => withState(async tx => {
      if (await extra(tx) === true && current()) start();
    }) };
  }
  const cacheKey = [profileId, deviceId, peerProfileId, peerDeviceId].join('.');
  const binding = JSON.stringify([route.origin, route.tlsFingerprint, route.relayId, route.generationId, routeBinding.digest,
    routeBinding.sendRevision, routeBinding.receiveRevision]);
  return current() ? { route, routeBinding, mailbox, profileId, deviceId, peerProfileId, peerDeviceId, peerDevice, pin,
    deadline, current, verify, control, clock, cacheKey, binding, withState } : null;
}

async function readCached(tx, scope) {
  const raw = await tx.getState(namespace, scope.cacheKey);
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 2048) return null;
    const saved = JSON.parse(raw.toString('utf8'));
    const { binding, observedAtMs, issuedAtMs, signature, proof } = saved;
    return binding === scope.binding && stamp(observedAtMs) && stamp(issuedAtMs) && typeof signature === 'string' &&
      signature.length === 86 && (proof === null || (proof?.issuedAtMs === issuedAtMs && proof.signature === signature)) &&
      JSON.stringify({ binding, observedAtMs, issuedAtMs, signature, proof }) === raw.toString('utf8') ? saved : null;
  } catch { return null; }
  finally { if (Buffer.isBuffer(raw)) raw.fill(0); }
}

async function writeCached(tx, scope, { issuedAtMs, signature }, proof) {
  const raw = Buffer.from(JSON.stringify({ binding: scope.binding, observedAtMs: scope.clock(), issuedAtMs, signature, proof }));
  try { await tx.putState(namespace, scope.cacheKey, raw); } finally { raw.fill(0); }
}

async function publishNativeStandbyCapability({ api, identity, devices, rosters, lease, storage, feature, signal, clock }) {
  const scope = openScope({ lease, storage, feature, signal, clock });
  if (!scope || typeof devices?.issueStandbyCapability !== 'function' || typeof rosters?.readStoredProof !== 'function' ||
      typeof identity?.get !== 'function') return null;
  const { profileId, deviceId, route: { relayId, generationId }, mailbox, current } = scope;
  const root = await identity.get();
  if (!current() || root?.profileId !== profileId) return null;
  const rosterProof = await rosters.readStoredProof({ localProfileId: profileId, pinnedRoot: root.profileKey, nowMs: scope.clock() });
  const local = readSignedRosterDevice({ pinnedRoot: root.profileKey, proof: rosterProof, deviceId, nowMs: scope.clock() });
  if (!current() || !local) return null;
  const proof = await devices.issueStandbyCapability(feature, { profileId, deviceId, rosterProof, rosters, storage,
    api, clock: scope.clock, signal }, { relayId, generationId, rosterHead: local.rosterHead,
    authorityExpiresAtMs: scope.deadline, requireCurrent: current });
  if (!proof || !current()) return null;
  await mailbox.publishStandbyCapability({ proof }, scope.control(async tx =>
    scope.clock() < proof.expiresAtMs && await readDMLocalSignalPublicKey(api, tx, { profileId, deviceId }) === proof.signalPublicKey));
  return current() && scope.clock() < proof.expiresAtMs ? proof.expiresAtMs : null;
}

function verifyProof(scope, feature, proof) {
  return scope.current() && verifyFriendsStandbyCapability(feature, { proof, device: scope.peerDevice, peerProfileId: scope.peerProfileId,
    signalPublicKey: scope.pin, relayId: scope.route.relayId, generationId: scope.route.generationId, nowMs: scope.clock() });
}

function bindEvidence(scope, lease, feature, proof, cached) {
  const check = () => verifyProof(scope, feature, proof);
  const verified = check();
  if (!verified) return null;
  const expiresAtMs = Math.min(scope.deadline, verified.expiresAtMs);
  const capability = Object.freeze({ expiresAtMs, async verify(tx, until = expiresAtMs) {
    if (!stamp(until) || until > expiresAtMs || !check() || !await scope.verify(tx)) return false;
    if (cached) {
      const saved = await readCached(tx, scope);
      if (saved?.proof?.signature !== proof.signature || saved.observedAtMs > scope.clock()) return false;
    }
    return !!check();
  } });
  evidence.set(capability, { lease, feature });
  return capability;
}

async function openNativeStandbyCapability({ lease, storage, feature, signal, clock }) {
  const scope = openScope({ lease, storage, feature, signal, clock });
  if (!scope) return null;
  const { mailbox, routeBinding, peerProfileId, peerDeviceId, peerDevice } = scope;
  const proof = await mailbox.getStandbyCapability({ feature, digest: routeBinding.digest, peerProfileId, peerDeviceId,
    peerRosterHead: peerDevice.rosterHead }, scope.control());
  const verified = !!verifyProof(scope, feature, proof);
  if (feature === friendsStandbyTextCapability) {
    const updated = await scope.withState(async tx => {
      const saved = await readCached(tx, scope);
      if (saved?.observedAtMs > scope.clock()) return false;
      if (!verified || !verifyProof(scope, feature, proof)) {
        if (saved?.proof) await writeCached(tx, scope, saved, null);
        return false;
      }
      if (saved && (saved.issuedAtMs > proof.issuedAtMs ||
          (saved.issuedAtMs === proof.issuedAtMs && (!saved.proof || saved.signature !== proof.signature)))) return false;
      await writeCached(tx, scope, proof, proof);
      return true;
    });
    if (updated !== true) return null;
  }
  return verified ? bindEvidence(scope, lease, feature, proof, false) : null;
}

async function loadNativeStandbyCapability({ lease, storage, feature, signal, clock }) {
  const scope = openScope({ lease, storage, feature, signal, clock }, true);
  if (!scope) return null;
  const proof = await scope.withState(async tx => {
    const saved = await readCached(tx, scope);
    if (!saved?.proof || saved.observedAtMs > scope.clock()) return null;
    if (verifyProof(scope, feature, saved.proof)) return saved.proof;
    await writeCached(tx, scope, saved, null);
    return null;
  });
  return proof ? bindEvidence(scope, lease, feature, proof, true) : null;
}

function isNativeStandbyCapability(capability, feature, lease) {
  const bound = evidence.get(capability);
  return !!bound && bound.lease === lease && bound.feature === feature;
}

module.exports = { openNativeStandbyCapability, loadNativeStandbyCapability, publishNativeStandbyCapability, isNativeStandbyCapability };
