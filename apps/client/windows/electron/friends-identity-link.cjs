'use strict';

const { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign } = require('node:crypto');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { friendsDeviceCredentialSlot, encodeFriendsDeviceCredential, readFriendsDevicePublicIdentity } = require('./friends-device-identity.cjs');
const { readSignedRosterDevice } = require('./dm-roster-reader.cjs');
const { prepareFriendsDeviceLinkResponse, readFriendsDeviceLinkPair, readFriendsDeviceLinkResult } = require('./friends-device-link-proof.cjs');

const pendingCredential = 'pawtalk:friends:link-device:v1';
const writes = new WeakMap();
const isDigest = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;

function publicDevice(key) {
  const deviceKey = createPublicKey(key).export({ format: 'jwk' }).x;
  return { deviceId: createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex'), deviceKey };
}

function encodeLinkedRoot(profileKey, device, rosterHead, pairingFingerprint) {
  return JSON.stringify({ version: 3, profileKey, deviceId: device.deviceId, deviceKey: device.deviceKey, rosterHead, pairingFingerprint });
}

function readLinkedFriendsAnchor({ profileKey, deviceId, deviceKey, rosterHead, pairingFingerprint }) {
  const profileId = friendsProfileIdForRoot(profileKey);
  const device = Object.freeze({ deviceId, deviceKey });
  if (!profileId || !friendsProfileIdForRoot(deviceKey) || ![deviceId, rosterHead, pairingFingerprint].every(isDigest) ||
      createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex') !== deviceId) return null;
  return Object.freeze({ identity: Object.freeze({ profileId, profileKey }), device, rosterHead, pairingFingerprint });
}

function readLinkedFriendsRoot(saved, fields) {
  const linked = readLinkedFriendsAnchor(fields);
  return linked && encodeLinkedRoot(fields.profileKey, linked.device, linked.rosterHead, linked.pairingFingerprint) === saved
    ? linked : null;
}

function encodePending(encoded, pair, targetHead, recoveryRoot) {
  return recoveryRoot === null ? JSON.stringify({ version: 1, privateKey: encoded, pair, targetHead })
    : JSON.stringify({ version: 2, privateKey: encoded, pair, targetHead, recoveryRoot });
}

function readPending(saved) {
  if (saved === null) return null;
  const invalid = () => Object.assign(new Error('Invalid pending Friends device link'), { code: 'FRIENDS_LINK_INVALID' });
  if (typeof saved !== 'string' || saved.length > 512) throw invalid();
  try {
    const { privateKey: encoded, pair, targetHead, recoveryRoot = null } = JSON.parse(saved);
    if (typeof encoded !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(encoded) ||
        (recoveryRoot !== null && !friendsProfileIdForRoot(recoveryRoot)) ||
        (pair !== null && (!friendsProfileIdForRoot(pair?.profileKey) || !isDigest(pair.pairingFingerprint) ||
          Reflect.ownKeys(pair).length !== 2 || (recoveryRoot !== null && pair.profileKey !== recoveryRoot))) ||
        (targetHead !== null && (!isDigest(targetHead) || pair === null)) ||
        encodePending(encoded, pair && { profileKey: pair.profileKey, pairingFingerprint: pair.pairingFingerprint }, targetHead,
          recoveryRoot) !== saved) throw invalid();
    const der = Buffer.from(encoded, 'base64url');
    try {
      if (der.toString('base64url') !== encoded) throw invalid();
      const key = createPrivateKey({ format: 'der', type: 'pkcs8', key: der });
      if (key.asymmetricKeyType !== 'ed25519') throw invalid();
      return { key, encoded, pair, targetHead, recoveryRoot, device: publicDevice(key) };
    } finally {
      der.fill(0);
    }
  } catch { throw invalid(); }
}

function createFriendsIdentityLink({ credentials, rootCredential, readRootCredential, encodeReauthorizedRoot }) {
  function run(work) {
    const prior = writes.get(credentials) ?? Promise.resolve();
    const current = prior.catch(() => {}).then(work);
    writes.set(credentials, current);
    return current.finally(() => {
      if (writes.get(credentials) === current) writes.delete(credentials);
    });
  }

  const load = slot => credentials.load(slot, { required: true });
  const pending = async () => readPending(await load(pendingCredential));
  const hasAttempt = async () => (await load(pendingCredential)) !== null;
  const approved = check => typeof check === 'function' && check() === true;
  const unavailable = () => ({ status: 'unavailable' });

  async function linkTarget() {
    const saved = await load(rootCredential);
    if (saved === null) return { recoveryRoot: null };
    const root = readRootCredential(saved);
    return root.recovered ? { recoveryRoot: root.recoveryIdentity.profileKey } : null;
  }

  async function guarded(work, requireCurrent) {
    if (typeof requireCurrent !== 'function') return unavailable();
    try {
      return await run(() => approved(requireCurrent) ? work() : unavailable());
    } catch (error) {
      if (error?.code === 'SECURE_STORAGE_SCOPE_RETIRED') return unavailable();
      throw error;
    }
  }

  async function prepare({ requireCurrent } = {}) {
    return guarded(async () => {
      const target = await linkTarget();
      if (!target) return unavailable();
      const saved = await pending();
      if (!approved(requireCurrent)) return unavailable();
      if (saved) return saved.recoveryRoot === target.recoveryRoot ? { status: 'ready', ...saved.device } : unavailable();
      const { privateKey } = generateKeyPairSync('ed25519');
      const der = privateKey.export({ format: 'der', type: 'pkcs8' });
      try {
        await credentials.save(pendingCredential, encodePending(der.toString('base64url'), null, null,
          target.recoveryRoot), { requireCurrent });
        return approved(requireCurrent) ? { status: 'ready', ...publicDevice(privateKey) } : unavailable();
      } finally {
        der.fill(0);
      }
    }, requireCurrent);
  }

  async function signResponse({ invite, requireCurrent, clock = Date.now } = {}) {
    return guarded(async () => {
      const target = await linkTarget();
      if (!target) return unavailable();
      const saved = await pending();
      if (!saved || saved.recoveryRoot !== target.recoveryRoot || saved.targetHead || !approved(requireCurrent)) return unavailable();
      const nowMs = clock();
      const prepared = prepareFriendsDeviceLinkResponse({ invite, ...saved.device, nowMs });
      if (!prepared) return unavailable();
      const response = Object.freeze({ ...prepared.response, signature: sign(null, prepared.frame, saved.key).toString('base64url') });
      const read = readFriendsDeviceLinkPair({ invite, response, nowMs });
      if (!read || (target.recoveryRoot !== null && read.profileKey !== target.recoveryRoot) ||
          !approved(requireCurrent)) return unavailable();
      const { profileKey, pairingFingerprint } = read;
      const pair = { profileKey, pairingFingerprint };
      if (saved.pair && (saved.pair.profileKey !== profileKey || saved.pair.pairingFingerprint !== pairingFingerprint)) return unavailable();
      if (!saved.pair) await credentials.save(pendingCredential,
        encodePending(saved.encoded, pair, null, target.recoveryRoot), { requireCurrent });
      return approved(requireCurrent) ? { status: 'ready', response, pairingFingerprint } : unavailable();
    }, requireCurrent);
  }

  async function cancel({ requireCurrent } = {}) {
    return guarded(async () => {
      const target = await linkTarget();
      if (!target) return unavailable();
      const saved = await pending();
      if (saved && (saved.recoveryRoot !== target.recoveryRoot || saved.targetHead)) return unavailable();
      if (saved) await credentials.save(pendingCredential, null, { requireCurrent });
      return approved(requireCurrent) ? { status: 'cancelled' } : unavailable();
    }, requireCurrent);
  }

  async function adopt({ result, confirmedFingerprint, rosters, requireCurrent, clock = Date.now } = {}) {
    if (!isDigest(confirmedFingerprint) || typeof requireCurrent !== 'function' || typeof clock !== 'function') return unavailable();
    const confirmed = () => requireCurrent(confirmedFingerprint) === true;
    return guarded(async () => {
      const startedAt = clock();
      if (!positive(startedAt)) return unavailable();
      const candidate = readFriendsDeviceLinkResult({ result, nowMs: startedAt });
      if (candidate?.pairingFingerprint !== confirmedFingerprint || !confirmed()) return unavailable();
      const { profileKey, headProof, proof, expectedRosterHead, pairingFingerprint, deviceId, deviceKey } = candidate;
      const profileId = friendsProfileIdForRoot(profileKey);
      const live = () => {
        const now = clock();
        return confirmed() && positive(now) && now >= startedAt &&
          now < candidate.expiresAtMs && now < proof.record.expiresAtMs;
      };
      if (!profileId || !live()) return unavailable();
      const slot = friendsDeviceCredentialSlot(profileId);
      const scope = { localProfileId: profileId, pinnedRoot: profileKey };
      const output = { status: 'linked', profileId, deviceId, rosterHead: expectedRosterHead };
      const installed = await load(rootCredential);
      const root = installed === null ? null : readRootCredential(installed);
      const recovering = root?.recovered === true;
      if (recovering && root.recoveryIdentity.profileKey !== profileKey) return unavailable();
      if (root?.reauthorized && root.linked.identity.profileKey !== profileKey) return unavailable();
      const device = { deviceId, deviceKey };
      const anchor = recovering || root?.reauthorized
        ? encodeReauthorizedRoot(root.encoded, device, expectedRosterHead, pairingFingerprint)
        : encodeLinkedRoot(profileKey, device, expectedRosterHead, pairingFingerprint);
      const activating = installed === null || recovering;
      if (!activating && installed !== anchor) return unavailable();
      const saved = await pending();
      if (activating && (!saved || saved.recoveryRoot !== (recovering ? profileKey : null) ||
          saved.device.deviceId !== deviceId || saved.device.deviceKey !== deviceKey ||
          saved.pair?.profileKey !== profileKey || saved.pair.pairingFingerprint !== pairingFingerprint ||
          (saved.targetHead !== null && saved.targetHead !== expectedRosterHead))) return unavailable();

      let checkpoint = await rosters.readCheckpoint(scope);
      if (!live() || checkpoint?.quarantined) return unavailable();
      if (activating) {
        const base = readSignedRosterDevice({ pinnedRoot: profileKey, proof: headProof, deviceId: headProof.approval.writerDevice,
          nowMs: startedAt });
        if (!base || (checkpoint && checkpoint.head.digest !== base.rosterHead && checkpoint.head.digest !== expectedRosterHead)) return unavailable();
        const deviceCredential = encodeFriendsDeviceCredential(profileId, saved.encoded);
        const prior = await load(slot);
        if (!live() || (prior !== null && prior !== deviceCredential)) return unavailable();
        if (saved.targetHead === null) await credentials.save(pendingCredential,
          encodePending(saved.encoded, saved.pair, expectedRosterHead, saved.recoveryRoot), { requireCurrent: live });
        if (prior === null) await credentials.save(slot, deviceCredential, { requireCurrent: live });
        if (!checkpoint) {
          const observed = await rosters.observe({ ...scope, proof: headProof, nowMs: clock() });
          if (!live() || !['accepted', 'unchanged'].includes(observed.decision)) return unavailable();
          checkpoint = await rosters.readCheckpoint(scope);
        }
        if (checkpoint?.head.digest === base.rosterHead && live()) {
          const observed = await rosters.observeChain({ ...scope, proof, chain: [headProof], nowMs: clock(),
            withCommit: persist => live() ? persist() : false });
          if (!['accepted', 'unchanged'].includes(observed.decision) || observed.head.digest !== expectedRosterHead) return unavailable();
        }
      }
      if (!live()) return unavailable();
      const committed = await rosters.useCurrentDevice({ ...scope, proof, deviceId, nowMs: clock() }, async current => {
        if (current.deviceKey !== deviceKey || current.rosterHead !== expectedRosterHead || !live()) return false;
        const stored = await load(slot);
        if (stored === null || readFriendsDevicePublicIdentity(profileId, stored).deviceKey !== deviceKey || !live()) return false;
        if (activating) await credentials.save(rootCredential, anchor, { requireCurrent: live });
        return true;
      });
      if (committed !== true || !live()) return unavailable();
      // The identity is already visible. A crash or cleanup error here can only
      // retain the same protected staging key and cannot authorize another link.
      if (saved) await credentials.save(pendingCredential, null, { requireCurrent: live }).catch(() => {});
      return live() ? output : unavailable();
    }, confirmed);
  }

  return { run, hasAttempt, prepare, signResponse, cancel, adopt };
}

module.exports = { createFriendsIdentityLink, readLinkedFriendsAnchor, readLinkedFriendsRoot };
