'use strict';

const { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } = require('node:crypto');
const { friendsRosterRecordFrame, friendsRosterWriterFrame } = require('../../../../shared/friends-device-roster.mjs');
const { friendsDeviceLinkLifetimeMs, prepareFriendsDeviceLinkInvitation, readFriendsDeviceLinkPair,
  prepareFriendsDeviceLinkResult } = require('./friends-device-link-proof.cjs');
const { signRelayDeviceChallenge, signRelayOwnDeviceChallenge, signRelayOwnDeviceContentChallenge, signRelayRosterPublication,
  signRelayOwnRosterRead, signRelayInvitationRedemption } = require('./dm-relay-session.cjs');
const { readSignedRosterDevice, rosterPublicationWire } = require('./dm-roster-reader.cjs');
const { prepareCommunityRelayEnrollment } = require('./dm-community-enrollment.cjs');
const { signFriendsSignalIdentityProof } = require('./friends-signal-identity.cjs');
const { signFriendsReadReceiptCapability, maxFriendsReadReceiptCapabilityLifetimeMs, isFriendsStandbyCapability,
  signFriendsStandbyCapability, signFriendsFileGalleryCapability, signFriendsFilePreviewCapability } = require('./friends-read-receipt-capability.cjs');
const { signFriendsSignalPreKeyProof } = require('./friends-signal-prekey.cjs');
const { readTemporaryOwnDeviceConsentOffer, temporaryOwnDeviceConsentConfirmFrame } =
  require('./friends-temporary-own-device-consent.cjs');
const { preparePermanentOwnDeviceConfirmation } = require('./friends-permanent-own-device-pair.cjs');
const { persistentOwnDeviceContentConsentDigest, persistentOwnDeviceContentVoteFrame } =
  require('./friends-persistent-own-device-content-consent.cjs');
const { readTemporarySiblingReactivationOffer, temporarySiblingReactivationVoteFrame } = require('./friends-temporary-sibling-reactivation.cjs');
const { readDMLocalSignalPublicKey } = require('./dm-signal-binding.cjs');
const { closureFrame } = require('./friends-lifecycle-journal.cjs');
const { originFrame, proofFrame } = require('./friends-lifecycle-freshness.cjs');
const { archiveBeforeRosterCommit, confirmRosterArchive } = require('./friends-lifecycle-roster-commit.cjs');
const { issueRosterWriterTransfer, acceptRosterWriterTransfer, rosterWriterAuthorityId, rosterWriterFenced } =
  require('./friends-roster-writer-transfer.cjs');
const { FriendsPreacceptDecisionCheckpoint } = require('./friends-preaccept-decision-checkpoint.cjs');
const { sharedCommunityConsentFrame } = require('./friends-common-community-action.cjs');

const runningByCredentials = new WeakMap();
const slotPrefix = 'pawtalk:friends:device:v1:';
const friendsDeviceCredentialSlot = profileId => slotPrefix + profileId;

function failure(code, message) {
  return Object.assign(new Error(message), { code });
}

function profileMismatch() {
  return failure('FRIENDS_DEVICE_PROFILE_MISMATCH', 'Friends device profile is not current');
}

function encode(profileId, privateKey) {
  return JSON.stringify({ version: 1, profileId, privateKey });
}

function storedKey(profileId, raw) {
  const invalid = () => failure('FRIENDS_DEVICE_INVALID', 'Invalid stored Friends device key');
  if (typeof raw !== 'string' || raw.length > 256) throw invalid();
  let der;
  let canonical;
  try {
    const record = JSON.parse(raw);
    const encoded = record.privateKey;
    if (record.version !== 1 || record.profileId !== profileId || typeof encoded !== 'string'
      || !/^[A-Za-z0-9_-]{1,128}$/.test(encoded) || encode(profileId, encoded) !== raw) throw invalid();
    der = Buffer.from(encoded, 'base64url');
    if (der.toString('base64url') !== encoded) throw invalid();
    const key = createPrivateKey({ format: 'der', type: 'pkcs8', key: der });
    if (key.asymmetricKeyType !== 'ed25519') throw invalid();
    canonical = key.export({ format: 'der', type: 'pkcs8' });
    if (!canonical.equals(der)) throw invalid();
    return key;
  } catch {
    throw invalid();
  } finally {
    der?.fill(0);
    canonical?.fill(0);
  }
}

function publicIdentity(profileId, key) {
  const deviceKey = createPublicKey(key).export({ format: 'jwk' }).x;
  const deviceId = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
  return Object.freeze({ profileId, deviceId, deviceKey });
}

function signedRosterSuccessor({ proof, predecessor, devices, key }) {
  const { root, approval } = proof;
  const authority = rosterWriterAuthorityId(root, approval);
  const record = { revision: proof.record.revision + 1, predecessor, expiresAtMs: proof.record.expiresAtMs, devices };
  record.signature = sign(null, friendsRosterRecordFrame(root, authority, record), key).toString('base64url');
  return { ...proof, record };
}

function withoutRosterDevice(proof, targetDeviceId) {
  return proof.record.devices.filter(device => device.deviceId !== targetDeviceId);
}

// Main-process only. Share the protected CredentialStore instance and its
// single-process ownership. Device keys never replace the Friends root.
class FriendsDeviceIdentity {
  #credentials;
  #friendsIdentity;
  #running;

  constructor({ credentials, friendsIdentity }) {
    this.#credentials = credentials;
    this.#friendsIdentity = friendsIdentity;
    if (!runningByCredentials.has(credentials)) runningByCredentials.set(credentials, new Map());
    this.#running = runningByCredentials.get(credentials);
  }

  createPreacceptDecisionCheckpoint() {
    return new FriendsPreacceptDecisionCheckpoint(this.#credentials);
  }

  async get(profileId) {
    return this.#use(profileId, (_slot, key) => (key === null ? null : publicIdentity(profileId, key)));
  }

  // Evidence only. A signed local closure does not authorize a friendship
  // freshness decision or prove that other lifecycle authors are current.
  async signLifecycleClosure(input, { rosters, requireCurrent, clock = Date.now } = {}) {
    const { profileId, preview } = input ?? {};
    if (typeof rosters?.readStoredProof !== 'function' || typeof requireCurrent !== 'function' ||
        typeof clock !== 'function' || requireCurrent() !== true) return null;
    return this.#use(profileId, async (_slot, key) => {
      if (!key || requireCurrent() !== true) return null;
      const root = await this.#friendsIdentity.get();
      const at = clock();
      if (root?.profileId !== profileId || !Number.isSafeInteger(at) || at <= 0 || requireCurrent() !== true) return null;
      const proof = await rosters.readStoredProof({ localProfileId: profileId, pinnedRoot: root.profileKey, nowMs: at });
      const device = publicIdentity(profileId, key);
      const retained = readSignedRosterDevice({ pinnedRoot: root.profileKey, proof, deviceId: device.deviceId, nowMs: at });
      if (!retained || retained.deviceKey !== device.deviceKey || requireCurrent() !== true) return null;
      const authority = Object.freeze({ ...device, rosterHead: retained.rosterHead });
      if (preview === true) return authority;
      if (input.deviceId !== authority.deviceId || input.deviceKey !== authority.deviceKey ||
          input.rosterHead !== authority.rosterHead) return null;
      const frame = closureFrame(input);
      if (!frame || requireCurrent() !== true) return null;
      return Object.freeze({ ...authority, signature: sign(null, frame, key).toString('base64url') });
    });
  }

  async signLifecycleFreshness(input, { rosters, rosterProof, requireCurrent, clock = Date.now } = {}) {
    const profileId = input?.preview === true ? input.profileId : input?.peerId;
    if (typeof rosters?.readStoredProof !== 'function' || typeof requireCurrent !== 'function' ||
        typeof clock !== 'function' || requireCurrent() !== true) return null;
    return this.#use(profileId, async (_slot, key) => {
      if (!key || requireCurrent() !== true) return null;
      const root = await this.#friendsIdentity.get();
      const at = clock();
      if (root?.profileId !== profileId || !Number.isSafeInteger(at) || at <= 0) return null;
      const proof = rosterProof ?? await rosters.readStoredProof({ localProfileId: profileId, pinnedRoot: root.profileKey, nowMs: at });
      const device = publicIdentity(profileId, key);
      const retained = readSignedRosterDevice({ pinnedRoot: root.profileKey, proof, deviceId: device.deviceId, nowMs: at });
      if (!retained || retained.deviceKey !== device.deviceKey || retained.rosterHead !== input.rosterHead ||
          requireCurrent() !== true) return null;
      if (proof.approval.writerDevice === device.deviceId &&
          await rosterWriterFenced(this.#credentials, profileId, root.profileKey, proof.approval)) return null;
      const authority = Object.freeze({ ...device, rosterHead: retained.rosterHead });
      if (input.preview === true) return authority;
      if (input.deviceId !== authority.deviceId || input.peerId !== profileId ||
          !proofFrame(input) || requireCurrent() !== true) return null;
      return Object.freeze({ ...authority, signature: sign(null, proofFrame(input), key).toString('base64url') });
    });
  }

  async signLifecycleOrigin(input, { rosters, rosterProof, requireCurrent, clock = Date.now } = {}) {
    const profileId = input?.preview === true ? input.profileId : input?.peerId;
    if (typeof rosters?.readStoredProof !== 'function' || typeof requireCurrent !== 'function' ||
        typeof clock !== 'function' || requireCurrent() !== true) return null;
    return this.#use(profileId, async (_slot, key) => {
      if (!key || requireCurrent() !== true) return null;
      const root = await this.#friendsIdentity.get();
      const at = clock();
      if (root?.profileId !== profileId || !Number.isSafeInteger(at) || at <= 0) return null;
      const proof = rosterProof ?? await rosters.readStoredProof({ localProfileId: profileId, pinnedRoot: root.profileKey, nowMs: at });
      const device = publicIdentity(profileId, key);
      const retained = readSignedRosterDevice({ pinnedRoot: root.profileKey, proof, deviceId: device.deviceId, nowMs: at });
      if (!retained || retained.deviceKey !== device.deviceKey || retained.rosterHead !== input.rosterHead ||
          requireCurrent() !== true) return null;
      if (proof.approval.writerDevice === device.deviceId &&
          await rosterWriterFenced(this.#credentials, profileId, root.profileKey, proof.approval)) return null;
      const authority = Object.freeze({ ...device, rosterHead: retained.rosterHead });
      if (input.preview === true) return authority;
      if (input.authorDeviceId !== authority.deviceId || input.peerId !== profileId ||
          requireCurrent() !== true) return null;
      return Object.freeze({ ...authority, signature: sign(null, originFrame(input), key).toString('base64url') });
    });
  }

  async create(profileId) {
    return this.#use(profileId, async (slot, saved, anchor) => {
      if (saved !== null) return publicIdentity(profileId, saved);
      if (anchor) throw failure('FRIENDS_DEVICE_REQUIRED', 'Linked Friends device key is missing');
      const { privateKey } = generateKeyPairSync('ed25519');
      const der = privateKey.export({ format: 'der', type: 'pkcs8' });
      try {
        await this.#credentials.save(slot, encode(profileId, der.toString('base64url')));
        await this.#requireCurrentProfile(profileId);
        return publicIdentity(profileId, privateKey);
      } finally {
        der.fill(0);
      }
    });
  }

  async signRelayChallenge(input) {
    return this.#signRelayChallenge(input, signRelayDeviceChallenge);
  }

  async signRelayOwnDeviceChallenge(input) {
    return this.#signRelayChallenge(input, signRelayOwnDeviceChallenge);
  }

  async signRelayOwnDeviceContentChallenge(input) {
    return this.#signRelayChallenge(input, signRelayOwnDeviceContentChallenge);
  }

  async #signRelayChallenge({ socket, expected, challenge, maxChallengeMs, maxClockSkewMs, clock, withCurrent }, signChallenge) {
    // Snapshot the caller's authorization and received wire facts across the
    // protected storage read. The transcript signer checks both snapshots.
    const selected = { ...expected };
    const received = { ...challenge };
    return this.#use(selected.profileId, (_slot, key) => {
      if (key === null) throw failure('FRIENDS_DEVICE_REQUIRED', 'Friends device key is missing');
      const signCurrent = () => signChallenge({
        socket, expected: selected, challenge: received, deviceKey: key, maxChallengeMs, maxClockSkewMs, clock,
      });
      return withCurrent ? withCurrent(signCurrent) : signCurrent();
    });
  }

  // Initial enrollment signs only the existing v2 genesis transcript and
  // only under an approval for this exact protected device key.
  async signInitialRoster({ profileId, approval: input, expiresAtMs, clock, requireCurrent }) {
    const { writerDevice, writerKey, afterRevision, afterDigest, formerAuthority, validUntilMs, signature } = input ?? {};
    if (afterRevision !== 0 || afterDigest !== null || formerAuthority !== null ||
        !Number.isSafeInteger(validUntilMs) || !Number.isSafeInteger(expiresAtMs) || expiresAtMs > validUntilMs ||
        typeof signature !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(signature) ||
        typeof clock !== 'function' || typeof requireCurrent !== 'function') return null;
    const approval = Object.freeze({ writerDevice, writerKey, afterRevision, afterDigest, formerAuthority, validUntilMs, signature });
    return this.#use(profileId, async (_slot, key) => {
      if (key === null || requireCurrent() !== true) return null;
      const device = publicIdentity(profileId, key);
      if (device.deviceId !== writerDevice || device.deviceKey !== writerKey) return null;
      const root = await this.#friendsIdentity.get();
      const at = clock();
      if (root?.profileId !== profileId || !Number.isSafeInteger(at) || at <= 0 || at >= expiresAtMs ||
          requireCurrent() !== true) return null;
      const frame = friendsRosterWriterFrame(root.profileKey, approval);
      const rootKey = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: root.profileKey }, format: 'jwk' });
      const bytes = Buffer.from(signature, 'base64url');
      if (bytes.toString('base64url') !== signature || !verify(null, frame, rootKey, bytes)) return null;
      if (await rosterWriterFenced(this.#credentials, profileId, root.profileKey, approval)) return null;
      const now = clock();
      if (!Number.isSafeInteger(now) || now < at || now >= expiresAtMs || requireCurrent() !== true) return null;
      const authorityId = rosterWriterAuthorityId(root.profileKey, approval);
      const record = { revision: 1, predecessor: null, expiresAtMs, devices: [{ deviceId: writerDevice, deviceKey: writerKey }] };
      record.signature = sign(null, friendsRosterRecordFrame(root.profileKey, authorityId, record), key).toString('base64url');
      return { version: 2, root: root.profileKey, approval, record };
    });
  }

  // Only the installed, currently authorized roster writer may open this
  // opt-in public exchange. The coordinator keeps the invite off ambient IPC.
  async issueDeviceLinkInvitation({ profileId, rosters, requireCurrent, clock = Date.now }) {
    if (typeof requireCurrent !== 'function' || typeof clock !== 'function' || requireCurrent() !== true) return null;
    return this.#use(profileId, async (_slot, key) => {
      if (!key || requireCurrent() !== true) return null;
      const root = await this.#friendsIdentity.get();
      if (root?.profileId !== profileId) return null;
      const scope = { localProfileId: profileId, pinnedRoot: root.profileKey };
      const stored = await rosters.readStoredProof({ ...scope, nowMs: clock() });
      const device = publicIdentity(profileId, key);
      if (!stored || stored.approval.writerDevice !== device.deviceId || stored.approval.writerKey !== device.deviceKey ||
          requireCurrent() !== true) return null;
      if (await rosterWriterFenced(this.#credentials, profileId, root.profileKey, stored.approval)) return null;
      const issuedAtMs = clock();
      const prepared = prepareFriendsDeviceLinkInvitation({ headProof: stored, nonce: randomBytes(32).toString('hex'), issuedAtMs,
        expiresAtMs: Math.min(stored.record.expiresAtMs, issuedAtMs + friendsDeviceLinkLifetimeMs) });
      if (!prepared) return null;
      return rosters.useCurrentDevice({ ...scope, proof: stored, deviceId: device.deviceId, nowMs: issuedAtMs }, current => {
        const now = clock();
        if (requireCurrent() !== true || current.rosterHead !== prepared.writer.rosterHead || !Number.isSafeInteger(now) ||
            now < issuedAtMs || now >= prepared.invitation.expiresAtMs) return null;
        return Object.freeze({ ...prepared.invitation, signature: sign(null, prepared.frame, key).toString('base64url') });
      });
    });
  }

  // requireCurrent must represent this exact fingerprint's trusted local
  // confirmation, including during the atomic checkpoint write.
  async confirmDeviceLink({ profileId, invitation, response, confirmedFingerprint, rosters,
    lifecycleArchive, requireCurrent, clock = Date.now }) {
    if (typeof requireCurrent !== 'function' || typeof clock !== 'function') return null;
    const at = clock();
    const pair = readFriendsDeviceLinkPair({ invite: invitation, response, nowMs: at });
    if (!pair || pair.profileId !== profileId || pair.pairingFingerprint !== confirmedFingerprint) return null;
    const live = () => {
      const now = clock();
      return requireCurrent(confirmedFingerprint) === true && Number.isSafeInteger(now) &&
        now >= at && now < pair.invitation.expiresAtMs;
    };
    if (!live()) return null;
    return this.#use(profileId, async (_slot, key) => {
      if (!key || !live()) return null;
      const device = publicIdentity(profileId, key);
      if (device.deviceId !== pair.writer.deviceId || device.deviceKey !== pair.writer.deviceKey) return null;
      const scope = { localProfileId: profileId, pinnedRoot: pair.profileKey };
      if (await rosterWriterFenced(this.#credentials, profileId, pair.profileKey, pair.headProof.approval)) return null;
      const proof = await rosters.readStoredProof({ ...scope, nowMs: clock() });
      if (!proof || !live()) return null;
      let prepared = prepareFriendsDeviceLinkResult({ pair, proof, nowMs: clock() });
      // A lost reply can safely be retried while the exact one-device advance
      // is still current and both confirmations remain within the invite.
      if (!prepared) {
        prepared = await rosters.useCurrentDevice({ ...scope, proof: pair.headProof, deviceId: device.deviceId,
          nowMs: clock() }, current => {
          if (!live() || current.rosterHead !== pair.writer.rosterHead || current.deviceKey !== device.deviceKey) return null;
          const devices = [...pair.headProof.record.devices, { deviceId: pair.deviceId, deviceKey: pair.deviceKey }]
            .sort((left, right) => left.deviceId < right.deviceId ? -1 : Number(left.deviceId !== right.deviceId));
          const proof = signedRosterSuccessor({ proof: pair.headProof, predecessor: pair.writer.rosterHead, devices, key });
          return prepareFriendsDeviceLinkResult({ pair, proof, nowMs: clock() });
        });
        if (!prepared || !live()) return null;
        const saved = await rosters.observeChain({ ...scope, proof: prepared.result.proof, chain: [pair.headProof],
          nowMs: clock(), withCommit: persist => archiveBeforeRosterCommit({ lifecycleArchive,
            profileId, proofs: [pair.headProof, prepared.result.proof], nowMs: clock(),
            requireCurrent: live, persist }) });
        if (saved.decision !== 'accepted' || saved.head.digest !== prepared.verified.rosterHead) return null;
      }
      if (!live()) return null;
      await confirmRosterArchive({ lifecycleArchive, profileId, rosterHead: prepared.verified.rosterHead,
        requireCurrent: live });
      return rosters.useCurrentDevice({ ...scope, proof: prepared.result.proof, deviceId: device.deviceId,
        nowMs: clock() }, current => {
        if (!live() || current.rosterHead !== prepared.verified.rosterHead || current.deviceKey !== device.deviceKey) return null;
        return Object.freeze({ ...prepared.result, signature: sign(null, prepared.frame, key).toString('base64url') });
      });
    });
  }

  // The trusted confirmation binds the exact target and current head. The
  // current writer stays present; changing its authority is a separate action.
  async revokeRosterDevice({ profileId, targetDeviceId, expectedRosterHead, rosters,
    lifecycleArchive, requireCurrent, clock = Date.now }) {
    if (![profileId, targetDeviceId, expectedRosterHead].every(value =>
      typeof value === 'string' && value.length === 64 && /^[a-f0-9]+$/.test(value)) ||
      typeof requireCurrent !== 'function' || typeof clock !== 'function') return null;
    const selection = Object.freeze({ profileId, targetDeviceId, expectedRosterHead });
    const startedAt = clock();
    if (!Number.isSafeInteger(startedAt) || startedAt <= 0) return null;
    const live = (expiresAtMs = Infinity) => {
      const now = clock();
      return Number.isSafeInteger(now) && now >= startedAt && now < expiresAtMs && requireCurrent(selection) === true;
    };
    if (!live()) return null;
    return this.#use(profileId, async (_slot, key) => {
      if (!key || !live()) return null;
      const device = publicIdentity(profileId, key);
      if (device.deviceId === targetDeviceId) return null;
      const root = await this.#friendsIdentity.get();
      if (root?.profileId !== profileId) return null;
      const scope = { localProfileId: profileId, pinnedRoot: root.profileKey };
      const deviceScope = { ...scope, deviceId: device.deviceId };
      const proof = rosterPublicationWire(await rosters.readStoredProof({ ...scope, nowMs: clock() }));
      if (!proof || proof.approval.writerDevice !== device.deviceId || proof.approval.writerKey !== device.deviceKey ||
          !live(proof.record.expiresAtMs)) return null;
      if (await rosterWriterFenced(this.#credentials, profileId, root.profileKey, proof.approval)) return null;
      const writer = readSignedRosterDevice({ ...deviceScope, proof, nowMs: clock() });
      if (!writer || !live(writer.expiresAtMs)) return null;
      let successor = proof;
      let rosterHead = writer.rosterHead;
      if (writer.rosterHead === expectedRosterHead) {
        const devices = withoutRosterDevice(proof, targetDeviceId);
        if (devices.length !== proof.record.devices.length - 1) return null;
        successor = await rosters.useCurrentDevice({ ...deviceScope, proof, nowMs: clock() }, current => {
          if (current.rosterHead !== expectedRosterHead || !live(current.expiresAtMs)) return null;
          return rosterPublicationWire(signedRosterSuccessor({ proof, predecessor: expectedRosterHead, devices, key }));
        });
        if (!successor || !live(writer.expiresAtMs)) return null;
        const saved = await rosters.observeChain({ ...scope, proof: successor, chain: [proof], nowMs: clock(),
          withCommit: persist => archiveBeforeRosterCommit({ lifecycleArchive,
            profileId, proofs: [proof, successor], nowMs: clock(),
            requireCurrent: () => live(writer.expiresAtMs), persist }) });
        if (saved.decision !== 'accepted') return null;
        rosterHead = saved.head.digest;
      } else {
        // Recognize a lost acknowledgement only when the exact removal is
        // still current and its authenticated preceding proof was retained.
        const parent = await rosters.readStoredPredecessor({ ...scope, rosterHead: writer.rosterHead,
          predecessorHead: expectedRosterHead, nowMs: clock() });
        const devices = parent && withoutRosterDevice(parent, targetDeviceId);
        if (!parent || devices.length !== parent.record.devices.length - 1 ||
            JSON.stringify(parent.approval) !== JSON.stringify(proof.approval) ||
            parent.record.expiresAtMs !== proof.record.expiresAtMs ||
            JSON.stringify(devices) !== JSON.stringify(proof.record.devices)) return null;
      }
      await confirmRosterArchive({ lifecycleArchive, profileId, rosterHead,
        requireCurrent: () => live(writer.expiresAtMs) });
      return rosters.useCurrentDevice({ ...deviceScope, proof: successor, nowMs: clock() }, current => {
        if (!live(current.expiresAtMs) || current.rosterHead !== rosterHead) return null;
        return Object.freeze({ rosterHead });
      });
    });
  }

  async issueRosterWriterTransfer({ profileId, targetDeviceId, expectedRosterHead, rosters, requireCurrent, clock = Date.now }, signApproval) {
    if (typeof requireCurrent !== 'function' || typeof clock !== 'function') return null;
    return this.#use(profileId, async (_slot, key) => {
      const root = await this.#friendsIdentity.get();
      if (!key || root?.profileId !== profileId || root.recoveryRequired) return null;
      const proof = await rosters.readStoredProof({ localProfileId: profileId, pinnedRoot: root.profileKey, nowMs: clock() });
      return issueRosterWriterTransfer({ credentials: this.#credentials, profileId, proof, local: publicIdentity(profileId, key), key,
        targetDeviceId, expectedRosterHead, rosters, requireCurrent, clock, signApproval });
    });
  }

  async renewRootOwnedRoster({ profileId, expectedRosterHead, expiresAtMs, writerValidUntilMs,
    rosters, lifecycleArchive, requireCurrent, clock = Date.now }, signApproval) {
    if (typeof requireCurrent !== 'function' || typeof signApproval !== 'function' ||
        typeof lifecycleArchive?.archive !== 'function' || typeof lifecycleArchive.confirm !== 'function' ||
        typeof clock !== 'function' || !Number.isSafeInteger(expiresAtMs) ||
        !Number.isSafeInteger(writerValidUntilMs)) return null;
    return this.#use(profileId, async (_slot, key) => {
      if (!key || requireCurrent() !== true) return null;
      const root = await this.#friendsIdentity.get();
      if (root?.profileId !== profileId || root.recoveryRequired) return null;
      const startedAt = clock();
      if (!Number.isSafeInteger(startedAt) || expiresAtMs <= startedAt ||
          expiresAtMs > startedAt + 30 * 60_000 || writerValidUntilMs < expiresAtMs ||
          writerValidUntilMs > startedAt + 40 * 60_000) return null;
      const scope = { localProfileId: profileId, pinnedRoot: root.profileKey };
      const local = publicIdentity(profileId, key);
      const prior = rosterPublicationWire(await rosters.readStoredProof({ ...scope, nowMs: startedAt }));
      const current = readSignedRosterDevice({ ...scope, proof: prior, deviceId: local.deviceId, nowMs: startedAt });
      if (!current || current.rosterHead !== expectedRosterHead || current.deviceKey !== local.deviceKey ||
          prior.approval.writerDevice !== local.deviceId || prior.approval.writerKey !== local.deviceKey ||
          prior.record.revision === Number.MAX_SAFE_INTEGER || expiresAtMs <= prior.record.expiresAtMs ||
          await rosterWriterFenced(this.#credentials, profileId, root.profileKey, prior.approval)) return null;
      const live = () => {
        const now = clock();
        return requireCurrent() === true && Number.isSafeInteger(now) && now >= startedAt &&
          now < prior.record.expiresAtMs && now < expiresAtMs;
      };
      const prepared = await rosters.useCurrentDevice({ ...scope, proof: prior, deviceId: local.deviceId, nowMs: startedAt }, held => {
        if (!live() || held.rosterHead !== expectedRosterHead || held.deviceKey !== local.deviceKey) return null;
        const approval = { writerDevice: local.deviceId, writerKey: local.deviceKey,
          afterRevision: prior.record.revision, afterDigest: expectedRosterHead,
          formerAuthority: rosterWriterAuthorityId(root.profileKey, prior.approval), validUntilMs: writerValidUntilMs };
        approval.signature = signApproval(root.profileKey, approval);
        if (typeof approval.signature !== 'string') return null;
        const record = { revision: prior.record.revision + 1, predecessor: expectedRosterHead,
          expiresAtMs, devices: prior.record.devices.map(device => ({ ...device })) };
        record.signature = sign(null, friendsRosterRecordFrame(root.profileKey,
          rosterWriterAuthorityId(root.profileKey, approval), record), key).toString('base64url');
        const successor = { version: 2, root: root.profileKey, approval, record };
        const verified = readSignedRosterDevice({ ...scope, proof: successor, deviceId: local.deviceId, nowMs: clock() });
        if (!verified || !live() || verified.deviceKey !== local.deviceKey) return null;
        return { successor, verified };
      });
      if (!prepared || !live() ||
          await rosterWriterFenced(this.#credentials, profileId, root.profileKey, prior.approval)) return null;
      const { successor, verified } = prepared;
      const saved = await rosters.observeChain({ ...scope, proof: successor, chain: [prior], nowMs: clock(),
        retainedDevice: local, withCommit: async persist =>
          !await rosterWriterFenced(this.#credentials, profileId, root.profileKey, prior.approval) && live()
            ? archiveBeforeRosterCommit({ lifecycleArchive, profileId, proofs: [prior, successor],
              nowMs: clock(), requireCurrent: live, persist }) : false });
      if (saved.decision !== 'accepted' || saved.head.digest !== verified.rosterHead || !live()) return null;
      const confirmed = await confirmRosterArchive({ lifecycleArchive, profileId,
        rosterHead: verified.rosterHead, requireCurrent: live });
      return confirmed && live() ? { status: 'renewed', rosterHead: verified.rosterHead, proof: successor } : null;
    });
  }

  async acceptRosterWriterTransfer({ profileId, handoff, confirmedFingerprint, rosters,
    lifecycleArchive, requireCurrent, clock = Date.now }) {
    return this.#use(profileId, (_slot, key) => key ? acceptRosterWriterTransfer({ credentials: this.#credentials,
      profileId, handoff, confirmedFingerprint, local: publicIdentity(profileId, key), key, rosters,
      lifecycleArchive, requireCurrent, clock }) : null);
  }

  async signRosterPublication({ socket, expected, grantId, roster, rosters, clock = Date.now, signal }) {
    signal?.throwIfAborted();
    const selected = { ...expected };
    const proof = rosterPublicationWire(roster);
    const { profileId, deviceId, rosterHead } = selected;
    if (!proof || proof.approval.writerDevice !== deviceId) return null;
    return this.#use(profileId, async (_slot, key) => {
      const root = await this.#friendsIdentity.get();
      if (!key || root?.profileKey !== proof.root || root.profileId !== profileId) return null;
      const device = publicIdentity(profileId, key);
      if (device.deviceId !== deviceId || device.deviceKey !== proof.approval.writerKey) return null;
      if (await rosterWriterFenced(this.#credentials, profileId, proof.root, proof.approval)) return null;
      const checkedAt = clock();
      return rosters.useCurrentDevice({ localProfileId: profileId, pinnedRoot: root.profileKey, proof,
        deviceId, nowMs: checkedAt }, current => {
        signal?.throwIfAborted();
        const at = clock();
        if (current.rosterHead !== rosterHead || current.deviceKey !== device.deviceKey ||
            !Number.isSafeInteger(at) || at < checkedAt || at >= current.expiresAtMs) return null;
        return signRelayRosterPublication({ ...selected, socket, grantId, deviceKey: key });
      });
    });
  }

  async signOwnRosterRead({ socket, expected, proof, rosters, requireCurrent, clock = Date.now, signal }) {
    const selected = Object.freeze({ ...expected });
    const anchor = rosterPublicationWire(proof);
    if (!anchor || anchor.record.revision !== selected.knownRevision || typeof requireCurrent !== 'function') return null;
    const live = () => !signal?.aborted && requireCurrent() === true;
    if (!live()) return null;
    return this.#use(selected.profileId, async (_slot, key) => {
      const root = await this.#friendsIdentity.get();
      if (!key || root?.profileId !== selected.profileId || root.profileKey !== anchor.root || !live()) return null;
      const local = publicIdentity(selected.profileId, key);
      if (local.deviceId !== selected.deviceId) return null;
      const checkedAt = clock();
      return rosters.useCurrentDevice({ localProfileId: selected.profileId, pinnedRoot: root.profileKey,
        proof: anchor, deviceId: selected.deviceId, nowMs: checkedAt, allowExpired: true }, current => {
        const at = clock();
        if (current.rosterHead !== selected.knownHead || current.deviceKey !== local.deviceKey ||
            !live() || !Number.isSafeInteger(at) || at < checkedAt) return null;
        return signRelayOwnRosterRead({ socket, expected: selected, deviceKey: key });
      });
    });
  }

  async signRelayInvitation({ socket, expected, proof, rosters, requireCurrent, clock = Date.now, signal }) {
    const selected = Object.freeze({ ...expected });
    const anchor = rosterPublicationWire(proof);
    if (!anchor || typeof requireCurrent !== 'function') return null;
    const live = () => !signal?.aborted && requireCurrent() === true;
    if (!live()) return null;
    return this.#use(selected.profileId, async (_slot, key) => {
      const root = await this.#friendsIdentity.get();
      if (!key || root?.profileId !== selected.profileId || root.profileKey !== anchor.root || !live()) return null;
      const local = publicIdentity(selected.profileId, key);
      if (local.deviceId !== selected.deviceId) return null;
      const checkedAt = clock();
      return rosters.useCurrentDevice({ localProfileId: selected.profileId, pinnedRoot: root.profileKey,
        proof: anchor, deviceId: local.deviceId, nowMs: checkedAt }, current => {
        const now = clock();
        if (!live() || now < checkedAt || now >= selected.validUntilMs || now >= current.expiresAtMs ||
            current.rosterHead !== selected.rosterHead || current.deviceKey !== local.deviceKey) return null;
        return signRelayInvitationRedemption({ socket, expected: selected, deviceKey: key });
      });
    });
  }

  async signCommunityRelayEnrollment({ expected, intent, maxIntentMs, maxGrantMs, rosters, requireCurrent,
    clock = Date.now, signal }) {
    signal?.throwIfAborted();
    if (typeof requireCurrent !== 'function' || requireCurrent() !== true) return null;
    const at = clock();
    const prepared = prepareCommunityRelayEnrollment({ expected, intent, nowMs: at, maxIntentMs, maxGrantMs });
    if (!prepared) return null;
    const { friendsProfileId: profileId, friendsDeviceId: deviceId, friendsRosterHead, expiresAt } = prepared.intent;
    return this.#use(profileId, async (_slot, key) => {
      const root = await this.#friendsIdentity.get();
      if (!key || root?.profileId !== profileId) return null;
      const device = publicIdentity(profileId, key);
      if (device.deviceId !== deviceId) return null;
      const scope = { localProfileId: profileId, pinnedRoot: root.profileKey, deviceId };
      const signed = await rosters.readStoredProof({ ...scope, nowMs: at });
      if (!signed) return null;
      return rosters.useCurrentDevice({ ...scope, proof: signed, nowMs: at }, current => {
        signal?.throwIfAborted();
        const now = clock();
        if (!Number.isSafeInteger(now) || now < at || now >= expiresAt || now >= current.expiresAtMs ||
            friendsRosterHead !== current.rosterHead || current.deviceKey !== device.deviceKey ||
            requireCurrent() !== true) return null;
        return sign(null, prepared.frame, key).toString('base64url');
      });
    });
  }

  async signSharedCommunityConsent({ action, rosters, requireCurrent, clock = Date.now, signal }) {
    signal?.throwIfAborted();
    const frame = sharedCommunityConsentFrame(action);
    if (!frame || typeof rosters?.readStoredProof !== 'function' ||
        typeof rosters?.useCurrentDevice !== 'function' ||
        typeof requireCurrent !== 'function' || requireCurrent() !== true) return null;
    const at = clock();
    if (!Number.isSafeInteger(at) || at < action.issuedAtMs || at >= action.expiresAtMs) return null;
    return this.#use(action.ownerFriendsProfileId, async (_slot, key) => {
      const root = await this.#friendsIdentity.get();
      if (!key || root?.profileId !== action.ownerFriendsProfileId) return null;
      const local = publicIdentity(action.ownerFriendsProfileId, key);
      if (local.deviceId !== action.friendsDeviceId) return null;
      const scope = { localProfileId: action.ownerFriendsProfileId, pinnedRoot: root.profileKey,
        deviceId: action.friendsDeviceId };
      const proof = await rosters.readStoredProof({ ...scope, nowMs: at });
      if (!proof) return null;
      return rosters.useCurrentDevice({ ...scope, proof, nowMs: at }, current => {
        signal?.throwIfAborted();
        const now = clock();
        if (!Number.isSafeInteger(now) || now < at || now >= action.expiresAtMs ||
            now >= current.expiresAtMs || current.rosterHead !== action.friendsRosterHead ||
            current.deviceKey !== local.deviceKey || requireCurrent() !== true) return null;
        return sign(null, frame, key).toString('base64url');
      });
    });
  }

  signSignalPreKeyPublication(fields, withCurrent) {
    const snapshot = Object.freeze({ ...fields });
    if (typeof withCurrent !== 'function') throw new Error('Friends prekey publication requires current authority');
    return this.#use(snapshot.profileId, (_slot, key) => {
      if (!key || publicIdentity(snapshot.profileId, key).deviceId !== snapshot.deviceId) return null;
      return withCurrent(current => current() ? signFriendsSignalPreKeyProof({ ...snapshot, devicePrivateKey: key }) : null);
    });
  }

  async signTemporaryOwnDeviceConsent({ offer, expected, withCurrent, clock = Date.now, signal }) {
    signal?.throwIfAborted();
    if (typeof withCurrent !== 'function') return null;
    const scope = Object.freeze({ ...expected });
    const startedAt = clock();
    const checked = readTemporaryOwnDeviceConsentOffer(offer, { expected: scope, nowMs: startedAt });
    if (!checked) return null;
    const frame = temporaryOwnDeviceConsentConfirmFrame(checked.digest, scope.deviceId);
    return this.#use(scope.profileId, (_slot, key) => {
      signal?.throwIfAborted();
      if (!key || publicIdentity(scope.profileId, key).deviceId !== scope.deviceId) return null;
      return withCurrent(requireCurrent => {
        signal?.throwIfAborted();
        const now = clock();
        if (!Number.isSafeInteger(now) || now < startedAt || now >= checked.challengeExpiresAtMs ||
            typeof requireCurrent !== 'function' || requireCurrent() !== true) return null;
        return sign(null, frame, key).toString('base64url');
      });
    });
  }

  // Acquire the device credential before entering the protected DM writer. The
  // callback only signs an already constructed receipt frame; it performs no
  // credential, roster, or network I/O inside that writer. The caller supplies
  // the synchronous current-authority fence held by its own receive path.
  async usePreacceptReceiptSigner({ profileId, deviceId, requireCurrent, work, signal }) {
    signal?.throwIfAborted();
    if (typeof requireCurrent !== 'function' || typeof work !== 'function') return null;
    return this.#use(profileId, async (_slot, key) => {
      signal?.throwIfAborted();
      if (!key || publicIdentity(profileId, key).deviceId !== deviceId || requireCurrent() !== true) return null;
      let active = true;
      const signReceipt = frame => {
        signal?.throwIfAborted();
        if (!active || requireCurrent() !== true || !(frame instanceof Uint8Array) || frame.byteLength === 0 ||
            frame.byteLength > 4096) throw new Error('Preaccept receipt signer is unavailable');
        return sign(null, frame, key).toString('base64url');
      };
      try {
        return await work(Object.freeze({ localDeviceKey: publicIdentity(profileId, key).deviceKey,
          signReceipt }));
      } finally { active = false; }
    });
  }

  async useFirstContactRequestSigner({ profileId, deviceId, requireCurrent, work, signal }) {
    if (typeof work !== 'function') return null;
    return this.usePreacceptReceiptSigner({ profileId, deviceId, requireCurrent, signal,
      work: ({ localDeviceKey, signReceipt }) => work({ localDeviceKey,
        signDeviceFrame: signReceipt }) });
  }

  async signPermanentOwnDeviceConfirmation({ terms, expected, reviewedDigest, withCurrent, clock = Date.now, signal }) {
    signal?.throwIfAborted();
    if (typeof withCurrent !== 'function') return null;
    const startedAt = clock();
    const prepared = preparePermanentOwnDeviceConfirmation(terms, { expected, reviewedDigest, nowMs: startedAt });
    if (!prepared) return null;
    const { profileId } = prepared.terms;
    const { deviceId } = expected;
    return this.#use(profileId, (_slot, key) => {
      signal?.throwIfAborted();
      if (!key || publicIdentity(profileId, key).deviceId !== deviceId) return null;
      return withCurrent(requireCurrent => {
        signal?.throwIfAborted();
        const now = clock();
        if (!Number.isSafeInteger(now) || now < startedAt || now >= prepared.terms.confirmUntilMs ||
            typeof requireCurrent !== 'function' || requireCurrent() !== true) return null;
        const signature = sign(null, prepared.frame, key).toString('base64url');
        return Object.freeze({ deviceId, digest: prepared.digest, signature });
      });
    });
  }

  // Content approval is a separate user decision. It never signs the Relay's
  // shared-unpin permission, and it includes the exact peer and episode in a
  // frame that is retained only by the two own devices.
  async signPersistentOwnDeviceContentVote({ terms, localDeviceId, reviewedDigest, withCurrent,
    clock = Date.now, signal }) {
    signal?.throwIfAborted();
    const approvalDigest = persistentOwnDeviceContentConsentDigest(terms);
    const startedAt = clock();
    if (!approvalDigest || approvalDigest !== reviewedDigest ||
        !terms.deviceIds.includes(localDeviceId) || typeof withCurrent !== 'function' ||
        !Number.isSafeInteger(startedAt) || startedAt <= 0 || startedAt >= terms.expiresAtMs) return null;
    const frame = persistentOwnDeviceContentVoteFrame(approvalDigest, localDeviceId);
    return this.#use(terms.profileId, (_slot, key) => {
      signal?.throwIfAborted();
      if (!key || publicIdentity(terms.profileId, key).deviceId !== localDeviceId) return null;
      return withCurrent(requireCurrent => {
        signal?.throwIfAborted();
        const now = clock();
        if (!Number.isSafeInteger(now) || now < startedAt || now >= terms.expiresAtMs ||
            typeof requireCurrent !== 'function' || requireCurrent() !== true) return null;
        return Object.freeze({ deviceId: localDeviceId, signature: sign(null, frame, key).toString('base64url') });
      });
    });
  }

  async signTemporarySiblingReactivation({ offer, expected, reviewedDigest, withCurrent, clock = Date.now, signal }) {
    signal?.throwIfAborted();
    if (typeof withCurrent !== 'function') return null;
    const startedAt = clock();
    const checked = readTemporarySiblingReactivationOffer(offer, expected, startedAt);
    if (!checked || checked.digest !== reviewedDigest) return null;
    const { localProfileId: profileId, localDeviceId: deviceId, temporaryRoom: room, digest: predecessor } = expected;
    if (profileId === checked.peerProfileId || deviceId === checked.peerDeviceId) return null;
    const frame = temporarySiblingReactivationVoteFrame({ room, predecessor, digest: checked.digest, profileId, deviceId });
    if (!frame) return null;
    return this.#use(profileId, (_slot, key) => {
      signal?.throwIfAborted();
      if (!key || publicIdentity(profileId, key).deviceId !== deviceId) return null;
      return withCurrent(requireCurrent => {
        signal?.throwIfAborted();
        const now = clock();
        if (!Number.isSafeInteger(now) || now < startedAt || now >= checked.challengeExpiresAtMs ||
            typeof requireCurrent !== 'function' || requireCurrent() !== true) return null;
        return sign(null, frame, key).toString('base64url');
      });
    });
  }

  issueSignalIdentityProof(input) {
    return this.#issueSignalProof(input, signFriendsSignalIdentityProof);
  }

  issueReadReceiptCapability(input, authority) {
    return this.#issueDeviceCapability(input, authority, signFriendsReadReceiptCapability);
  }

  issueFileGalleryCapability(input, authority) {
    return this.#issueDeviceCapability(input, authority, signFriendsFileGalleryCapability);
  }

  issueFilePreviewCapability(input, authority) {
    const { consentDigest, routeRevision, supported } = authority;
    return this.#issueDeviceCapability(input, authority, fields =>
      signFriendsFilePreviewCapability({ ...fields, consentDigest, routeRevision, supported }));
  }

  issueStandbyCapability(feature, input, authority) {
    if (!isFriendsStandbyCapability(feature)) throw new Error('Invalid Friends standby capability feature');
    return this.#issueDeviceCapability(input, authority, fields => signFriendsStandbyCapability(feature, fields));
  }

  #issueDeviceCapability(input, { relayId, generationId, rosterHead, authorityExpiresAtMs, requireCurrent }, build) {
    if (![relayId, generationId, rosterHead].every(value => typeof value === 'string' && /^[a-f0-9]{64}(?![\s\S])/.test(value)) ||
        !Number.isSafeInteger(authorityExpiresAtMs) || authorityExpiresAtMs <= 0 || typeof requireCurrent !== 'function') {
      throw new Error('Invalid Friends device capability authority');
    }
    if (requireCurrent() !== true) return null;
    return this.#issueSignalProof(input, (fields, issuedAtMs, rosterExpiresAtMs) => {
      const expiresAtMs = Math.min(authorityExpiresAtMs, rosterExpiresAtMs, issuedAtMs + maxFriendsReadReceiptCapabilityLifetimeMs);
      if (fields.rosterHead !== rosterHead || expiresAtMs <= issuedAtMs || requireCurrent() !== true) return null;
      return build({ ...fields, relayId, generationId, issuedAtMs, expiresAtMs });
    });
  }

  async #issueSignalProof({ profileId, deviceId, rosterProof, rosters, storage, api, clock = Date.now, signal }, build) {
    signal?.throwIfAborted();
    return this.#use(profileId, async (_slot, key) => {
      signal?.throwIfAborted();
      const identity = key && publicIdentity(profileId, key);
      if (identity?.deviceId !== deviceId || !identity) {
        throw failure('FRIENDS_DEVICE_REQUIRED', 'Matching Friends device key is missing');
      }
      const current = await this.#friendsIdentity.get();
      if (current?.profileId !== profileId) throw profileMismatch();
      const input = { localProfileId: profileId, pinnedRoot: current.profileKey, proof: rosterProof, deviceId };
      const now = clock();
      const active = await rosters.readCurrentDevice({ ...input, nowMs: now });
      signal?.throwIfAborted();
      if (!active || active.deviceKey !== identity.deviceKey) {
        throw failure('FRIENDS_DEVICE_ROSTER_REQUIRED', 'Current Friends device roster is required');
      }
      const signalPublicKey = await storage.transaction(tx => {
        signal?.throwIfAborted();
        return readDMLocalSignalPublicKey(api, tx, { profileId, deviceId });
      });
      signal?.throwIfAborted();
      const confirmedAt = clock();
      const confirmed = await rosters.readCurrentDevice({ ...input, nowMs: confirmedAt });
      await this.#requireCurrentProfile(profileId);
      const issuedAt = clock();
      signal?.throwIfAborted();
      if (!confirmed || confirmed.rosterHead !== active.rosterHead || confirmed.deviceKey !== active.deviceKey ||
          !Number.isSafeInteger(confirmedAt) || confirmedAt < now || !Number.isSafeInteger(issuedAt) ||
          issuedAt < confirmedAt || issuedAt >= confirmed.expiresAtMs) {
        throw failure('FRIENDS_DEVICE_ROSTER_REQUIRED', 'Current Friends device roster is required');
      }
      return build({
        profileId, deviceId, rosterHead: confirmed.rosterHead, signalPublicKey, devicePrivateKey: key,
      }, issuedAt, confirmed.expiresAtMs);
    });
  }

  async #requireCurrentProfile(profileId) {
    const current = this.#friendsIdentity.readLocalDeviceIdentity
      ? await this.#friendsIdentity.readLocalDeviceIdentity() : await this.#friendsIdentity.get();
    if (current?.profileId !== profileId) throw profileMismatch();
    return current.deviceId === undefined ? null : current;
  }

  async #use(profileId, action) {
    if (typeof profileId !== 'string' || profileId.length !== 64 || /[^0-9a-f]/.test(profileId)) throw profileMismatch();
    const slot = friendsDeviceCredentialSlot(profileId);
    const previous = this.#running.get(slot) ?? Promise.resolve();
    const next = previous.catch(() => {}).then(async () => {
      await this.#requireCurrentProfile(profileId);
      const raw = await this.#credentials.load(slot, { required: true });
      const anchor = await this.#requireCurrentProfile(profileId);
      const key = raw === null ? null : storedKey(profileId, raw);
      if (key && anchor) {
        const { deviceId, deviceKey } = publicIdentity(profileId, key);
        if (deviceId !== anchor.deviceId || deviceKey !== anchor.deviceKey) throw failure('FRIENDS_DEVICE_INVALID', 'Linked Friends device key changed');
      }
      return action(slot, key, anchor);
    });
    this.#running.set(slot, next);
    try {
      return await next;
    } finally {
      if (this.#running.get(slot) === next) this.#running.delete(slot);
    }
  }
}

module.exports = { FriendsDeviceIdentity, friendsDeviceCredentialSlot, encodeFriendsDeviceCredential: encode,
  readFriendsDevicePublicIdentity: (profileId, raw) => publicIdentity(profileId, storedKey(profileId, raw)) };
