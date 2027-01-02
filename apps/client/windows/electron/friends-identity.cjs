const { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } = require('node:crypto');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { preparePrivateContactCard, readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { readSignedRosterDevice } = require('./dm-roster-reader.cjs');
const { friendsRosterWriterFrame } = require('../../../../shared/friends-device-roster.mjs');
const { createFriendsIdentityLink, readLinkedFriendsAnchor, readLinkedFriendsRoot } = require('./friends-identity-link.cjs');
const presenceAssignment = require('./presence/friends-presence-assignment.cjs');

const { preparePrivateFriendRequest, preparePrivateFriendResolution } = require('./friends-request-proof.cjs');
const { preparePrivateFriendRequestDeviceV2, preparePrivateFriendRequestV2 } = require('./friends-request-v2.cjs');
const { preparePreacceptWithdrawalDeviceV2, preparePreacceptWithdrawalV2 } =
  require('./friends-preaccept-withdraw-v2.cjs');
const { prepareDeadlineRevision, prepareDeadlineDeviceFrame } =
  require('./friends-preaccept-deadline-prototype.cjs');
const { preparePreacceptDecisionAck, matchesAuthority } = require('./friends-preaccept-decision-ack.cjs');
const { prepareFriendRequestCommitment } = require('./friends-request-commitment.cjs');

const rootCredential = 'pawtalk:friends:root:v1';
const initializingByCredentials = new WeakMap();

function storedRootKey(encoded, canonical = false, context = 'root-key') {
  const invalid = detail => Object.assign(new Error('Invalid stored Friends root'),
    { code: 'FRIENDS_ROOT_INVALID', reason: `${context}-${detail}` });
  if (typeof encoded !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(encoded)) throw invalid('format');

  const der = Buffer.from(encoded, 'base64url');
  const ed25519Header = Buffer.from('302e020100300506032b657004220420', 'hex');
  let canonicalDER;
  try {
    if (der.toString('base64url') !== encoded) throw invalid('encoding');
    let key;
    try { key = createPrivateKey({ format: 'der', type: 'pkcs8', key: der }); }
    catch (error) {
      // Some installed Electron/Windows runs reject an unencrypted Ed25519
      // PKCS#8 envelope with ERR_OSSL_BAD_DECRYPT. Accept the identical seed
      // through Node's supported raw-private import only for the exact
      // 48-byte Ed25519 envelope; all other DER failures stay closed.
      if (der.length !== 48 || !der.subarray(0, ed25519Header.length).equals(ed25519Header)) throw error;
      try { key = createPrivateKey({ key: der.subarray(ed25519Header.length),
        format: 'raw-private', asymmetricKeyType: 'ed25519' }); }
      catch { throw error; }
    }
    if (key.asymmetricKeyType !== 'ed25519') throw invalid('type');
    if (canonical) {
      canonicalDER = key.export({ format: 'der', type: 'pkcs8' });
      if (!canonicalDER.equals(der)) throw invalid('canonical');
    }
    return key;
  } catch (error) {
    if (error?.code === 'FRIENDS_ROOT_INVALID') throw error;
    // Classify only the public ASN.1 shape and the runtime error code.
    const cryptoCode = typeof error?.code === 'string' && /^ERR_[A-Z0-9_]{1,60}$/.test(error.code)
      ? error.code.toLowerCase().replaceAll('_', '-') : 'unknown';
    throw invalid(der.length === 48 && der.subarray(0, ed25519Header.length).equals(ed25519Header)
      ? `der-import-${cryptoCode}` : 'der-shape');
  } finally {
    der.fill(0);
    canonicalDER?.fill(0);
  }
}

function rootPublicIdentity(key) {
  const profileKey = createPublicKey(key).export({ format: 'jwk' }).x;
  const profileId = friendsProfileIdForRoot(profileKey);
  return Object.freeze({ profileId, profileKey });
}

function encodeRootCredential(encoded, genesis) {
  return JSON.stringify({ version: 2, privateKey: encoded, genesis });
}

function encodeRecoveredCredential(encoded) {
  return JSON.stringify({ version: 4, privateKey: encoded });
}

function encodeReauthorizedRoot(encoded, device, rosterHead, pairingFingerprint) {
  return JSON.stringify({ version: 5, privateKey: encoded, deviceId: device.deviceId, deviceKey: device.deviceKey,
    rosterHead, pairingFingerprint });
}

function recoveryCode(key) {
  const der = key.export({ format: 'der', type: 'pkcs8' });
  try {
    const { profileId } = rootPublicIdentity(key);
    return `pawtalk-recovery-v1.${der.toString('base64url')}.${profileId.slice(0, 16)}`;
  } finally {
    der.fill(0);
  }
}

function readRecoveryCode(input) {
  if (typeof input !== 'string' || input.length > 128) return null;
  const code = input.trim();
  const fields = /^pawtalk-recovery-v1\.([A-Za-z0-9_-]{64})\.[a-f0-9]{16}$/.exec(code);
  if (!fields) return null;
  try {
    const key = storedRootKey(fields[1]);
    if (recoveryCode(key) !== code) return null;
    return { privateKey: fields[1], identity: rootPublicIdentity(key) };
  } catch {
    return null;
  }
}

function publicRootCredential({ linked, privateKey, recovered }) {
  if (linked) return linked.identity;
  const identity = rootPublicIdentity(privateKey);
  return recovered ? Object.freeze({ ...identity, recoveryRequired: true }) : identity;
}

function readRootCredential(saved) {
  if (typeof saved !== 'string' || !saved.startsWith('{')) return { privateKey: storedRootKey(saved, false, 'legacy-key'), legacy: true };
  const invalid = reason => Object.assign(new Error('Invalid stored Friends root'), { code: 'FRIENDS_ROOT_INVALID', reason });
  if (Buffer.byteLength(saved) > 4096) throw invalid('size');
  let parsed;
  try { parsed = JSON.parse(saved); } catch { throw invalid('json'); }
  if (parsed?.version === 3) {
    const linked = readLinkedFriendsRoot(saved, parsed);
    if (!linked) throw invalid('linked-v3');
    return { linked };
  }
  if (parsed?.version === 4) {
    if (encodeRecoveredCredential(parsed.privateKey) !== saved) throw invalid('recovered-v4');
    const privateKey = storedRootKey(parsed.privateKey, true, 'recovered-key');
    return { privateKey, encoded: parsed.privateKey, recovered: true, recoveryIdentity: rootPublicIdentity(privateKey), legacy: true };
  }
  if (parsed?.version === 5) {
    const privateKey = storedRootKey(parsed.privateKey, true, 'linked-key');
    const { profileKey } = rootPublicIdentity(privateKey);
    const linked = readLinkedFriendsAnchor({ ...parsed, profileKey });
    if (!linked || encodeReauthorizedRoot(parsed.privateKey, linked.device, linked.rosterHead, linked.pairingFingerprint) !== saved) {
      throw invalid('linked-v5');
    }
    return { linked, privateKey, encoded: parsed.privateKey, reauthorized: true };
  }
  if (parsed?.version !== 2 || encodeRootCredential(parsed.privateKey, parsed.genesis) !== saved ||
      (parsed.genesis !== null && (!parsed.genesis || parsed.genesis.record?.revision !== 1))) throw invalid('root-v2-shape');
  const privateKey = storedRootKey(parsed.privateKey, false, 'root-v2-key');
  if (parsed.genesis) {
    const { profileKey } = rootPublicIdentity(privateKey);
    const { root, approval, record } = parsed.genesis;
    if (parsed.genesis.version !== 2 || root !== profileKey || record.devices?.length !== 1) throw invalid('genesis-shape');
    if (!readSignedRosterDevice({ pinnedRoot: profileKey,
      proof: parsed.genesis, deviceId: approval?.writerDevice, nowMs: 1 })) throw invalid('genesis-proof');
  }
  return { privateKey, encoded: parsed.privateKey, genesis: parsed.genesis, legacy: false };
}

// Instantiate once per Client main process. Only explicit onboarding calls
// create a root; reads never import or infer trust from Community credentials.
class FriendsIdentity {
  #credentials;
  #creating;
  #link;

  constructor(credentials) {
    this.#credentials = credentials;
    this.#link = createFriendsIdentityLink({ credentials, rootCredential, readRootCredential, encodeReauthorizedRoot });
  }

  async get() {
    if (this.#creating) return this.#creating;
    const saved = await this.#credentials.load(rootCredential, { required: true });
    if (saved === null) return null;
    return publicRootCredential(readRootCredential(saved));
  }

  async getMessagingIdentity() {
    const identity = await this.get();
    return identity?.recoveryRequired ? null : identity;
  }

  // Device keys already stored for a linked profile must match its original
  // local enrollment. Losing that key is recovery, never silent replacement.
  async readLocalDeviceIdentity() {
    if (this.#creating) await this.#creating;
    const saved = await this.#credentials.load(rootCredential, { required: true });
    if (saved === null) return null;
    const { linked, privateKey, recovered } = readRootCredential(saved);
    if (recovered) return null;
    return linked ? Object.freeze({ profileId: linked.identity.profileId, ...linked.device }) : rootPublicIdentity(privateKey);
  }

  async readReauthorizedDevice(profileId) {
    const root = await this.#loadBoundRoot(profileId);
    return root.reauthorized ? root.linked.device.deviceId : null;
  }

  async canIssueRosterWriterTransfer(profileId) {
    const root = await this.#loadBoundRoot(profileId);
    return Boolean(root.privateKey && !root.recovered);
  }

  async issueRosterWriterTransfer({ profileId, targetDeviceId, expectedRosterHead, devices, rosters, requireCurrent,
    clock = Date.now }) {
    if (typeof requireCurrent !== 'function' || typeof clock !== 'function') return null;
    if (requireCurrent(Object.freeze({ profileId, targetDeviceId, expectedRosterHead })) !== true) return null;
    const root = await this.#loadBoundRoot(profileId);
    if (!root.privateKey || root.recovered) return null;
    return devices.issueRosterWriterTransfer({ profileId, targetDeviceId, expectedRosterHead, rosters, requireCurrent, clock },
      (profileKey, approval) => profileKey === root.profileKey
        ? sign(null, friendsRosterWriterFrame(profileKey, approval), root.privateKey).toString('base64url') : null);
  }

  // Renewal is a new root-approved writer authority, linked to the exact
  // protected head. A linked or recovered root cannot manufacture it.
  async renewLocalRoster({ profileId, expectedRosterHead, expiresAtMs, writerValidUntilMs,
    devices, rosters, lifecycleArchive, requireCurrent, clock = Date.now }) {
    if (typeof requireCurrent !== 'function' || typeof clock !== 'function' ||
        requireCurrent() !== true) return null;
    const root = await this.#loadBoundRoot(profileId);
    if (!root.privateKey || root.recovered) return null;
    return devices.renewRootOwnedRoster({ profileId, expectedRosterHead, expiresAtMs,
      writerValidUntilMs, rosters, lifecycleArchive, requireCurrent, clock },
    (profileKey, approval) => profileKey === root.profileKey && requireCurrent() === true
      ? sign(null, friendsRosterWriterFrame(profileKey, approval), root.privateKey).toString('base64url') : null);
  }

  async canIssuePresencePublisher(input) {
    try { return await presenceAssignment.canIssuePresencePublisher(await this.#loadBoundRoot(input.profileId), input); }
    catch { return false; }
  }

  async previewPresencePublisherAssignment(input) {
    try { return await presenceAssignment.previewPresencePublisherAssignment(await this.#loadBoundRoot(input.profileId), input); }
    catch { return null; }
  }

  async applyPresencePublisherAssignment(input) {
    try { return await presenceAssignment.applyPresencePublisherAssignment(await this.#loadBoundRoot(input.profileId), input); }
    catch { return { status: 'unavailable' }; }
  }

  async readPresencePublisher(input) {
    try { return await presenceAssignment.readPresencePublisher(await this.#loadBoundRoot(input.profileId), input); }
    catch { return null; }
  }

  prepareDeviceLink(input) { return this.#link.prepare(input); }
  signDeviceLinkResponse(input) { return this.#link.signResponse(input); }
  cancelPreparedDeviceLink(input) { return this.#link.cancel(input); }
  adoptDeviceLink(input) { return this.#link.adopt(input); }

  async exportRecoveryCode({ profileId, requireCurrent }) {
    if (typeof requireCurrent !== 'function' || !requireCurrent()) return null;
    const root = await this.#loadBoundRoot(profileId);
    if (!requireCurrent() || !root.privateKey) return null;
    return recoveryCode(root.privateKey);
  }

  async previewRecovery({ code, requireCurrent }) {
    if (typeof requireCurrent !== 'function' || !requireCurrent()) return null;
    if (await this.#credentials.load(rootCredential, { required: true }) !== null || await this.#link.hasAttempt()) return null;
    return requireCurrent() ? readRecoveryCode(code)?.identity ?? null : null;
  }

  async recoverIdentity({ code, expectedProfileId, requireCurrent }) {
    if (typeof requireCurrent !== 'function' || !requireCurrent()) return null;
    const recovered = readRecoveryCode(code);
    if (!recovered || recovered.identity.profileId !== expectedProfileId) return null;
    return this.#link.run(async () => {
      if (await this.#credentials.load(rootCredential, { required: true }) !== null || await this.#link.hasAttempt() ||
          !requireCurrent()) return null;
      await this.#credentials.save(rootCredential, encodeRecoveredCredential(recovered.privateKey), { requireCurrent });
      return requireCurrent() ? recovered.identity : null;
    });
  }

  // Main-only classification for the explicit first-device setup. This must
  // never attempt to initialize a key or repair a missing checkpoint.
  async readLocalRosterSetup(expectedProfileId) {
    const root = await this.#loadBoundRoot(expectedProfileId);
    if (root.status) return { status: root.status };
    if (root.linked) return { status: 'linked', profileId: root.profileId, profileKey: root.profileKey };
    if (root.recovered) return { status: 'recovery-required', profileId: root.profileId };
    const { profileId, profileKey, legacy, genesis } = root;
    if (legacy) return { status: 'existing-profile', profileId, profileKey };
    return genesis ? { status: 'genesis', profileId, profileKey, genesis } : { status: 'fresh', profileId, profileKey };
  }

  // An enrollment policy explicitly supplies deadlines. Store the exact
  // signed genesis alongside the fresh root before publishing its checkpoint.
  // Older or recovered root-only credentials cannot sign a new genesis here.
  async initializeLocalRoster({ expectedProfileId, devices, rosters, expiresAtMs, writerValidUntilMs,
    requireCurrent, clock = Date.now }) {
    if (typeof requireCurrent !== 'function' || typeof clock !== 'function' || typeof devices?.create !== 'function' ||
        typeof devices?.get !== 'function' || typeof devices?.signInitialRoster !== 'function' ||
        typeof rosters?.readCheckpoint !== 'function' || typeof rosters?.observe !== 'function') {
      throw new TypeError('Invalid Friends roster enrollment context');
    }
    const previous = initializingByCredentials.get(this.#credentials) ?? Promise.resolve();
    const current = previous.catch(() => {}).then(() => this.#initializeRoster({ expectedProfileId, devices, rosters,
      expiresAtMs, writerValidUntilMs, requireCurrent, clock }));
    initializingByCredentials.set(this.#credentials, current);
    try {
      return await current;
    } finally {
      if (initializingByCredentials.get(this.#credentials) === current) initializingByCredentials.delete(this.#credentials);
    }
  }

  async #initializeRoster({ expectedProfileId, devices, rosters, expiresAtMs, writerValidUntilMs, requireCurrent, clock }) {
    const live = () => requireCurrent() === true;
    if (!live()) return { status: 'locked' };
    const root = await this.#loadBoundRoot(expectedProfileId);
    if (!live()) return { status: 'locked' };
    if (root.status) return root;
    if (root.linked || root.recovered) return { status: 'root-authority-required' };
    if (root.legacy) return { status: 'existing-profile' };
    const at = clock();
    if (!Number.isSafeInteger(at) || at <= 0) return { status: 'invalid-roster-window' };
    const scope = { localProfileId: root.profileId, pinnedRoot: root.profileKey };
    const checkpoint = await rosters.readCheckpoint(scope);
    if (!live()) return { status: 'locked' };
    let proof = root.genesis;
    if (!proof) {
      if (checkpoint) return { status: 'existing-roster' };
      if (!Number.isSafeInteger(expiresAtMs) || !Number.isSafeInteger(writerValidUntilMs) ||
          expiresAtMs <= at || writerValidUntilMs < expiresAtMs) return { status: 'invalid-roster-window' };
      const device = await devices.create(root.profileId);
      if (!live()) return { status: 'locked' };
      const approval = { writerDevice: device.deviceId, writerKey: device.deviceKey, afterRevision: 0,
        afterDigest: null, formerAuthority: null, validUntilMs: writerValidUntilMs };
      approval.signature = sign(null, friendsRosterWriterFrame(root.profileKey, approval), root.privateKey).toString('base64url');
      proof = await devices.signInitialRoster({ profileId: root.profileId, approval, expiresAtMs, clock, requireCurrent });
      if (!proof || !live()) return { status: 'locked' };
      if (await rosters.readCheckpoint(scope)) return live() ? { status: 'existing-roster' } : { status: 'locked' };
      const latest = await this.#credentials.load(rootCredential, { required: true });
      if (!live()) return { status: 'locked' };
      if (latest !== encodeRootCredential(root.encoded, null)) return { status: 'identity-mismatch' };
      await this.#credentials.save(rootCredential, encodeRootCredential(root.encoded, proof));
    }
    if (!live()) return { status: 'locked' };
    const device = await devices.get(root.profileId);
    if (!live()) return { status: 'locked' };
    if (device?.deviceId !== proof.approval.writerDevice || device.deviceKey !== proof.approval.writerKey) {
      return { status: 'device-required' };
    }
    if (checkpoint?.head.revision > 1) return { status: 'existing-roster' };
    const nowMs = clock();
    if (!Number.isSafeInteger(nowMs) || nowMs < at || nowMs >= proof.record.expiresAtMs) return { status: 'roster-expired' };
    const observed = await rosters.observe({ ...scope, proof, headProof: proof, nowMs });
    if (!live()) return { status: 'locked' };
    if (!['accepted', 'unchanged'].includes(observed.decision)) return { status: 'roster-unavailable' };
    return { status: 'ready', deviceId: device.deviceId, rosterHead: observed.head.digest };
  }

  async create() {
    if (this.#creating) return this.#creating;
    this.#creating = this.#link.run(() => this.#loadOrCreate());
    try {
      return await this.#creating;
    } finally {
      this.#creating = undefined;
    }
  }

  // This is a trusted main-process method. Only a prepared card transcript may
  // be signed here, and loading a missing root never creates one.
  async issuePrivateContactCard({
    expectedProfileId, selectedRoutes, purpose, expiresAtMs, maxLifetimeMs, clock, readRouteDisclosure,
  }) {
    const routes = readPrivateContactCardRoutes(selectedRoutes);
    if (routes === null) return { status: 'invalid-card-routes' };
    const root = await this.#loadBoundRoot(expectedProfileId);
    if (root.status) return root;
    if (!root.privateKey || root.recovered) return { status: 'root-authority-required' };
    const { privateKey, profileId, profileKey } = root;
    const result = preparePrivateContactCard({
      profileId, profileRoot: profileKey, purpose, routes, expiresAtMs, maxLifetimeMs, clock, readRouteDisclosure,
    });
    if (result.status !== 'prepared-card') return result;
    const signature = sign(null, result.frame, privateKey).toString('base64url');
    return { status: 'issued-card', card: Object.freeze({ ...result.card, signature }) };
  }

  async issuePrivateFriendRequest({ expectedProfileId, recipientProfileId, requestId, issuedAtMs, expiresAtMs }) {
    const root = await this.#loadBoundRoot(expectedProfileId);
    if (root.status) return root;
    if (!root.privateKey || root.recovered) return { status: 'root-authority-required' };
    const prepared = preparePrivateFriendRequest({
      requestId, senderProfileId: root.profileId, senderRoot: root.profileKey, recipientProfileId, issuedAtMs, expiresAtMs,
    });
    if (!prepared) return { status: 'invalid-request' };
    const signature = sign(null, prepared.frame, root.privateKey).toString('base64url');
    return { status: 'issued-request', proof: Object.freeze({ ...prepared.proof, signature }) };
  }

  // Only a caller holding the exact verified recipient device proof may invoke
  // this after roster lookup. The stock pre-directory v1 issuer is unchanged.
  async issuePrivateFriendRequestV2({ expectedProfileId, recipientProfileId,
    recipientDeviceId, recipientDeviceKey, senderDeviceId, senderDeviceKey,
    senderRosterHead, signDeviceFrame, requestId, issuedAtMs, expiresAtMs,
    requireCurrent }) {
    if (typeof requireCurrent !== 'function' || typeof signDeviceFrame !== 'function' ||
        requireCurrent() !== true) return { status: 'roster-required' };
    const root = await this.#loadBoundRoot(expectedProfileId);
    if (root.status) return root;
    if (!root.privateKey || root.recovered || requireCurrent() !== true) return { status: 'root-authority-required' };
    const input = { requestId, senderProfileId: root.profileId,
      senderRoot: root.profileKey, recipientProfileId, recipientDeviceId,
      recipientDeviceKey, senderDeviceId, senderDeviceKey, senderRosterHead,
      issuedAtMs, expiresAtMs };
    const deviceFrame = preparePrivateFriendRequestDeviceV2(input);
    if (!deviceFrame) return { status: 'invalid-request' };
    const deviceSignature = await signDeviceFrame(deviceFrame);
    const signatureBytes = typeof deviceSignature === 'string' ? Buffer.from(deviceSignature, 'base64url') : null;
    if (!signatureBytes || signatureBytes.length !== 64 ||
        signatureBytes.toString('base64url') !== deviceSignature || requireCurrent() !== true) {
      return { status: 'device-authority-required' };
    }
    let deviceVerified = false;
    try {
      const device = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: senderDeviceKey } });
      deviceVerified = verify(null, deviceFrame, device, signatureBytes);
    } catch { /* Invalid device key remains a closed issuance failure. */ }
    if (!deviceVerified) return { status: 'device-authority-required' };
    const prepared = preparePrivateFriendRequestV2({ ...input, deviceSignature });
    if (!prepared || requireCurrent() !== true) return { status: 'invalid-request' };
    const signature = sign(null, prepared.frame, root.privateKey).toString('base64url');
    if (requireCurrent() !== true) return { status: 'roster-required' };
    return { status: 'issued-request', proof: Object.freeze({ ...prepared.proof, signature }) };
  }

  async issueFriendRequestCommitment({ expectedProfileId, request, relayId, generationId,
    recipientDeviceId, expiresAtMs, requireCurrent }) {
    if (typeof requireCurrent !== 'function' || requireCurrent() !== true) return null;
    const root = await this.#loadBoundRoot(expectedProfileId);
    if (!root.privateKey || root.recovered || root.profileKey !== request?.senderRoot ||
        root.profileId !== request?.senderProfileId || requireCurrent() !== true) return null;
    const prepared = prepareFriendRequestCommitment({ request, relayId, generationId,
      recipientDeviceId, expiresAtMs });
    if (!prepared || requireCurrent() !== true) return null;
    return Object.freeze({ ...prepared.proof,
      signature: sign(null, prepared.frame, root.privateKey).toString('base64url') });
  }

  async issuePreacceptDecisionAck({ expectedProfileId, request, intent, issuedAtMs,
    requireCurrent, verifyIntent }) {
    if (typeof requireCurrent !== 'function' || typeof verifyIntent !== 'function' ||
        requireCurrent() !== true) return { status: 'authority-required' };
    const root = await this.#loadBoundRoot(expectedProfileId);
    if (root.status) return root;
    if (!root.privateKey || root.recovered || request?.senderProfileId !== root.profileId ||
        request?.senderRoot !== root.profileKey || requireCurrent() !== true) {
      return { status: 'root-authority-required' };
    }
    const prepared = preparePreacceptDecisionAck({ request, intent, issuedAtMs });
    if (!prepared || requireCurrent() !== true) return { status: 'invalid-decision-ack' };
    if (!matchesAuthority(await verifyIntent({ request, intent, proof: prepared.proof }),
        prepared.proof) || requireCurrent() !== true) return { status: 'decision-head-unverified' };
    const signature = sign(null, prepared.frame, root.privateKey).toString('base64url');
    if (requireCurrent() !== true) return { status: 'authority-required' };
    return { status: 'issued-decision-ack', proof: Object.freeze({ ...prepared.proof, signature }) };
  }

  async issueRelayRouteProposal({ expectedProfileId, claim, requireCurrent }) {
    if (typeof requireCurrent !== 'function' || requireCurrent() !== true || claim?.address?.senderProfileId !== expectedProfileId) return null;
    const root = await this.#loadBoundRoot(expectedProfileId);
    if (!root.privateKey || root.recovered || requireCurrent() !== true) return null;
    const { prepareRelayRouteProposal } = require('./dm-relay-route-proposal.cjs');
    const prepared = prepareRelayRouteProposal({ ...claim, root: root.profileKey });
    if (!prepared) return null;
    return Object.freeze({ ...prepared.proof, signature: sign(null, prepared.frame, root.privateKey).toString('base64url') });
  }

  async issueTemporaryRouteRendezvous({ expectedProfileId, claim, requireCurrent }) {
    if (typeof requireCurrent !== 'function' || requireCurrent() !== true ||
        claim?.address?.senderProfileId !== expectedProfileId) return null;
    const root = await this.#loadBoundRoot(expectedProfileId);
    if (!root.privateKey || root.recovered || requireCurrent() !== true) return null;
    const { prepareTemporaryRouteRendezvous } = require('./friends-temporary-route-rendezvous.cjs');
    const prepared = prepareTemporaryRouteRendezvous({ ...claim, root: root.profileKey });
    if (!prepared) return null;
    return Object.freeze({ ...prepared.proof,
      signature: sign(null, prepared.frame, root.privateKey).toString('base64url') });
  }

  async issuePrivateFriendResolution({ expectedProfileId, request, kind, issuedAtMs }) {
    const root = await this.#loadBoundRoot(expectedProfileId);
    if (root.status) return root;
    if (!root.privateKey || root.recovered) return { status: 'root-authority-required' };
    const prepared = preparePrivateFriendResolution({
      request, kind, actorProfileId: root.profileId, actorRoot: root.profileKey, issuedAtMs,
    });
    if (!prepared) return { status: 'invalid-resolution' };
    const signature = sign(null, prepared.frame, root.privateKey).toString('base64url');
    return { status: 'issued-resolution', proof: Object.freeze({ ...prepared.proof, signature }) };
  }

  async issuePreacceptWithdrawalV2({ expectedProfileId, request, issuedAtMs,
    signDeviceFrame, requireCurrent }) {
    if (typeof signDeviceFrame !== 'function' || typeof requireCurrent !== 'function' ||
        requireCurrent() !== true) return { status: 'device-authority-required' };
    const root = await this.#loadBoundRoot(expectedProfileId);
    if (root.status) return root;
    if (!root.privateKey || root.recovered || root.profileId !== request?.senderProfileId ||
        root.profileKey !== request.senderRoot || requireCurrent() !== true) {
      return { status: 'root-authority-required' };
    }
    const deviceFrame = preparePreacceptWithdrawalDeviceV2({ request, issuedAtMs });
    if (!deviceFrame) return { status: 'invalid-withdrawal' };
    const deviceSignature = await signDeviceFrame(deviceFrame);
    const prepared = preparePreacceptWithdrawalV2({ request, issuedAtMs, deviceSignature });
    if (!prepared || requireCurrent() !== true) return { status: 'device-authority-required' };
    let deviceVerified = false;
    try {
      const bytes = Buffer.from(deviceSignature, 'base64url');
      const key = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519',
        x: request.senderDeviceKey } });
      deviceVerified = bytes.length === 64 && bytes.toString('base64url') === deviceSignature &&
        verify(null, deviceFrame, key, bytes);
    } catch { /* A mismatched device credential cannot authorize root issuance. */ }
    if (!deviceVerified) return { status: 'device-authority-required' };
    const proof = { ...prepared.proof,
      signature: sign(null, prepared.frame, root.privateKey).toString('base64url') };
    return { status: 'issued-withdrawal', proof: Object.freeze(proof) };
  }

  async issuePreacceptDeadlineRevision({ expectedProfileId, expectedDeviceId, request,
    issuedAtMs, revision, expiresAtMs, signDeviceFrame, requireCurrent }) {
    if (typeof signDeviceFrame !== 'function' || typeof requireCurrent !== 'function' ||
        requireCurrent() !== true ||
        request?.version !== 2 || request.decisionFloor !== 'decision-epoch-v2' ||
        request.senderDeviceId !== expectedDeviceId) return { status: 'device-authority-required' };
    const root = await this.#loadBoundRoot(expectedProfileId);
    if (root.status) return root;
    if (!root.privateKey || root.recovered || root.profileId !== request.senderProfileId ||
        root.profileKey !== request.senderRoot || requireCurrent() !== true) {
      return { status: 'root-authority-required' };
    }
    const deviceFrame = prepareDeadlineDeviceFrame({ request, issuedAtMs, revision, expiresAtMs });
    if (!deviceFrame) return { status: 'invalid-deadline' };
    const deviceSignature = await signDeviceFrame(deviceFrame);
    if (requireCurrent() !== true) return { status: 'device-authority-required' };
    let deviceVerified = false;
    try {
      const signatureBytes = Buffer.from(deviceSignature, 'base64url');
      const key = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519',
        x: request.senderDeviceKey } });
      deviceVerified = signatureBytes.length === 64 &&
        signatureBytes.toString('base64url') === deviceSignature &&
        verify(null, deviceFrame, key, signatureBytes);
    } catch { /* No original-device proof means no root issuance. */ }
    if (!deviceVerified) return { status: 'device-authority-required' };
    const prepared = prepareDeadlineRevision({ request, senderRoot: root.profileKey,
      issuedAtMs, revision, expiresAtMs, deviceSignature });
    if (!prepared) return { status: 'invalid-deadline' };
    const signature = sign(null, prepared.frame, root.privateKey).toString('base64url');
    if (requireCurrent() !== true) return { status: 'device-authority-required' };
    return { status: 'issued-deadline', proof: Object.freeze({ ...prepared.event, signature }) };
  }

  async #loadBoundRoot(expectedProfileId) {
    if (this.#creating) await this.#creating;
    const saved = await this.#credentials.load(rootCredential, { required: true });
    if (saved === null) return { status: 'identity-required' };
    const stored = readRootCredential(saved);
    const { linked, privateKey } = stored;
    const { profileId, profileKey } = linked?.identity ?? rootPublicIdentity(privateKey);
    if (profileId !== expectedProfileId) return { status: 'identity-mismatch' };
    return { ...stored, profileId, profileKey };
  }

  async #loadOrCreate() {
    const saved = await this.#credentials.load(rootCredential, { required: true });
    if (saved !== null) {
      return publicRootCredential(readRootCredential(saved));
    }
    if (await this.#link.hasAttempt()) {
      throw Object.assign(new Error('Friends device link is pending'), { code: 'FRIENDS_LINK_PENDING' });
    }

    const { privateKey } = generateKeyPairSync('ed25519');
    const der = privateKey.export({ format: 'der', type: 'pkcs8' });
    try {
      const encoded = der.toString('base64url');
      const identity = rootPublicIdentity(privateKey);
      await this.#credentials.save(rootCredential, encodeRootCredential(encoded, null));
      return identity;
    } finally {
      der.fill(0);
    }
  }
}

module.exports = { FriendsIdentity };
