import assert from 'node:assert/strict';
import { createHash, createPrivateKey, generateKeyPairSync, sign } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import test from 'node:test';
import vm from 'node:vm';

const { FriendsIdentity } = createRequire(import.meta.url)('../electron/friends-identity.cjs');
const { registerFriendsRecoveryIPC } = createRequire(import.meta.url)('../electron/friends-recovery-ipc.cjs');
const slot = 'pawtalk:friends:root:v1';
const pendingLink = 'pawtalk:friends:link-device:v1';
const community = 'pawtalk:identity:v2';

function credentialFixture(records = new Map()) {
  const writes = [];
  let available = true;
  return {
    records,
    writes,
    setAvailable(value) { available = value; },
    async load(key, { required } = {}) {
      assert.equal(required, true);
      assert.ok(key === slot || key === pendingLink);
      if (!available) throw Object.assign(new Error('Storage unavailable'), { code: 'SECURE_STORAGE_UNAVAILABLE' });
      return records.get(key) ?? null;
    },
    async save(key, payload) {
      assert.equal(key, slot);
      writes.push(key);
      records.set(key, payload);
    },
  };
}

test('the Friends root is created explicitly in its own credential slot', async () => {
  const credentials = credentialFixture(new Map([[community, 'synthetic Community credential']]));
  const first = new FriendsIdentity(credentials);
  assert.equal(await first.get(), null);
  assert.deepEqual(credentials.writes, []);
  const created = await first.create();
  assert.match(created.profileId, /^[a-f0-9]{64}$/);
  assert.equal(Buffer.from(created.profileKey, 'base64url').length, 32);
  assert.deepEqual(Object.keys(created).sort(), ['profileId', 'profileKey']);
  assert.equal(Object.isFrozen(created), true);

  const reopened = new FriendsIdentity(credentials);
  assert.deepEqual(await reopened.get(), created);
  assert.deepEqual(await reopened.create(), created);
  assert.notEqual((await new FriendsIdentity(credentialFixture()).create()).profileId, created.profileId);
  assert.deepEqual(credentials.writes, [slot]);
  assert.equal(credentials.records.get(community), 'synthetic Community credential');
});

test('a valid persisted Ed25519 root reopens through raw-private when Windows DER import rejects it', async () => {
  const credentials = credentialFixture();
  const expected = await new FriendsIdentity(credentials).create();
  const source = await readFile(new URL('../electron/friends-identity.cjs', import.meta.url), 'utf8');
  const localRequire = createRequire(new URL('../electron/friends-identity.cjs', import.meta.url));
  const crypto = localRequire('node:crypto');
  let rawImports = 0;
  const module = { exports: {} };
  vm.runInNewContext(source, { module, exports: module.exports, Buffer,
    require(name) {
      if (name !== 'node:crypto') return localRequire(name);
      return { ...crypto, createPrivateKey(options) {
        if (options.format === 'der') throw Object.assign(new Error('Windows DER import failed'),
          { code: 'ERR_OSSL_BAD_DECRYPT' });
        if (options.format === 'raw-private') rawImports++;
        return createPrivateKey(options);
      } };
    } }, { filename: 'friends-identity.cjs' });
  const reopened = new module.exports.FriendsIdentity(credentials);
  assert.deepEqual({ ...await reopened.get() }, expected);
  assert.equal(rawImports, 1);
  const invalid = JSON.stringify({ version: 2, privateKey: Buffer.alloc(48).toString('base64url'), genesis: null });
  credentials.records.set(slot, invalid);
  await assert.rejects(reopened.get(), { code: 'FRIENDS_ROOT_INVALID', reason: 'root-v2-key-der-shape' });
  assert.equal(rawImports, 1, 'non-Ed25519 DER never reaches raw-private import');
});

test('concurrent onboarding shares one durable root', async () => {
  const credentials = credentialFixture();
  const identity = new FriendsIdentity(credentials);
  const [first, second, read] = await Promise.all([identity.create(), identity.create(), identity.get()]);
  assert.deepEqual(first, second);
  assert.deepEqual(first, read);
  assert.deepEqual(credentials.writes, [slot]);
});

test('a recovery code restores only the exact public profile and fences older device authority', async () => {
  const source = new FriendsIdentity(credentialFixture());
  const profile = await source.create();
  const requireCurrent = () => true;
  const code = await source.exportRecoveryCode({ ...profile, requireCurrent });
  assert.match(code, /^pawtalk-recovery-v1\.[A-Za-z0-9_-]{64}\.[a-f0-9]{16}$/);
  const credentials = credentialFixture(new Map([[community, 'preserved Community credential']]));
  const target = new FriendsIdentity(credentials);
  const before = [...credentials.records];
  assert.equal(await target.previewRecovery({ code: code + '0', requireCurrent }), null);
  assert.equal(await target.previewRecovery({ code, requireCurrent: () => false }), null);
  assert.deepEqual(await target.previewRecovery({ code: '\n' + code + ' ', requireCurrent }), profile);
  assert.deepEqual([...credentials.records], before);
  assert.equal(await target.recoverIdentity({ code, expectedProfileId: 'a'.repeat(64), requireCurrent }), null);
  assert.deepEqual(await target.recoverIdentity({ code, expectedProfileId: profile.profileId, requireCurrent }), profile);
  const reopened = new FriendsIdentity(credentials);
  assert.deepEqual(await reopened.get(), { ...profile, recoveryRequired: true });
  assert.equal(await reopened.getMessagingIdentity(), null);
  assert.equal(await reopened.readLocalDeviceIdentity(), null);
  assert.deepEqual(await reopened.readLocalRosterSetup(profile.profileId), {
    status: 'recovery-required', profileId: profile.profileId,
  });
  assert.deepEqual(await reopened.issuePrivateContactCard({ expectedProfileId: profile.profileId, selectedRoutes: [] }),
    { status: 'root-authority-required' });
  assert.equal(await reopened.recoverIdentity({ code, expectedProfileId: profile.profileId, requireCurrent }), null);
  assert.deepEqual(credentials.writes, [slot]);
  assert.equal(credentials.records.get(community), 'preserved Community credential');
  assert.equal(await reopened.exportRecoveryCode({ ...profile, requireCurrent }), code);
});

test('an existing root or staged device-link blocks recovery from publishing another root', async () => {
  const source = new FriendsIdentity(credentialFixture());
  const profile = await source.create();
  const requireCurrent = () => true;
  const code = await source.exportRecoveryCode({ ...profile, requireCurrent });
  const credentials = credentialFixture(new Map([[pendingLink, 'pending device linking']]));
  const target = new FriendsIdentity(credentials);
  assert.equal(await target.previewRecovery({ code, requireCurrent }), null);
  assert.equal(await target.recoverIdentity({ code, expectedProfileId: profile.profileId, requireCurrent }), null);
  assert.deepEqual(credentials.writes, []);
  credentials.records.delete(pendingLink);
  const existing = await target.create();
  assert.notEqual(existing.profileId, profile.profileId);
  assert.equal(await target.recoverIdentity({ code, expectedProfileId: profile.profileId, requireCurrent }), null);
  assert.deepEqual(await target.get(), existing);
});

test('recovery IPC keeps the code in trusted native consumers and rejects a replaced document', async () => {
  const source = new FriendsIdentity(credentialFixture());
  const { profileId } = await source.create();
  let displayed;
  function bridge(identity, confirmRecovery, afterRecovery) {
    const event = {};
    let call;
    let document = 0;
    let focal = 0;
    let windowEpoch = 0;
    const capture = read => {
      const saved = read();
      return () => assert.equal(read(), saved);
    };
    registerFriendsRecoveryIPC({ ipcMain: { handle(name, callback) {
      assert.equal(name, 'friends-identity-recovery');
      call = callback;
    } }, authorized: sender => assert.equal(sender, event), captureDocument: () => capture(() => document),
    captureForeground: () => capture(() => focal), identity, readRecoveryClipboard: () => displayed,
    showRecoveryCode({ code, profileId: expected }) {
      assert.equal(expected, profileId);
      displayed = code;
      focal++;
    },
    confirmRecovery(expected) {
      assert.equal(expected, profileId);
      focal++;
      return confirmRecovery(() => document++);
    },
    onRecovered() {
      const selectedDocument = document;
      const selectedFocus = focal;
      const selectedWindow = windowEpoch;
      afterRecovery?.({ replaceRenderer() { document++; }, blurAndRefocus() { windowEpoch += 2; } });
      return () => { assert.equal(document, selectedDocument); assert.equal(focal, selectedFocus);
        assert.equal(windowEpoch, selectedWindow); };
    } });
    return (...args) => call(event, ...args);
  }
  const show = bridge(source);
  assert.deepEqual(await show('show', profileId), { status: 'shown' });
  assert.equal(typeof displayed, 'string');
  const target = new FriendsIdentity(credentialFixture());
  const restore = bridge(target, replace => { replace(); return true; });
  assert.deepEqual(await restore('restore', displayed), { status: 'unavailable' });
  assert.deepEqual(await restore('restore'), { status: 'locked' });
  assert.equal(await target.get(), null);
  assert.deepEqual(await bridge(target, () => false)('restore'), { status: 'cancelled' });
  assert.deepEqual(await bridge(target, () => true)('restore'), { status: 'recovered', profileId });
  for (const lateChange of ['replaceRenderer', 'blurAndRefocus']) {
    const lateTarget = new FriendsIdentity(credentialFixture());
    const lateRestore = bridge(lateTarget, () => true, transition => transition[lateChange]());
    assert.deepEqual(await lateRestore('restore'), { status: 'locked' }, lateChange);
    assert.equal((await lateTarget.get())?.profileId, profileId, 'native mutation may finish, but no private success reply escapes');
  }
  const switchedTarget = new FriendsIdentity(credentialFixture());
  const originalGet = switchedTarget.get.bind(switchedTarget);
  let switched = false;
  switchedTarget.get = (...args) => switched ? Promise.resolve({ profileId: 'a'.repeat(64) }) : originalGet(...args);
  const switchedRestore = bridge(switchedTarget, () => true, () => { switched = true; });
  assert.deepEqual(await switchedRestore('restore'), { status: 'locked' },
    'the handoff rechecks the exact profile after its callback');
  switched = false;
  assert.equal((await switchedTarget.get())?.profileId, profileId);
});

test('missing protected storage never creates or replaces a root', async () => {
  const credentials = credentialFixture();
  const identity = new FriendsIdentity(credentials);
  credentials.setAvailable(false);
  await assert.rejects(identity.get(), { code: 'SECURE_STORAGE_UNAVAILABLE' });
  await assert.rejects(identity.create(), { code: 'SECURE_STORAGE_UNAVAILABLE' });
  assert.deepEqual(credentials.writes, []);

  credentials.setAvailable(true);
  await identity.create();
  assert.deepEqual(credentials.writes, [slot]);
});

test('invalid or wrong-type credentials fail closed', async () => {
  const { privateKey } = generateKeyPairSync('x25519');
  const wrongType = privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64url');
  for (const encoded of ['', 'not-der', wrongType, 'X'.repeat(129)]) {
    const credentials = credentialFixture(new Map([[slot, encoded]]));
    const identity = new FriendsIdentity(credentials);
    await assert.rejects(identity.get(), { code: 'FRIENDS_ROOT_INVALID' });
    await assert.rejects(identity.create(), { code: 'FRIENDS_ROOT_INVALID' });
    assert.equal(credentials.records.get(slot), encoded);
    assert.deepEqual(credentials.writes, []);
  }
});

test('a failed protected write reports failure and allows an explicit retry', async () => {
  const credentials = credentialFixture();
  const identity = new FriendsIdentity(credentials);
  const save = credentials.save.bind(credentials);
  credentials.save = async () => { throw new Error('synthetic storage write failure'); };
  await assert.rejects(identity.create(), /synthetic storage write failure/);
  assert.equal(await identity.get(), null);
  credentials.save = save;
  assert.deepEqual(await identity.create(), await identity.get());
});

const selectedRelay = {
  relayId: '1'.repeat(64),
  generationId: 'generation-one',
  origin: 'https://relay-public.pawtalk.dev',
  tlsFingerprint: 'a'.repeat(64),
};

test('the protected Friends root signs exactly the selected authorized route without exposing ambient data', async () => {
  const require = createRequire(import.meta.url);
  const { verifyPrivateContactCard } = require('../electron/friends-contact-card.cjs');
  const credentials = credentialFixture();
  const identity = new FriendsIdentity(credentials);
  const { profileId, profileKey } = await identity.create();
  const nowMs = 1_700_000_000_000;
  const candidate = { ...selectedRelay };
  const read = credentials.load.bind(credentials);
  credentials.load = async (...args) => {
    candidate.origin = 'https://changed-during-read.pawtalk.dev';
    return read(...args);
  };
  let readCount = 0;
  const result = await identity.issuePrivateContactCard({
    expectedProfileId: profileId,
    selectedRoutes: [candidate],
    purpose: 'friend-request',
    expiresAtMs: nowMs + 1000,
    maxLifetimeMs: 2000,
    clock: () => nowMs,
    readRouteDisclosure(localProfileId, relayIds) {
      ++readCount;
      assert.equal(localProfileId, profileId);
      assert.deepEqual(relayIds, [selectedRelay.relayId]);
      return {
        profileId, observedAtMs: nowMs - 1,
        routes: [{ route: selectedRelay, disclose: true, use: true, validUntilMs: nowMs + 1000 }],
        privateMemberships: ['must not be in exported card'],
      };
    },
  });
  assert.equal(readCount, 1);
  assert.equal(result.status, 'issued-card');
  assert.deepEqual(result.card.routes, [selectedRelay]);
  assert.equal(result.card.profileRoot, profileKey);
  assert.deepEqual(Object.keys(result.card).sort(),
    ['expiresAtMs', 'issuedAtMs', 'profileId', 'profileRoot', 'purpose', 'routes', 'signature', 'version']);
  assert.ok(Object.isFrozen(result.card.routes[0]));
  const verified = verifyPrivateContactCard({
    card: result.card, expectedProfileId: profileId, pinnedRoot: profileKey, nowMs, maxLifetimeMs: 2000,
  });
  assert.equal(verified.status, 'verified-card');
  assert.deepEqual(verified.identity.routes, [selectedRelay]);
  assert.deepEqual(credentials.writes, [slot]);
});

test('card issuance fails closed for missing identity or mismatch, stale route policy and substituted tuples', async () => {
  const credentials = credentialFixture();
  const identity = new FriendsIdentity(credentials);
  const nowMs = 1_700_000_000_000;
  const context = { expectedProfileId: '1'.repeat(64), selectedRoutes: [selectedRelay],
    purpose: 'identity-only', expiresAtMs: nowMs + 100, maxLifetimeMs: 200, clock: () => nowMs };
  assert.deepEqual(await identity.issuePrivateContactCard(context), { status: 'identity-required' });
  assert.deepEqual(credentials.writes, []);
  const { profileId } = await identity.create();
  assert.deepEqual(await identity.issuePrivateContactCard(context), { status: 'identity-mismatch' });

  const grant = { route: selectedRelay, disclose: true, use: true, validUntilMs: nowMs + 100 };
  const snapshot = { profileId, observedAtMs: nowMs, routes: [grant] };
  for (const rejected of [
    undefined, Promise.resolve(snapshot),
    { ...snapshot, profileId: context.expectedProfileId },
    { ...snapshot, observedAtMs: nowMs + 1 },
    { ...snapshot, routes: [] },
    { ...snapshot, routes: [grant, grant] },
    ...[
      { disclose: false }, { use: false }, { validUntilMs: nowMs + 99 },
      { route: { ...selectedRelay, generationId: 'replacement-generation' } },
      { route: { ...selectedRelay, tlsFingerprint: 'b'.repeat(64) } },
      { route: { ...selectedRelay, origin: 'https://replacement.pawtalk.dev' } },
    ].map(change => ({ ...snapshot, routes: [{ ...grant, ...change }] })),
  ]) {
    assert.deepEqual(await identity.issuePrivateContactCard({
      ...context, expectedProfileId: profileId, readRouteDisclosure: () => rejected,
    }), { status: 'route-disclosure-denied' });
  }
  assert.deepEqual(await identity.issuePrivateContactCard({
    ...context, expectedProfileId: profileId, selectedRoutes: [selectedRelay, selectedRelay],
  }), { status: 'invalid-card-routes' });
  assert.deepEqual(await identity.issuePrivateContactCard({
    ...context, expectedProfileId: profileId, expiresAtMs: nowMs, readRouteDisclosure: () => snapshot,
  }), { status: 'malformed-card' });
  credentials.setAvailable(false);
  await assert.rejects(identity.issuePrivateContactCard({ ...context, expectedProfileId: profileId }),
    { code: 'SECURE_STORAGE_UNAVAILABLE' });
});

test('request signing uses the existing root and resolution signing requires the exact actor and deadline', async () => {
  const credentials = credentialFixture();
  const signer = new FriendsIdentity(credentials);
  const time = 1_700_000_000_000;
  const requestId = 'a'.repeat(64), recipientProfileId = 'b'.repeat(64);
  const fields = { expectedProfileId: requestId, recipientProfileId, requestId, issuedAtMs: time, expiresAtMs: time + 100 };
  assert.deepEqual(await signer.issuePrivateFriendRequest(fields), { status: 'identity-required' });
  assert.deepEqual(credentials.writes, []);

  const { profileId } = await signer.create();
  assert.deepEqual(await signer.issuePrivateFriendRequest(fields), { status: 'identity-mismatch' });
  assert.deepEqual(await signer.issuePrivateFriendRequest({ ...fields, expectedProfileId: profileId, expiresAtMs: time }),
    { status: 'invalid-request' });
  const issued = await signer.issuePrivateFriendRequest({ ...fields, expectedProfileId: profileId });
  assert.equal(issued.status, 'issued-request');
  assert.equal(issued.proof.senderProfileId, profileId);
  const deviceKey = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
  const recipientDeviceId = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
  const senderDevice = generateKeyPairSync('ed25519');
  const senderDeviceKey = senderDevice.publicKey.export({ format: 'jwk' }).x;
  const senderDeviceId = createHash('sha256').update(Buffer.from(senderDeviceKey, 'base64url')).digest('hex');
  const v2Fields = { ...fields, expectedProfileId: profileId, recipientDeviceId,
    recipientDeviceKey: deviceKey, senderDeviceId, senderDeviceKey,
    senderRosterHead: 'e'.repeat(64),
    signDeviceFrame: frame => sign(null, frame, senderDevice.privateKey).toString('base64url') };
  assert.deepEqual(await signer.issuePrivateFriendRequestV2(v2Fields), { status: 'roster-required' });
  const issuedV2 = await signer.issuePrivateFriendRequestV2({ ...v2Fields, requireCurrent: () => true });
  assert.equal(issuedV2.status, 'issued-request');
  assert.equal(issuedV2.proof.decisionFloor, 'decision-epoch-v2');
  assert.equal(issuedV2.proof.recipientDeviceId, recipientDeviceId);
  const { verifyPrivateFriendRequestV2 } = createRequire(import.meta.url)('../electron/friends-request-v2.cjs');
  const verifiedV2 = await verifyPrivateFriendRequestV2({ proof: issuedV2.proof,
    expectedSenderProfileId: profileId, expectedRecipientProfileId: recipientProfileId,
    pinnedSenderRoot: issuedV2.proof.senderRoot, nowMs: time,
    verifySenderDevice: () => ({ authoritative: true, deviceId: senderDeviceId,
      deviceKey: senderDeviceKey, rosterHead: 'e'.repeat(64) }),
    verifyRecipientDevice: () => ({ authoritative: true, deviceId: recipientDeviceId,
      deviceKey }) });
  assert.equal(verifiedV2.status, 'verified');
  const v2Request = verifiedV2.request;
  const v2WithdrawInput = { expectedProfileId: profileId, request: v2Request,
    issuedAtMs: time + 1, requireCurrent: () => true,
    signDeviceFrame: frame => sign(null, frame, senderDevice.privateKey).toString('base64url') };
  assert.equal((await signer.issuePreacceptWithdrawalV2({ ...v2WithdrawInput,
    signDeviceFrame: () => 'invalid' })).status, 'device-authority-required');
  const issuedWithdrawal = await signer.issuePreacceptWithdrawalV2(v2WithdrawInput);
  assert.equal(issuedWithdrawal.status, 'issued-withdrawal');
  const { verifyPreacceptWithdrawalV2 } = createRequire(import.meta.url)(
    '../electron/friends-preaccept-withdraw-v2.cjs');
  assert.equal((await verifyPreacceptWithdrawalV2({ request: v2Request,
    proof: issuedWithdrawal.proof, pinnedSenderRoot: issuedV2.proof.senderRoot,
    nowMs: time + 2, verifySenderDevice: () => ({ authoritative: true,
      deviceId: senderDeviceId, deviceKey: senderDeviceKey,
      rosterHead: v2Request.senderRosterHead }) })).status, 'verified');
  const deadlineInput = { expectedProfileId: profileId, expectedDeviceId: senderDeviceId,
    request: v2Request, issuedAtMs: time + 1, revision: 1,
    expiresAtMs: time + 50, requireCurrent: () => true,
    signDeviceFrame: frame => sign(null, frame, senderDevice.privateKey).toString('base64url') };
  assert.deepEqual(await signer.issuePreacceptDeadlineRevision({ ...deadlineInput,
    expectedDeviceId: recipientDeviceId }), { status: 'device-authority-required' });
  assert.deepEqual(await signer.issuePreacceptDeadlineRevision({ ...deadlineInput,
    requireCurrent: () => false }), { status: 'device-authority-required' });
  assert.deepEqual(await signer.issuePreacceptDeadlineRevision({ ...deadlineInput,
    signDeviceFrame: () => 'invalid' }), { status: 'device-authority-required' });
  const foreignDevice = generateKeyPairSync('ed25519');
  assert.deepEqual(await signer.issuePreacceptDeadlineRevision({ ...deadlineInput,
    signDeviceFrame: frame => sign(null, frame, foreignDevice.privateKey).toString('base64url') }),
  { status: 'device-authority-required' });
  let liveDeadline = true;
  assert.deepEqual(await signer.issuePreacceptDeadlineRevision({ ...deadlineInput,
    requireCurrent: () => liveDeadline,
    signDeviceFrame: frame => {
      liveDeadline = false;
      return sign(null, frame, senderDevice.privateKey).toString('base64url');
    } }), { status: 'device-authority-required' });
  const issuedDeadline = await signer.issuePreacceptDeadlineRevision(deadlineInput);
  assert.equal(issuedDeadline.status, 'issued-deadline');
  const { verifyDeadlineRevision } = createRequire(import.meta.url)(
    '../electron/friends-preaccept-deadline-prototype.cjs');
  assert.deepEqual(verifyDeadlineRevision({ request: v2Request, proof: issuedDeadline.proof,
    pinnedSenderRoot: issuedV2.proof.senderRoot, nowMs: time + 2 }),
  { revision: 1, expiresAtMs: time + 50 });
  const successorKey = generateKeyPairSync('ed25519').publicKey.export({ format: 'jwk' }).x;
  const successorId = createHash('sha256').update(Buffer.from(successorKey, 'base64url')).digest('hex');
  const intent = { version: 1, scope: { localProfileId: recipientProfileId,
    peerProfileId: profileId, requestId, requestDigest: v2Request.requestDigest },
    fromEpoch: 1, toEpoch: 2, fromDeviceId: recipientDeviceId,
    toDeviceId: successorId, toDeviceKey: successorKey,
    rosterHead: 'd'.repeat(64), predecessor: 'e'.repeat(64),
    issuedAtMs: time + 1, expiresAtMs: time + 80, signature: 'signed-intent' };
  const ackInput = { expectedProfileId: profileId, request: v2Request, intent,
    issuedAtMs: time + 2, requireCurrent: () => true };
  assert.deepEqual(await signer.issuePreacceptDecisionAck(ackInput), { status: 'authority-required' });
  assert.deepEqual(await signer.issuePreacceptDecisionAck({ ...ackInput,
    verifyIntent: () => ({ authoritative: false }) }), { status: 'decision-head-unverified' });
  const ackIssued = await signer.issuePreacceptDecisionAck({ ...ackInput,
    verifyIntent: () => ({ authoritative: true, head: intent.predecessor, epoch: 1 }) });
  assert.equal(ackIssued.status, 'issued-decision-ack');
  const { verifyPreacceptDecisionAck } = createRequire(import.meta.url)('../electron/friends-preaccept-decision-ack.cjs');
  assert.equal((await verifyPreacceptDecisionAck({ request: v2Request, intent,
    proof: ackIssued.proof, nowMs: time + 3,
    verifyIntent: () => ({ authoritative: true, head: intent.predecessor, epoch: 1 }) })).status,
    'verified');

  const { verifyPrivateFriendRequest } = createRequire(import.meta.url)('../electron/friends-request-proof.cjs');
  const { request } = await verifyPrivateFriendRequest({ proof: issued.proof, expectedSenderProfileId: profileId,
    expectedRecipientProfileId: recipientProfileId, pinnedSenderRoot: issued.proof.senderRoot, nowMs: time });
  const input = { expectedProfileId: profileId, request, kind: 'withdraw', issuedAtMs: time + 1 };
  assert.deepEqual(await signer.issuePrivateFriendResolution({ ...input, kind: 'accept' }), { status: 'invalid-resolution' });
  assert.deepEqual(await signer.issuePrivateFriendResolution({ ...input, issuedAtMs: request.expiresAtMs }),
    { status: 'invalid-resolution' });
  assert.equal((await signer.issuePrivateFriendResolution(input)).status, 'issued-resolution');
  assert.deepEqual(credentials.writes, [slot]);
});
