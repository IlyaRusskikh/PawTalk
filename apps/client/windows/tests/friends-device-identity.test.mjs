import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, X509Certificate } from 'node:crypto';
import { createRequire } from 'node:module';
import { Socket } from 'node:net';
import test from 'node:test';
import { rootCertificates, TLSSocket } from 'node:tls';
import { signatureFrame } from '../../../../shared/framing.mjs';
import { friendsRosterWriterFrame, friendsRosterRecordFrame } from '../../../../shared/friends-device-roster.mjs';

const require = createRequire(import.meta.url);
const { FriendsDeviceIdentity } = require('../electron/friends-device-identity.cjs');
const { FriendsIdentity } = require('../electron/friends-identity.cjs');
const lifecycleJournal = require('../electron/friends-lifecycle-journal.cjs');
const { persistentOwnDeviceContentConsentDigest, persistentOwnDeviceContentVoteFrame } =
  require('../electron/friends-persistent-own-device-content-consent.cjs');

const rootSlot = 'pawtalk:friends:root:v1';
const communitySlot = 'pawtalk:identity:v2';
const deviceSlot = profileId => 'pawtalk:friends:device:v1:' + profileId;
const profileId = '1'.repeat(64);
const anotherProfile = '2'.repeat(64);
const profileMismatch = { code: 'FRIENDS_DEVICE_PROFILE_MISMATCH' };
const invalidKey = { code: 'FRIENDS_DEVICE_INVALID' };

function credentialFixture(records = new Map()) {
  return {
    records,
    loads: [],
    writes: [],
    async load(slot, { required } = {}) {
      assert.equal(required, true);
      this.loads.push(slot);
      await this.beforeLoad?.(slot);
      return records.get(slot) ?? null;
    },
    async save(slot, value) {
      this.writes.push(slot);
      await this.beforeSave?.(slot);
      records.set(slot, value);
      await this.afterSave?.(slot);
    },
  };
}

function deviceFixture(credentials = credentialFixture()) {
  const active = { id: profileId };
  const friendsIdentity = { async get() { return active.id ? { profileId: active.id } : null; } };
  const open = () => new FriendsDeviceIdentity({ credentials, friendsIdentity });
  return { credentials, active, open, device: open() };
}

function publicVerifier(deviceKey) {
  return createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: deviceKey } });
}

test('persistent content vote signs only the reviewed exact scope under a current device lease', async () => {
  const { device } = deviceFixture();
  const local = await device.create(profileId);
  const peerDeviceId = local.deviceId === '0'.repeat(64) ? '1'.repeat(64) : '0'.repeat(64);
  const deviceIds = [local.deviceId, peerDeviceId].sort();
  const terms = { profileId, deviceIds, relayId: '3'.repeat(64), generationId: '4'.repeat(64),
    origin: 'https://relay.example', tlsFingerprint: '5'.repeat(64), rosterHead: '6'.repeat(64),
    transportDigest: '7'.repeat(64), permissionRevisions: [1, 1], category: 'thumbnail',
    peerId: '8'.repeat(64), episodeId: '9'.repeat(64), nonce: 'a'.repeat(64), expiresAtMs: 2000 };
  const reviewedDigest = persistentOwnDeviceContentConsentDigest(terms);
  let current = true;
  const input = { terms, localDeviceId: local.deviceId, reviewedDigest,
    withCurrent: work => work(() => current), clock: () => 1000 };
  const vote = await device.signPersistentOwnDeviceContentVote(input);
  assert.equal(vote.deviceId, local.deviceId);
  assert.equal(verify(null, persistentOwnDeviceContentVoteFrame(reviewedDigest, local.deviceId),
    publicVerifier(local.deviceKey), Buffer.from(vote.signature, 'base64url')), true);
  assert.equal(await device.signPersistentOwnDeviceContentVote({ ...input, reviewedDigest: 'f'.repeat(64) }), null);
  current = false;
  assert.equal(await device.signPersistentOwnDeviceContentVote(input), null);
});

test('content transport challenge uses its own exact scope without widening the legacy signer', async t => {
  const { device } = deviceFixture();
  const local = await device.create(profileId);
  const fixture = syntheticChallenge(t, local);
  const expected = { ...fixture.expected, scopes: 64 };
  const challenge = { ...fixture.challenge, scopes: 64 };
  const proof = await device.signRelayOwnDeviceContentChallenge({ ...fixture, expected, challenge });
  const frame = signatureFrame('pawtalk-relay-device-session-prototype-v1', expected.relayId,
    expected.generationId, challenge.runtimeId, expected.profileId, expected.deviceId, expected.rosterHead,
    '64', challenge.nonce, String(challenge.issuedMs), String(challenge.expiresMs), Buffer.alloc(32, 8).toString('hex'));
  assert.equal(verify(null, frame, publicVerifier(local.deviceKey), Buffer.from(proof.signature, 'base64url')), true);
  await assert.rejects(device.signRelayOwnDeviceChallenge({ ...fixture, expected, challenge }),
    { code: 'DM_RELAY_CHALLENGE_DENIED' });
});

test('preaccept receipt signer loads the device key before protected work and cannot escape its lease', async () => {
  const credentials = credentialFixture();
  const friendsIdentity = new FriendsIdentity(credentials);
  const root = await friendsIdentity.create();
  const device = new FriendsDeviceIdentity({ credentials, friendsIdentity });
  const local = await device.create(root.profileId);
  const frame = Buffer.from('pawtalk preaccept receipt frame');
  let current = true;
  let escaped;
  const result = await device.usePreacceptReceiptSigner({ profileId: root.profileId,
    deviceId: local.deviceId, requireCurrent: () => current,
    work: async ({ localDeviceKey, signReceipt }) => {
      assert.equal(localDeviceKey, local.deviceKey);
      const loaded = credentials.loads.length;
      escaped = signReceipt;
      const signature = signReceipt(frame);
      assert.equal(credentials.loads.length, loaded);
      assert.equal(verify(null, frame, publicVerifier(localDeviceKey), Buffer.from(signature, 'base64url')), true);
      current = false;
      assert.throws(() => signReceipt(frame), /unavailable/);
      current = true;
      return signature;
    } });
  assert.equal(typeof result, 'string');
  assert.throws(() => escaped(frame), /unavailable/);
  assert.equal(await device.usePreacceptReceiptSigner({ profileId: root.profileId,
    deviceId: '0'.repeat(64), requireCurrent: () => true, work: () => true }), null);
});

test('lifecycle closure signer uses only the current rostered device key and never grants freshness', async () => {
  const credentials = credentialFixture();
  const friendsIdentity = new FriendsIdentity(credentials);
  const root = await friendsIdentity.create();
  const device = new FriendsDeviceIdentity({ credentials, friendsIdentity });
  const local = await device.create(root.profileId);
  const rootSaved = JSON.parse(credentials.records.get(rootSlot));
  const localSaved = JSON.parse(credentials.records.get(deviceSlot(root.profileId)));
  const rootKey = createPrivateKey({ format: 'der', type: 'pkcs8', key: Buffer.from(rootSaved.privateKey, 'base64url') });
  const deviceKey = createPrivateKey({ format: 'der', type: 'pkcs8', key: Buffer.from(localSaved.privateKey, 'base64url') });
  const nowMs = 1_800_000_000_000;
  const digest = (frame, signature) => createHash('sha256').update(frame).update(Buffer.from(signature, 'base64url')).digest('hex');
  const approval = { writerDevice: local.deviceId, writerKey: local.deviceKey, afterRevision: 0,
    afterDigest: null, formerAuthority: null, validUntilMs: nowMs + 2000 };
  const approvalFrame = friendsRosterWriterFrame(root.profileKey, approval);
  approval.signature = sign(null, approvalFrame, rootKey).toString('base64url');
  const authorityId = digest(approvalFrame, approval.signature);
  const record = { revision: 1, predecessor: null, expiresAtMs: nowMs + 1000,
    devices: [{ deviceId: local.deviceId, deviceKey: local.deviceKey }] };
  const recordFrame = friendsRosterRecordFrame(root.profileKey, authorityId, record);
  record.signature = sign(null, recordFrame, deviceKey).toString('base64url');
  const rosterHead = digest(recordFrame, record.signature);
  let current = true;
  const rosters = { async readStoredProof() { return current ? { version: 2, root: root.profileKey, approval, record } : null; } };
  const options = { rosters, requireCurrent: () => current, clock: () => nowMs };
  const input = { profileId: root.profileId, peerId: 'b'.repeat(64), episodeId: 'c'.repeat(64),
    action: 'block', pairRevision: 4, changedAtMs: nowMs, sequence: 1, predecessor: null };
  const preview = await device.signLifecycleClosure({ ...input, preview: true }, options);
  assert.deepEqual(preview, { ...local, rosterHead });
  const proof = await device.signLifecycleClosure({ ...input, ...preview }, options);
  assert.ok(lifecycleJournal.verifiedEntry({ ...input, ...proof }));
  assert.equal(verify(null, lifecycleJournal.closureFrame({ ...input, ...proof }), publicVerifier(root.profileKey),
    Buffer.from(proof.signature, 'base64url')), false);
  assert.equal(await device.signLifecycleClosure({ ...input, ...preview, rosterHead: 'd'.repeat(64) }, options), null);
  current = false;
  assert.equal(await device.signLifecycleClosure({ ...input, preview: true }, options), null);
  assert.deepEqual(credentials.writes, [rootSlot, deviceSlot(root.profileId)]);
});

function syntheticChallenge(t, identity) {
  const issuedMs = 1_800_000_000_000;
  const expiresMs = issuedMs + 500;
  const cert = new X509Certificate(rootCertificates[0]);
  const expected = { relayId: '3'.repeat(64), generationId: '4'.repeat(64), rosterHead: '5'.repeat(64),
    scopes: 4, profileId: identity.profileId, deviceId: identity.deviceId,
    fingerprint: cert.fingerprint256.replaceAll(':', '').toLowerCase() };
  const challenge = { ...expected, runtimeId: '6'.repeat(32), nonce: '7'.repeat(64), issuedMs, expiresMs };
  const exporter = Buffer.alloc(32, 8);
  // No TCP connection is opened. Transport integration tests exercise the
  // signer with actual TLS. This fixture isolates protected key delegation.
  const socket = new TLSSocket(new Socket());
  t.after(() => socket.destroy());
  socket.getPeerCertificate = () => ({ raw: cert.raw });
  socket.getProtocol = () => 'TLSv1.3';
  socket.exportKeyingMaterial = (size, label) => {
    assert.equal(size, 32);
    assert.equal(label, 'EXPORTER-PawTalk-Relay-Session-v1');
    return Buffer.from(exporter);
  };
  const frame = signatureFrame('pawtalk-relay-device-session-prototype-v1', expected.relayId, expected.generationId,
    challenge.runtimeId, expected.profileId, expected.deviceId, expected.rosterHead, String(expected.scopes),
    challenge.nonce, String(issuedMs), String(expiresMs), exporter.toString('hex'));
  return { socket, expected, challenge, frame, clock: () => issuedMs + 5, maxChallengeMs: 500, maxClockSkewMs: 0 };
}

test('explicit device creation uses a separate protected slot and survives reopening', async t => {
  const credentials = credentialFixture(new Map([[communitySlot, 'fixture Community identity']]));
  const friendsIdentity = new FriendsIdentity(credentials);
  const root = await friendsIdentity.create();
  const open = () => new FriendsDeviceIdentity({ credentials, friendsIdentity });
  const first = open();
  const originalRoot = credentials.records.get(rootSlot);

  assert.equal(await first.get(root.profileId), null);
  assert.deepEqual(credentials.writes, [rootSlot]);
  const created = await first.create(root.profileId);
  const publicBytes = Buffer.from(created.deviceKey, 'base64url');
  assert.deepEqual(Object.keys(created).sort(), ['deviceId', 'deviceKey', 'profileId']);
  assert.ok(Object.isFrozen(created));
  assert.equal(publicBytes.length, 32);
  assert.equal(publicBytes.toString('base64url'), created.deviceKey);
  assert.equal(created.deviceId, createHash('sha256').update(publicBytes).digest('hex'));
  assert.equal(created.profileId, root.profileId);
  assert.notEqual(created.deviceKey, root.profileKey);

  const reopened = open();
  assert.deepEqual(await reopened.get(root.profileId), created);
  assert.deepEqual(await reopened.create(root.profileId), created);
  assert.deepEqual(credentials.writes, [rootSlot, deviceSlot(root.profileId)]);
  assert.equal(credentials.records.get(rootSlot), originalRoot);
  assert.equal(credentials.records.get(communitySlot), 'fixture Community identity');

  const { frame, ...input } = syntheticChallenge(t, created);
  const proof = await reopened.signRelayChallenge(input);
  assert.deepEqual(Object.keys(proof).sort(), ['nonce', 'signature']);
  assert.equal(proof.nonce, input.challenge.nonce);
  const signature = Buffer.from(proof.signature, 'base64url');
  assert.ok(verify(null, frame, publicVerifier(created.deviceKey), signature));
  assert.equal(verify(null, frame, publicVerifier(root.profileKey), signature), false);
  assert.deepEqual(credentials.writes, [rootSlot, deviceSlot(root.profileId)]);
});

test('concurrent aliases and read share one persisted device key', { timeout: 3000 }, async () => {
  const { credentials, open, device } = deviceFixture();
  const entering = Promise.withResolvers();
  const saving = Promise.withResolvers();
  credentials.beforeSave = async () => {
    entering.resolve();
    await saving.promise;
  };
  const first = device.create(profileId);
  await entering.promise;
  const second = open().create(profileId);
  const third = device.create(profileId);
  const read = open().get(profileId);
  saving.resolve();
  const [key, ...others] = await Promise.all([first, second, third, read]);
  for (const other of others) assert.deepEqual(other, key);
  assert.deepEqual(credentials.writes, [deviceSlot(profileId)]);
});

test('device slots reject inactive, changed or malformed profile scopes', async () => {
  const { active, credentials, device } = deviceFixture();
  const original = await device.create(profileId);
  for (const id of [anotherProfile, profileId + '\n', profileId.slice(1)]) {
    await assert.rejects(device.get(id), profileMismatch);
    await assert.rejects(device.create(id), profileMismatch);
    await assert.rejects(device.signRelayChallenge({ expected: { profileId: id } }), profileMismatch);
  }
  active.id = null;
  await assert.rejects(device.get(profileId), profileMismatch);
  active.id = profileId;
  credentials.beforeLoad = () => { active.id = anotherProfile; };
  await assert.rejects(device.get(profileId), profileMismatch);
  credentials.beforeLoad = undefined;
  const second = await device.create(anotherProfile);
  assert.notEqual(second.deviceKey, original.deviceKey);
  await assert.rejects(device.get(profileId), profileMismatch);
  assert.deepEqual(credentials.writes, [deviceSlot(profileId), deviceSlot(anotherProfile)]);
});

test('signing a missing or corrupt record never creates or overwrites it', async () => {
  const { credentials, device } = deviceFixture();
  const expected = { profileId };
  await assert.rejects(device.signRelayChallenge({ expected }), { code: 'FRIENDS_DEVICE_REQUIRED' });
  assert.deepEqual(credentials.writes, []);

  const slot = deviceSlot(profileId);
  const corruptions = ['', 'not-json', JSON.stringify({ version: 1, profileId, privateKey: 'not-der' })];
  const key = generateKeyPairSync('x25519').privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64url');
  corruptions.push(JSON.stringify({ version: 1, profileId, privateKey: key }));
  const foreign = generateKeyPairSync('ed25519').privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64url');
  corruptions.push(JSON.stringify({ version: 1, profileId: anotherProfile, privateKey: foreign }));
  corruptions.push(JSON.stringify({ version: 1, profileId, privateKey: foreign, unexpected: true }));
  for (const raw of corruptions) {
    credentials.records.set(slot, raw);
    await assert.rejects(device.get(profileId), invalidKey);
    await assert.rejects(device.create(profileId), invalidKey);
    await assert.rejects(device.signRelayChallenge({ expected }), invalidKey);
    assert.equal(credentials.records.get(slot), raw);
  }
  assert.deepEqual(credentials.writes, []);
});

test('protected read refusal and a lost save acknowledgement do not replace the device key', async () => {
  const { credentials, open, device } = deviceFixture();
  const denied = { code: 'SECURE_STORAGE_UNAVAILABLE' };
  credentials.beforeLoad = () => { throw Object.assign(new Error('fixture denied storage'), denied); };
  await assert.rejects(device.get(profileId), denied);
  await assert.rejects(device.create(profileId), denied);
  await assert.rejects(device.signRelayChallenge({ expected: { profileId } }), denied);
  assert.deepEqual(credentials.writes, []);
  credentials.beforeLoad = undefined;

  credentials.afterSave = () => { throw new Error('fixture lost save reply'); };
  await assert.rejects(device.create(profileId), /fixture lost save reply/);
  credentials.afterSave = undefined;
  const saved = credentials.records.get(deviceSlot(profileId));
  assert.deepEqual(await open().create(profileId), await device.get(profileId));
  assert.equal(credentials.records.get(deviceSlot(profileId)), saved);
  assert.deepEqual(credentials.writes, [deviceSlot(profileId)]);
});

test('delegated signing binds the chosen device and snapshots the challenge before loading credentials', async t => {
  const { credentials, device } = deviceFixture();
  const identity = await device.create(profileId);
  const { frame, ...input } = syntheticChallenge(t, identity);
  await assert.rejects(device.signRelayChallenge({ ...input, maxChallengeMs: 499 }), { code: 'DM_RELAY_CHALLENGE_DENIED' });
  const substitutedID = 'a'.repeat(64);
  await assert.rejects(device.signRelayChallenge({ ...input,
    expected: { ...input.expected, deviceId: substitutedID }, challenge: { ...input.challenge, deviceId: substitutedID },
  }), { code: 'DM_RELAY_CHALLENGE_DENIED' });
  const nonce = input.challenge.nonce;
  credentials.beforeLoad = () => {
    input.expected.rosterHead = substitutedID;
    input.challenge.rosterHead = substitutedID;
    input.challenge.nonce = substitutedID;
  };
  const proof = await device.signRelayChallenge(input);
  assert.equal(proof.nonce, nonce);
  assert.ok(verify(null, frame, publicVerifier(identity.deviceKey), Buffer.from(proof.signature, 'base64url')));
});
