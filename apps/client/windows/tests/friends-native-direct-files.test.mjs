import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { resolve } from 'node:path';
import test from 'node:test';
import nativeFiles from '../electron/friends-native-direct-files.cjs';
import deviceCapabilities from '../electron/friends-read-receipt-capability.cjs';

const { createNativeFriendsDirectFiles } = nativeFiles;
const { signFriendsFileGalleryCapability, signFriendsReadReceiptCapability } = deviceCapabilities;
const id = value => value.repeat(64);
const at = 1_800_000_000_000;
const route = Object.freeze({ origin: 'https://relay.pawtalk.net', relayId: id('1'), generationId: id('2'), tlsFingerprint: id('3') });
const sender = { profileId: id('4'), deviceId: id('5') };
const recipient = { profileId: id('6'), deviceId: id('7') };
const digest = id('8');

class PublicKey {
  constructor(bytes) { this.bytes = bytes; }
  serialize() { return this.bytes; }
  static deserialize(bytes) { return new this(bytes); }
}

function fixture(t, local = sender, peer = recipient, sendRevision = 17, receiveRevision = 21, acceptRecoveryRequests = false,
  gallery = {}) {
  const control = new AbortController();
  const defaultPin = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 3)]).toString('base64url');
  const localRosterHead = id('b');
  const state = { time: at, allowed: true, authorized: true, current: true, digest, route, sendRevision, receiveRevision, pairRevision: 2,
    peerDevice: gallery.peerDevice, peerDeviceCount: gallery.peerDeviceCount, rosterHeld: false, rosterValid: true, pairValid: true, missingDevice: undefined,
    mutateLease: value => value };
  const calls = [];
  const media = resolve('protected-fixture', 'media');
  const routeWithPin = { origin: route.origin, expected: { profileId: local.profileId, deviceId: local.deviceId,
    fingerprint: route.tlsFingerprint, relayId: route.relayId, generationId: route.generationId, rosterHead: id('d'), scopes: 12 },
    async signChallenge() { assert.fail('fresh handshake options may not be used by the local adapter'); },
    withHandshakeSend: work => work() };
  const mailbox = { supportsAttachmentReferences: true, supportsAttachmentResume: true };
  let guarded = false;
  const release = t.mock.fn();
  function lease(member = state.peerDevice) {
    return { context: { localProfileId: local.profileId, localDeviceId: local.deviceId, peerProfileId: peer.profileId,
      peerDeviceId: member?.deviceId ?? peer.deviceId, route: state.route, pairRevision: state.pairRevision, friendSinceMs: at - 100,
      selectionRevision: 1 },
    routeBinding: { digest: state.digest, sendRevision: state.sendRevision, receiveRevision: state.receiveRevision },
    pin: member?.pin ?? defaultPin, expiresAtMs: at + 45_000, attachmentDeadlineMs: at + 45_000, localRosterHead,
    peerDevice: member, peerDeviceCount: state.peerDeviceCount,
    mailbox, transferOptions: routeWithPin, requireCurrent: () => state.current,
    verifyPair() { assert.equal(guarded, true); return state.pairValid; }, async withCurrent(work) {
      if (!state.current || !state.authorized) return null;
      assert.equal(guarded, false);
      guarded = true;
      try { return await work(); } finally { guarded = false; }
    }, release };
  }
  const native = createNativeFriendsDirectFiles({ api: { PublicKey, ProtocolAddress: { new() { return {}; } } },
    devices: { get: async profileId => profileId === local.profileId ? local : null },
    async acquireRoute(input) {
      assert.equal(state.rosterHeld, false, 'route lookup must not reenter held roster authority');
      calls.push(input);
      if (state.missingDevice && state.missingDevice === input.peerDeviceId) return null;
      const member = gallery.siblings?.find(item => item.deviceId === input.peerDeviceId);
      return state.mutateLease({ ...lease(member), ...(input.localOnly && { mailbox: undefined, transferOptions: undefined }) });
    }, ...((gallery.readGalleryCapability || gallery.relayGalleryCapability) && { async withGalleryRecipients(input, work) {
      assert.equal(input.expectedPairRevision, state.pairRevision);
      assert.equal(input.peerId, peer.profileId);
      state.rosterHeld = true;
      try {
        return await work({ localDeviceId: local.deviceId, localRosterHead, rosterHead: state.peerDevice.rosterHead, route: state.route,
          selectionRevision: 1, friendSinceMs: at - 100, requireCurrent: () => input.requireCurrent(),
          verifyTargets: () => state.rosterValid && state.rosterHeld,
          targets: [state.peerDevice, ...(gallery.siblings ?? [])].map(member => ({ peerDeviceId: member.deviceId,
            pin: member.pin ?? defaultPin, expiresAtMs: at + 45_000,
            routeBinding: { digest: state.digest, sendRevision: state.sendRevision, receiveRevision: state.receiveRevision } })),
        });
      } finally { state.rosterHeld = false; }
    } }),
    attachments: { fileTTL: 30_000, acceptRecoveryRequests, directory: profileId => profileId === local.profileId ? media : null,
      readGalleryCapability: gallery.readGalleryCapability, relayGalleryCapability: gallery.relayGalleryCapability,
      supportsPeer(scope) {
        assert.ok([peer.deviceId, ...(gallery.siblings ?? []).map(member => member.deviceId)].includes(scope.peerDeviceId));
        assert.deepEqual(scope, { localProfileId: local.profileId, localDeviceId: local.deviceId,
          peerProfileId: peer.profileId, peerDeviceId: scope.peerDeviceId, route: state.route, consentDigest: state.digest });
        return state.allowed;
      } }, clock: () => state.time });
  const storage = { transaction: work => work({ async getState(namespace, key) {
    assert.equal(guarded, true);
    assert.equal(key, `${local.profileId}.${local.deviceId}`);
    if (namespace === 'identity-local') return Buffer.of(54);
    assert.equal(namespace, 'identity-registration');
    return Buffer.from([0, 0, 0, 2]);
  } }) };
  const common = { profileId: local.profileId, peerId: peer.profileId, signal: control.signal, requireCurrent: () => !control.signal.aborted };
  return { native, calls, state, control, release, routeWithPin, mailbox, media,
    enqueue: () => native.fileOutbox.authorizeLocal({ ...common, expectedPairRevision: 2, friendSinceMs: at - 100 }),
    targets: (originAuthorization, peerDeviceId, gallery) => native.fileOutbox.resolveTargets({ ...common, storage,
      deviceId: local.deviceId, pairRevision: 2, originAuthorization, peerDeviceId, gallery }),
    receive: () => native.incoming({ ...common, lease: lease(), deviceId: local.deviceId, peerDeviceId: peer.deviceId }) };
}

test('native file enqueue is offline, guarded and restricted to the exact current selection and capability', async t => {
  const f = fixture(t);
  assert.equal(await f.native.fileOutbox.getDeviceId({ profileId: sender.profileId }), sender.deviceId);
  const local = await f.enqueue();
  assert.equal(f.calls.length, 1);
  assert.equal(f.calls[0].localOnly, true);
  assert.equal(local.deviceId, sender.deviceId);
  assert.match(local.originAuthorization, /^[0-9a-f]{64}$/);
  await local.withCurrent(() => assert.equal(local.requireCurrent(), true));
  f.state.authorized = false;
  assert.equal(await local.withCurrent(() => assert.fail('stale selection wrote file intent')), null);
  f.state.authorized = true;
  f.state.allowed = false;
  assert.equal(local.requireCurrent(), false);
  assert.equal(await f.enqueue(), null);
  f.state.allowed = true;
  f.state.pairRevision++;
  assert.equal(await f.enqueue(), null);
  await local.release();
  await local.release();
  assert.equal(local.requireCurrent(), false);
  assert.equal(f.release.mock.callCount(), 3);
});

test('native file sender and receiver agree on exact directional authorization and check both capability sources', async t => {
  const a = fixture(t);
  const b = fixture(t, recipient, sender, 21, 17);
  const local = await a.enqueue();
  const targets = await a.targets(local.originAuthorization);
  const incoming = b.receive();
  assert.equal(targets.length, 1);
  const [target] = targets;
  assert.equal(target.deviceId, recipient.deviceId);
  assert.equal(target.relay, a.routeWithPin);
  assert.equal(target.expiresAtMs, at + 30_000);
  assert.equal(incoming.directory, b.media);
  assert.equal(target.routeRevision, 17);
  assert.equal(incoming.routeRevision, target.routeRevision);
  assert.equal(incoming.originAuthorization, local.originAuthorization);
  assert.equal(incoming.recipientAuthorization, target.recipientAuthorization);
  assert.notEqual(incoming.originAuthorization, incoming.recipientAuthorization);
  await target.release();
  assert.equal(target.requireCurrent(), false);

  b.state.allowed = false;
  assert.equal(b.receive(), null);
  assert.equal(incoming.mayReceive(), false);
  a.mailbox.supportsAttachmentResume = false;
  assert.equal(await a.targets(local.originAuthorization), null);
  a.mailbox.supportsAttachmentResume = true;
  a.routeWithPin.expected.fingerprint = id('e');
  assert.equal(await a.targets(local.originAuthorization), null);
});

test('a recovery route must authorize the exact requesting device', async t => {
  const f = fixture(t);
  const local = await f.enqueue();
  await local.release();
  assert.equal(await f.targets(local.originAuthorization, id('f')), null);
  assert.equal(f.calls.at(-1).peerDeviceId, id('f'));
  const [target] = await f.targets(local.originAuthorization, recipient.deviceId);
  assert.equal(f.calls.at(-1).peerDeviceId, recipient.deviceId);
  assert.equal(target.deviceId, recipient.deviceId);
  await target.release();
});

test('a gallery needs the complete verified roster and a live, exact signed gallery capability', async t => {
  const { privateKey: devicePrivateKey, publicKey } = generateKeyPairSync('ed25519');
  const deviceKey = publicKey.export({ format: 'jwk' }).x;
  const deviceId = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
  const peer = { profileId: recipient.profileId, deviceId };
  const peerDevice = { peerProfileId: peer.profileId, deviceId, deviceKey, rosterHead: id('a'), expiresAtMs: at + 50_000 };
  let mode = 'gallery';
  let reads = 0;
  const f = fixture(t, sender, peer, 17, 21, false, { peerDevice, peerDeviceCount: 1, async readGalleryCapability(scope) {
    reads++;
    const { requireCurrent, signalPublicKey, signal, ...selected } = scope;
    assert.deepEqual(selected, { localProfileId: sender.profileId, localDeviceId: sender.deviceId, peerProfileId: peer.profileId,
      peerDeviceId: deviceId, peerRosterHead: peerDevice.rosterHead, route, consentDigest: digest, routeRevision: 17,
      expiresAtMs: at + 45_000 });
    assert.equal(signal, f.control.signal);
    assert.equal(requireCurrent(), true);
    const issuedAtMs = mode === 'renewed' ? at + 20_000 : at;
    const fields = { profileId: peer.profileId, deviceId, rosterHead: peerDevice.rosterHead, signalPublicKey, relayId: route.relayId,
      generationId: mode === 'wrong-generation' ? id('0') : route.generationId, issuedAtMs, expiresAtMs: issuedAtMs + 20_000,
      devicePrivateKey };
    if (mode === 'legacy') return signFriendsReadReceiptCapability(fields);
    if (mode === 'flag') return true;
    if (mode === 'revoked') f.state.current = false;
    return signFriendsFileGalleryCapability(fields);
  } });
  const local = await f.enqueue();
  await local.release();
  const ordinary = await f.targets(local.originAuthorization);
  assert.equal(ordinary[0].supportsGallery, undefined);
  await ordinary[0].release();
  assert.equal(reads, 0, 'ordinary v3 uses no new capability exchange');

  f.state.peerDeviceCount = 2;
  assert.equal(await f.targets(local.originAuthorization, undefined, true), null);
  assert.equal(reads, 0, 'no partial singleton sends to a multi-device roster');
  f.state.peerDeviceCount = 1;
  for (const denied of ['flag', 'legacy', 'wrong-generation', 'revoked']) {
    mode = denied;
    const releases = f.release.mock.callCount();
    assert.equal(await f.targets(local.originAuthorization, undefined, true), null, denied);
    assert.equal(f.release.mock.callCount(), releases + 1);
    f.state.current = true;
  }
  mode = 'gallery';
  const [target] = await f.targets(local.originAuthorization, undefined, true);
  assert.equal(target.expiresAtMs, at + 30_000, 'the original packet keeps its ordinary deadline');
  assert.equal(target.supportsGallery(), true);
  f.state.time = at + 20_000;
  assert.equal(target.supportsGallery(), false, 'proof expires before the route lease');
  assert.equal(target.requireCurrent(), true, 'the underlying route remains eligible');
  assert.equal(await f.targets(local.originAuthorization, undefined, true), null, 'the stale proof cannot reopen a send target');
  f.state.time--;
  assert.equal(target.supportsGallery(), false, 'clock rollback cannot revive a held proof');
  await target.release();
  f.state.time = at + 20_000;
  mode = 'renewed';
  const [renewed] = await f.targets(local.originAuthorization, undefined, true);
  assert.equal(renewed.supportsGallery(), true);
  assert.equal(renewed.recipientAuthorization, target.recipientAuthorization, 'renewal keeps the live addressed attempt binding');
  assert.equal(renewed.routeRevision, target.routeRevision);
  assert.ok(f.state.time < target.expiresAtMs, 'the original attempt can still be resumed using the renewed proof');
  await renewed.release();
});

test('the receive adapter supplies its own sealed-file authority only for enabled recovery', async t => {
  const disabled = fixture(t);
  assert.equal(disabled.receive().recoveryOriginAuthorization, undefined);
  const enabled = fixture(t, sender, recipient, 17, 21, true);
  const local = await enabled.enqueue();
  const incoming = enabled.receive();
  assert.equal(incoming.recoveryOriginAuthorization, local.originAuthorization);
  assert.notEqual(incoming.recoveryOriginAuthorization, incoming.originAuthorization);
  enabled.state.current = false;
  assert.equal(incoming.mayReceive(), false);
  assert.equal(enabled.receive(), null);
  await local.release();
});

test('qualified gallery looks up an exact signed proof only under the current direct pair', async t => {
  const { privateKey: devicePrivateKey, publicKey } = generateKeyPairSync('ed25519');
  const deviceKey = publicKey.export({ format: 'jwk' }).x;
  const deviceId = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
  const peer = { profileId: recipient.profileId, deviceId };
  const peerDevice = { peerProfileId: peer.profileId, deviceId, deviceKey, rosterHead: id('a'), expiresAtMs: at + 50_000 };
  const f = fixture(t, sender, peer, 17, 21, false, { peerDevice, peerDeviceCount: 1, relayGalleryCapability: true,
    readGalleryCapability: () => assert.fail('explicit Relay exchange cannot fall back to another proof source') });
  const signalPublicKey = Buffer.concat([Buffer.of(5), Buffer.alloc(32, 3)]).toString('base64url');
  const proof = signFriendsFileGalleryCapability({ profileId: peer.profileId, deviceId, rosterHead: peerDevice.rosterHead,
    signalPublicKey, relayId: route.relayId, generationId: route.generationId, issuedAtMs: at,
    expiresAtMs: at + 20_000, devicePrivateKey });
  let wireCalls = 0;
  let response = proof;
  f.mailbox.getFileGalleryCapability = async (input, guard) => {
    assert.deepEqual(input, { digest, peerProfileId: peer.profileId, peerDeviceId: deviceId, peerRosterHead: peerDevice.rosterHead });
    assert.equal(guard.signal, f.control.signal);
    let result = null;
    await guard.withSend(() => { wireCalls++; result = response; });
    return result;
  };
  const local = await f.enqueue();
  const load = () => f.targets(local.originAuthorization, undefined, true);
  await local.release();
  assert.equal(await load(), null, 'older relay stays unavailable');
  f.mailbox.supportsFileGalleryCapability = true;
  f.state.pairValid = false;
  assert.equal(await load(), null);
  assert.equal(wireCalls, 0);
  f.state.pairValid = true;
  const [target] = await load();
  assert.equal(target.supportsGallery(), true);
  await target.release();
  response = { ...proof, signature: Buffer.alloc(64).toString('base64url') };
  assert.equal(await load(), null);
  assert.equal(wireCalls, 2);
});

test('gallery routing rejects missing siblings, changed exact leases, and mixed protocol support without returning a partial set', async t => {
  const rosterHead = id('c');
  function member() {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const deviceKey = publicKey.export({ format: 'jwk' }).x;
    const deviceId = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
    return { peerProfileId: recipient.profileId, deviceId, deviceKey, rosterHead, expiresAtMs: at + 50_000, privateKey };
  }
  const a = member(), b = member();
  const signers = new Map([[a.deviceId, a.privateKey], [b.deviceId, b.privateKey]]);
  let unsupported;
  const seen = [];
  const f = fixture(t, sender, { profileId: recipient.profileId, deviceId: a.deviceId }, 17, 21, false, {
    peerDevice: a, peerDeviceCount: 2, siblings: [b],
    readGalleryCapability({ peerDeviceId, peerRosterHead, signalPublicKey, route: proofRoute }) {
      seen.push(peerDeviceId);
      if (peerDeviceId === unsupported) return null;
      return signFriendsFileGalleryCapability({ profileId: recipient.profileId, deviceId: peerDeviceId, rosterHead: peerRosterHead,
        signalPublicKey, relayId: proofRoute.relayId, generationId: proofRoute.generationId, issuedAtMs: at, expiresAtMs: at + 20_000,
        devicePrivateKey: signers.get(peerDeviceId) });
    },
  });
  const local = await f.enqueue();
  await local.release();
  const resolveGallery = (peerDeviceId) => f.targets(local.originAuthorization, peerDeviceId, true);
  f.state.rosterValid = false;
  assert.equal(await resolveGallery(), null);
  assert.deepEqual(seen, [], 'invalid protected snapshot never opens transport or reads a proof');
  f.state.rosterValid = true;
  f.state.missingDevice = b.deviceId;
  let releases = f.release.mock.callCount();
  assert.equal(await resolveGallery(), null);
  assert.equal(f.release.mock.callCount(), releases + 1, 'release the first held route when its sibling is missing');
  f.state.missingDevice = undefined;

  for (const change of [
    lease => ({ ...lease, localRosterHead: id('d') }),
    lease => ({ ...lease, peerDevice: { ...lease.peerDevice, rosterHead: id('d') } }),
    lease => ({ ...lease, context: { ...lease.context, selectionRevision: 2 } }),
    lease => ({ ...lease, context: { ...lease.context, friendSinceMs: at - 101 } }),
    lease => ({ ...lease, routeBinding: { ...lease.routeBinding, receiveRevision: 22 } }),
    lease => ({ ...lease, pin: Buffer.concat([Buffer.of(5), Buffer.alloc(32, 4)]).toString('base64url') }),
    lease => ({ ...lease, peerDeviceCount: 3 }),
  ]) {
    f.state.mutateLease = lease => lease.context.peerDeviceId === b.deviceId ? change(lease) : lease;
    releases = f.release.mock.callCount();
    assert.equal(await resolveGallery(), null);
    assert.equal(f.release.mock.callCount(), releases + 2, 'release both leases on incompatible snapshots');
  }
  f.state.mutateLease = lease => lease;
  unsupported = b.deviceId;
  assert.equal(await resolveGallery(a.deviceId), null, 'addressed recovery cannot bypass proof of the complete roster');
  unsupported = undefined;
  assert.equal(await resolveGallery(id('d')), null, 'outdated recovery address cannot become a new audience');
  const targets = await resolveGallery(a.deviceId);
  assert.deepEqual(targets.map(target => target.deviceId), [a.deviceId, b.deviceId]);
  assert.ok(targets.every(target => target.supportsGallery()));
  await Promise.all(targets.map(target => target.release()));
  assert.ok(targets.every(target => !target.supportsGallery()));
});

test('a newly authorized Relay creates a fresh transport binding for the same sealed file and friendship', async t => {
  const f = fixture(t);
  const local = await f.enqueue();
  const [first] = await f.targets(local.originAuthorization);
  await first.release();
  f.state.allowed = false;
  f.state.route = { ...route, origin: 'https://other.pawtalk.net', generationId: id('9') };
  f.state.sendRevision++;
  f.state.digest = id('9');
  f.routeWithPin.origin = f.state.route.origin;
  f.routeWithPin.expected.generationId = f.state.route.generationId;
  assert.equal(await f.targets(local.originAuthorization), null);
  f.state.allowed = true;
  assert.equal((await f.enqueue()).originAuthorization, local.originAuthorization);
  const [next] = await f.targets(local.originAuthorization);
  assert.equal(next.relay.origin, f.state.route.origin);
  assert.notEqual(next.routeRevision, first.routeRevision);
  assert.notEqual(next.recipientAuthorization, first.recipientAuthorization);
  f.state.pairRevision++;
  assert.equal(await f.targets(local.originAuthorization), null);
  f.control.abort();
  assert.equal(next.requireCurrent(), false);
  assert.equal(await f.targets(local.originAuthorization), null);
});
