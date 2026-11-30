import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync } from 'node:crypto';
import { mkdtemp, readdir, rmdir, unlink } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import test from 'node:test';
import binding from '../electron/dm-signal-binding.cjs';
import delivery from '../electron/dm-message-delivery.cjs';
import readReceipt from '../electron/dm-read-receipt.cjs';
import outbox from '../electron/dm-read-receipt-outbox.cjs';
import nativeRoute from '../electron/friends-native-read-receipt-route.cjs';
import capability from '../electron/friends-read-receipt-capability.cjs';
import transactional from '../electron/dm-transactional-state.cjs';

const { processNativeReadReceiptRoute } = nativeRoute;
const { signFriendsReadReceiptCapability } = capability;
const { createDMSignalBinding, provisionDMSignalIdentity, provisionDMSignalPreKeys } = binding;
const { DMTransactionalState } = transactional;
const id = digit => digit.repeat(64);
const hash = value => createHash('sha256').update(value).digest('hex');
const require = createRequire(import.meta.url);
const nativePath = process.env.PAWTALK_TEST_DM_STORAGE_NATIVE;
const signalPath = process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE;

test('legacy mailbox, wrong device and cancelled route produce no read-receipt effects', async () => {
  const never = () => assert.fail('unsupported or stale route caused an effect');
  const supported = { supportsReadReceiptCapability: true, publishReadReceiptCapability: never, getReadReceiptCapability: never };
  const storage = { transaction: never, delivery: never };
  const signal = new AbortController().signal;
  for (const lease of [
    { mailbox: {} },
    { mailbox: supported, context: {}, requireCurrent: () => true },
    { mailbox: supported, context: { peerProfileId: id('1'), peerDeviceId: id('2') },
      peerDevice: { peerProfileId: id('1'), deviceId: id('3') }, pin: 'pin', requireCurrent: () => true,
      issueReadReceiptCapability: never, verifyPair: never },
  ]) assert.equal(await processNativeReadReceiptRoute({ lease, storage, progress: {}, signal, clock: () => 123 }), undefined);
  assert.equal(await processNativeReadReceiptRoute({ lease: {
    mailbox: supported, context: { peerProfileId: id('1'), peerDeviceId: id('2') },
    peerDevice: { peerProfileId: id('1'), deviceId: id('2') }, pin: 'pin', requireCurrent: never,
    issueReadReceiptCapability: never, verifyPair: never,
  }, storage, progress: {}, signal: AbortSignal.abort(), clock: () => 123 }), undefined);
});

async function openNativeFixture(t, api, native) {
  const directory = await mkdtemp(join(tmpdir(), 'pawtalk-native-read-route-'));
  const databases = [];
  t.after(async () => {
    for (const database of databases) await database.close();
    for (const name of await readdir(directory)) await unlink(join(directory, name));
    await rmdir(directory);
  });
  const now = 1_800_000_000_000;
  const friendSinceMs = now - 1;
  const expiresAtMs = now + 60_000;
  const route = { origin: 'https://fixture.invalid', relayId: id('a'), generationId: id('b'), tlsFingerprint: id('c') };
  const routeBinding = { digest: id('d'), sendRevision: 7, receiveRevision: 8 };
  function device(digit, registrationId) {
    const signing = generateKeyPairSync('ed25519');
    const deviceKey = signing.publicKey.export({ format: 'jwk' }).x;
    const local = { profileId: id(digit), deviceId: hash(Buffer.from(deviceKey, 'base64url')), registrationId };
    const identity = api.PrivateKey.generate();
    const database = new DMTransactionalState(native.open(join(directory, digit + '.db'), Buffer.alloc(32, registrationId), 'initialize'),
      local.profileId);
    databases.push(database);
    return { local, identity, database, deviceKey, devicePrivateKey: signing.privateKey, rosterHead: id(digit === '1' ? '5' : '6') };
  }
  const sender = device('1', 42);
  const recipient = device('2', 43);
  const sibling = device('3', 44);
  const senderKey = sender.identity.getPublicKey();
  const recipientKey = recipient.identity.getPublicKey();
  const pin = Buffer.from(senderKey.serialize()).toString('base64url');
  const recipientPin = Buffer.from(recipientKey.serialize()).toString('base64url');
  const senderBind = createDMSignalBinding({ api, local: sender.local, peer: { ...recipient.local, publicKey: recipientKey } });
  const recipientBind = createDMSignalBinding({ api, local: recipient.local, peer: { ...sender.local, publicKey: senderKey } });

  const ec = api.PrivateKey.generate();
  const signed = api.PrivateKey.generate();
  const pq = api.KEMKeyPair.generate();
  const signedSignature = recipient.identity.sign(signed.getPublicKey().serialize());
  const pqSignature = recipient.identity.sign(pq.getPublicKey().serialize());
  const bundle = api.PreKeyBundle.new(recipient.local.registrationId, 1, 21, ec.getPublicKey(), 22, signed.getPublicKey(),
    signedSignature, recipientKey, 23, pq.getPublicKey(), pqSignature);

  await sender.database.transaction(tx => provisionDMSignalIdentity(tx, sender.local, sender.identity));
  await recipient.database.transaction(async tx => {
    await provisionDMSignalIdentity(tx, recipient.local, recipient.identity);
    await provisionDMSignalPreKeys(tx, recipient.local, {
      ec: api.PreKeyRecord.new(21, ec.getPublicKey(), ec),
      signed: api.SignedPreKeyRecord.new(22, now, signed.getPublicKey(), signed, signedSignature),
      kyber: api.KyberPreKeyRecord.new(23, now, pq, pqSignature),
    });
  });
  const original = { senderProfileId: sender.local.profileId, senderDeviceId: sender.local.deviceId,
    recipientProfileId: recipient.local.profileId, recipientDeviceId: recipient.local.deviceId, envelopeId: id('7') };
  const bootstrap = { ...original, envelopeId: id('8') };
  const initial = await sender.database.transaction(async tx => {
    const crypto = senderBind(tx);
    await crypto.prepareSession(bundle);
    return crypto.encryptMessage(bootstrap, Buffer.from('bootstrap'));
  });
  assert.equal(initial[0], api.CiphertextMessageType.PreKey);
  const bootstrapReceipt = await recipient.database.transaction(async tx => {
    const crypto = recipientBind(tx);
    assert.equal(Buffer.from(await crypto.decryptMessage(bootstrap, initial)).toString(), 'bootstrap');
    return crypto.encryptReceipt(bootstrap, Buffer.from('bootstrap receipt'));
  });
  await sender.database.transaction(async tx =>
    assert.equal(Buffer.from(await senderBind(tx).decryptReceipt(bootstrap, bootstrapReceipt)).toString(), 'bootstrap receipt'));

  const messageId = id('9');
  const text = 'Current established conversation text';
  const originalPacket = await sender.database.transaction(tx => senderBind(tx).encryptMessage(original,
    delivery.encodeDMText(original, messageId, text), { requireWhisper: true }));
  const evidence = { messageId, ciphertextDigest: hash(originalPacket) };
  await recipient.database.transaction(async tx => {
    const crypto = recipientBind(tx);
    assert.deepEqual(await crypto.decryptMessage(original, originalPacket), delivery.encodeDMText(original, messageId, text));
    const receipt = await crypto.encryptReceipt(original, delivery.encodeDMReceipt(original, evidence.ciphertextDigest));
    await tx.saveIncoming(original, { messageId, digest: evidence.ciphertextDigest, receipt, text,
      readReceiptContext: { friendSinceMs, expiresAtMs } });
  });

  const address = readReceipt.dmReadReceiptAddress(original, evidence);
  const localProof = signFriendsReadReceiptCapability({ profileId: recipient.local.profileId, deviceId: recipient.local.deviceId,
    devicePrivateKey: recipient.devicePrivateKey, rosterHead: recipient.rosterHead, signalPublicKey: recipientPin,
    relayId: route.relayId, generationId: route.generationId, issuedAtMs: now, expiresAtMs: expiresAtMs - 500 });
  function peerProof(device, changes = {}) {
    return signFriendsReadReceiptCapability({ profileId: sender.local.profileId, deviceId: device.local.deviceId,
      devicePrivateKey: device.devicePrivateKey, rosterHead: sender.rosterHead, signalPublicKey: pin,
      relayId: route.relayId, generationId: route.generationId, issuedAtMs: now, expiresAtMs: expiresAtMs - 1000, ...changes });
  }
  return { sender, recipient, sibling, senderBind, original, evidence, address, route, routeBinding, now, expiresAtMs,
    friendSinceMs, localProof, peerProof, pin };
}

test('native route checks local read and exact signed peer before staging a real Whisper receipt in SQLCipher',
  { skip: !nativePath || !signalPath }, async t => {
    const api = require(signalPath);
    const native = require(nativePath);
    const f = await openNativeFixture(t, api, native);
    const { now, expiresAtMs, friendSinceMs, sender, recipient, original, route, routeBinding, address, pin, localProof } = f;
    const controller = new AbortController();
    const progress = {};
    let peerProof;
    let pairCurrent = true;
    let current = true;
    let revokeBeforeRead = false;
    const published = [];
    const requested = [];
    let submitAttempts = 0;
    const lease = {
      context: { localProfileId: recipient.local.profileId, localDeviceId: recipient.local.deviceId,
        peerProfileId: sender.local.profileId, peerDeviceId: sender.local.deviceId, friendSinceMs, route },
      pin, routeBinding, expiresAtMs,
      peerDevice: { peerProfileId: sender.local.profileId, deviceId: sender.local.deviceId, deviceKey: sender.deviceKey,
        rosterHead: sender.rosterHead, expiresAtMs },
      requireCurrent: () => current,
      verifyPair: async tx => {
        // This callback runs within the real storage transaction on each guarded read.
        assert.equal(typeof tx.getState, 'function');
        return pairCurrent;
      },
      withCurrent: callback => callback(),
      issueReadReceiptCapability: async ({ requireRoute }) => requireRoute() ? localProof : null,
      mailbox: {
        supportsReadReceiptCapability: true,
        async publishReadReceiptCapability(input, guard) {
          await guard.withSend(() => published.push(input));
        },
        async getReadReceiptCapability(input, guard) {
          if (revokeBeforeRead) pairCurrent = false;
          let handedOff = false;
          await guard.withSend(() => {
            handedOff = true;
            requested.push(input);
          });
          return handedOff ? peerProof : null;
        },
        submit() { submitAttempts++; },
      },
    };
    const storage = recipient.database;
    const process = () => processNativeReadReceiptRoute({ api, lease, storage, progress, signal: controller.signal,
      clock: () => now });
    const pending = () => outbox.listStagedDMReadReceipts({ storage,
      senderProfileId: recipient.local.profileId, senderDeviceId: recipient.local.deviceId, nowMs: now });

    await process();
    assert.deepEqual(published, [{ proof: localProof }]);
    assert.deepEqual(requested, [], 'unread local text did not disclose a peer capability lookup');
    assert.deepEqual((await pending()).items, []);
    await storage.transaction(tx => tx.markIncomingRead({ profileId: recipient.local.profileId, peerId: sender.local.profileId,
      through: 1, readReceiptFriendSinceMs: friendSinceMs }));

    for (const wrong of [null, f.peerProof(f.sibling), f.peerProof(sender, { generationId: id('f') }),
      f.peerProof(sender, { signalPublicKey: localProof.signalPublicKey }),
      f.peerProof(sender, { rosterHead: id('f') })]) {
      peerProof = wrong;
      await process();
      assert.deepEqual((await pending()).items, []);
    }
    assert.deepEqual(requested, Array(5).fill({ digest: routeBinding.digest }));
    peerProof = f.peerProof(sender);
    revokeBeforeRead = true;
    await process();
    assert.equal(requested.length, 5, 'pair loss between page read and network handoff did not disclose a lookup');
    assert.deepEqual((await pending()).items, []);
    revokeBeforeRead = false;
    pairCurrent = true;

    await process();
    assert.deepEqual((await pending()).items, [{ address, expiresAtMs: peerProof.expiresAtMs }]);
    assert.deepEqual(published, [{ proof: localProof }], 'capability was republished while its deadline remained fresh');
    const key = [address.senderProfileId, address.senderDeviceId, address.recipientProfileId,
      address.recipientDeviceId, address.envelopeId].join('.');
    const record = await storage.transaction(tx => tx.getState('dm-read-receipt-outbox', key));
    const wire = Buffer.from(JSON.parse(record).wire, 'base64url');
    assert.equal(wire[0], api.CiphertextMessageType.Whisper);
    await sender.database.transaction(async tx => {
      const plaintext = await f.senderBind(tx).decryptMessage(address, wire);
      assert.deepEqual(readReceipt.decodeDMReadReceipt(address, plaintext), { original, ...f.evidence });
    });
    await process();
    assert.deepEqual(await storage.transaction(tx => tx.getState('dm-read-receipt-outbox', key)), record,
      'retry modified the durable ciphertext');
    current = false;
    const probes = requested.length;
    assert.equal(await process(), undefined);
    assert.equal(requested.length, probes);
    assert.equal(submitAttempts, 0, 'the unauthenticated fixture reached a wire submit');
  });
