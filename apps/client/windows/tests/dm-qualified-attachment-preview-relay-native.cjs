'use strict';

const assert = require('node:assert/strict');
const { createHash, createPrivateKey, createPublicKey, randomBytes, sign, verify } = require('node:crypto');
const { createReadStream, readFileSync } = require('node:fs');
const fs = require('node:fs/promises');
const path = require('node:path');
const { app, nativeImage } = require('electron');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { initializeParty } = require('./dm-own-device-sync-native.cjs');
const { exchangeFixturePreKeys } = require('./dm-friends-fanout-relay-native.cjs');
const { fixtureTLS } = require('./dm-relay-roster-publication-client.cjs');
const { sealFriendsFile } = require('../electron/friends-file-crypto.cjs');
const { friendsFileAAD, buildFriendsFileManifest } = require('../electron/friends-file-manifest.cjs');
const { dmFileManifestDigest, dmFileCaptionDigest } = require('../electron/dm-file-envelope.cjs');
const { FriendsPairStore } = require('../electron/friends-pair-store.cjs');
const { createDMSignalBinding } = require('../electron/dm-signal-binding.cjs');
const { stageOutgoingDMFile, readStagedOutgoingDMFileFromTransaction } = require('../electron/dm-outgoing-file.cjs');
const { createDMIncomingFileReceiver, readStoredDMIncomingFile } = require('../electron/dm-incoming-file.cjs');
const { acceptDiscoveredDMEnvelope } = require('../electron/dm-message-delivery.cjs');
const { openRelayMailbox } = require('../electron/dm-relay-mailbox.cjs');
const { uploadResumableRelayAttachment } = require('../electron/dm-relay-attachment-upload.cjs');
const { persistReceivedFriendsFile, previewReceivedFriendsFile } = require('../electron/friends-received-file-store.cjs');
const { signFriendsFileGalleryCapability, verifyFriendsFileGalleryCapability } = require('../electron/friends-read-receipt-capability.cjs');

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const id = () => randomBytes(32).toString('hex');
const clock = () => Date.now();
const signal = AbortSignal.timeout(105_000);
const active = () => !signal.aborted;
const guard = { signal, withSend(start) { signal.throwIfAborted(); start(); } };
const caption = 'Квалификационная галерея 🐾';

async function party(input, name, api, native) {
  const { expected, deviceKey } = input.primary[name];
  const proof = name === 'sender' ? input.senderRoster : input.recipientRoster;
  const privateKey = createPrivateKey({ key: Buffer.from(deviceKey, 'base64'), format: 'der', type: 'pkcs8' });
  const device = { privateKey, deviceId: expected.deviceId, deviceKey: createPublicKey(privateKey).export({ format: 'jwk' }).x };
  const profile = { profileId: expected.profileId, profileKey: proof.root };
  const result = await initializeParty({ name, native, api, device, profile, proof, clock });
  assert.equal(result.rosterHead, expected.rosterHead);
  return { ...result, name, profile, privateKey, rosterProof: proof, async reopen() {
    await this.storage.close();
    this.storage = this.open('open');
  } };
}

async function seedFriendship(sender, recipient) {
  const { profileId: localProfileId } = sender.local;
  const { profileId: peerProfileId } = recipient.local;
  const now = clock();
  const pairs = new FriendsPairStore({ storage: sender.storage, localProfileId });
  const pair = { localProfileId, peerProfileId, blocked: false, closedThroughMs: 0, revision: 1, changedAtMs: now, friendSinceMs: now,
    requests: [{ requestId: id(), requestDigest: id(), senderProfileId: localProfileId, recipientProfileId: peerProfileId,
      issuedAtMs: now - 1, expiresAtMs: now + 60_000, status: 'accepted' }] };
  assert.equal(await pairs.compareAndSetPair(localProfileId, peerProfileId, null, { peerRoot: recipient.profile.profileKey, peerTrust: 'tofu', pair }), true);
}

function nativeStorage(api, local, peer) {
  return local.storage.delivery(createDMSignalBinding({ api, local: local.local, peer: { ...peer.local,
    publicKey: api.PublicKey.deserialize(Buffer.from(peer.proof.signalPublicKey, 'base64url')) } }));
}

async function sealMember(directory, sender, recipient, originAuthorization, index) {
  const bitmap = Buffer.alloc(96 * 64 * 4, index === 0 ? 23 : 215);
  for (let offset = 3; offset < bitmap.length; offset += 4) bitmap[offset] = 255;
  const image = nativeImage.createFromBitmap(bitmap, { width: 96, height: 64 });
  bitmap.fill(0);
  const original = image.toPNG();
  const jpeg = image.toJPEG(60);
  const sourcePath = path.join(directory, `original-${index}.png`);
  const sealedPath = path.join(directory, `sealed-${index}.bin`);
  const file = { fileId: id(), messageId: id(), originProfileId: sender.local.profileId, originDeviceId: sender.local.deviceId,
    originAuthorization, peerProfileId: recipient.local.profileId, plaintextBytes: original.length,
    kind: 'image', mediaType: 'image/png', originalName: path.basename(sourcePath) };
  await fs.writeFile(sourcePath, original, { flag: 'wx' });
  const source = await fs.open(sourcePath, 'r');
  const target = await fs.open(sealedPath, 'wx+');
  try {
    const sealed = await sealFriendsFile(source, target, { plaintextBytes: original.length, aad: friendsFileAAD(file), signal });
    try { return { manifest: buildFriendsFileManifest(file, sealed), original, jpeg, sealedPath }; }
    finally { sealed.key.fill(0); }
  } finally {
    await Promise.all([source.close(), target.close()]);
  }
}

function rosterDevice(party) {
  return { ...party.rosterProof.record.devices.find(entry => entry.deviceId === party.local.deviceId),
    expiresAtMs: party.rosterProof.record.expiresAtMs, peerProfileId: party.local.profileId, rosterHead: party.rosterHead };
}

// Test-only positive v5 support. The gallery proof is independently signed and
// exchanged over the current Relay. It has no authority to opt a device into v5.
function previewCapability({ sender, peer, relay, consent, routeRevision, expiresAtMs }) {
  const expected = relay[peer.name].expected;
  const frame = signatureFrame('pawtalk-fixture-qualified-attachment-preview-v5', sender.local.deviceId,
    expected.profileId, expected.deviceId, expected.rosterHead, peer.proof.signalPublicKey, expected.relayId,
    expected.generationId, consent.digest, String(routeRevision), String(expiresAtMs));
  const proof = peer.name === 'qualified' ? sign(null, frame, peer.privateKey) : undefined;
  const key = createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: rosterDevice(peer).deviceKey }, format: 'jwk' });
  return (address, reference) => !!proof && active() && clock() < expiresAtMs && verify(null, frame, key, proof) &&
    address.senderDeviceId === sender.local.deviceId && address.recipientProfileId === expected.profileId &&
    address.recipientDeviceId === expected.deviceId && reference.relayId === expected.relayId &&
    reference.generationId === expected.generationId && reference.routeRevision === routeRevision && reference.expiresAtMs === expiresAtMs;
}

function mailboxOptions(relay, name, party) {
  const origin = `https://preview-${name}.pawtalk.net`;
  const { expected } = relay[party.name];
  return { origin, expected, signal, openTLS: fixtureTLS(relay, origin, expected.fingerprint, { pinOnly: true }),
    signChallenge: challenge => party.devices.signRelayChallenge({ ...challenge, clock }), withHandshakeSend: guard.withSend };
}

async function openRoute(relay, name, sender, recipients) {
  const senderOptions = mailboxOptions(relay, name, sender);
  const senderBox = await openRelayMailbox(senderOptions);
  const targets = [];
  try {
    await senderBox.publishSignalIdentity(sender.proof, guard);
    for (const peer of recipients) {
      const options = mailboxOptions(relay, name, peer);
      const mailbox = await openRelayMailbox(options);
      targets.push({ peer, options, mailbox });
      const consent = relay.consents.find(value => value.deviceId === peer.local.deviceId);
      const supplied = { digest: consent.digest, peerProfileId: peer.local.profileId, peerDeviceId: peer.local.deviceId, peerRosterHead: peer.rosterHead };
      const activeRoute = await senderBox.lookupDirectConsent({ digest: consent.digest }, guard);
      assert.equal(activeRoute.active, true);
      const expiresAtMs = Math.min(activeRoute.expiresAtMs, clock() + 55_000);
      const { relayId, generationId } = options.expected;
      await mailbox.publishSignalIdentity(peer.proof, guard);
      const proof = signFriendsFileGalleryCapability({ profileId: peer.local.profileId, deviceId: peer.local.deviceId, rosterHead: peer.rosterHead,
        signalPublicKey: peer.proof.signalPublicKey, relayId, generationId, issuedAtMs: clock(), expiresAtMs, devicePrivateKey: peer.privateKey });
      await mailbox.publishFileGalleryCapability({ proof }, guard);
      const accepted = await senderBox.getFileGalleryCapability(supplied, guard);
      const support = verifyFriendsFileGalleryCapability({ proof: accepted, device: rosterDevice(peer), peerProfileId: peer.local.profileId,
        signalPublicKey: peer.proof.signalPublicKey, relayId, generationId, nowMs: clock() });
      assert.ok(support);
      const cap = previewCapability({ sender, peer, relay, consent, routeRevision: activeRoute.sendRevision, expiresAtMs });
      Object.assign(targets.at(-1), { consent, routeRevision: activeRoute.sendRevision, expiresAtMs, cap });
    }
    return { senderOptions, senderBox, targets, close() { senderBox.close(); targets.forEach(target => target.mailbox.close()); } };
  } catch (error) {
    senderBox.close();
    targets.forEach(target => target.mailbox.close());
    throw error;
  }
}

async function submitMember(api, route, sender, target, member, group) {
  const { peer, cap, expiresAtMs, routeRevision } = target;
  const { relayId, generationId } = route.senderOptions.expected;
  const address = { senderProfileId: sender.local.profileId, senderDeviceId: sender.local.deviceId,
    recipientProfileId: peer.local.profileId, recipientDeviceId: peer.local.deviceId, envelopeId: id() };
  const transportAddress = { recipientId: address.recipientProfileId, recipientDeviceId: address.recipientDeviceId, envelopeId: address.envelopeId, expiresAtMs };
  const { objectId, routeRevision: reservedRevision } = await route.senderBox.reserveAttachmentV2({ ...transportAddress,
    requestId: address.envelopeId, ciphertextBytes: member.manifest.ciphertextBytes, digest: member.manifest.ciphertextDigest, routeRevision }, guard);
  assert.equal(reservedRevision, routeRevision);
  const reference = { relayId, generationId, objectId, routeRevision, expiresAtMs };
  const recipientAuthorization = target.consent.digest;
  const supportsPreview = scope => scope.address.envelopeId === address.envelopeId && scope.recipientAuthorization === recipientAuthorization &&
    scope.reference.objectId === objectId && cap(scope.address, scope.reference);
  const stage = previewJPEG => stageOutgoingDMFile({ storage: nativeStorage(api, sender, peer), address,
    manifest: member.manifest, binding: { recipientAuthorization, reference, group }, previewJPEG, supportsPreview,
    requireCurrent: active, supportsRecipient: scope => scope.address.recipientDeviceId === peer.local.deviceId && active(),
    verifySealed: async () => hash(await fs.readFile(member.sealedPath)) === member.manifest.ciphertextDigest });
  const readPrepared = () => {
    const storage = nativeStorage(api, sender, peer);
    return storage.transaction(tx => readStagedOutgoingDMFileFromTransaction(tx, { storage, address, nowMs: clock(), supportsPreview }));
  };
  assert.deepEqual(await stage(member.jpeg), { status: 'staged' });
  const packet = await readPrepared();
  assert.equal(packet.preview === true, peer.name === 'qualified');
  assert.equal(packet.ciphertext[0], api.CiphertextMessageType.Whisper);
  assert.ok(packet.ciphertext.length <= 40 * 1024);
  await sender.reopen();
  assert.deepEqual(await stage(undefined), { status: 'already-staged' });
  assert.deepEqual((await readPrepared()).ciphertext, packet.ciphertext);
  await uploadResumableRelayAttachment({ relay: route.senderOptions, objectId, ciphertextBytes: member.manifest.ciphertextBytes,
    openSource: (offset, length, { signal }) => createReadStream(member.sealedPath, { start: offset, end: offset + length - 1, signal }), guard,
    async submitPublished(mailbox, sendGuard) {
      assert.deepEqual((await readPrepared()).ciphertext, packet.ciphertext);
      return mailbox.submitWithAttachments({ ...transportAddress, ciphertext: packet.ciphertext, attachmentIds: [objectId] }, sendGuard);
    } });
  return { member, group, address, reference, recipientAuthorization, packet, supportsPreview };
}

function wireAddress(address) {
  return { senderId: address.senderProfileId, senderDeviceId: address.senderDeviceId, envelopeId: address.envelopeId };
}

function receiveCopy(api, sender, target, copy, directory) {
  const { peer, mailbox } = target;
  const { address, reference, recipientAuthorization, member } = copy;
  const wire = wireAddress(address);
  let download = false;
  const receiver = () => createDMIncomingFileReceiver({ storage: nativeStorage(api, peer, sender), address, ...reference,
    originAuthorization: member.manifest.file.originAuthorization, recipientAuthorization, signal, requireCurrent: active,
    supportsPreview: targetAddress => copy.supportsPreview({ address: targetAddress, reference, recipientAuthorization }),
    resolveReference: objectId => mailbox.fetchAttachmentReference({ ...wire, objectId }, guard), shouldDownload: () => download,
    persist: context => persistReceivedFriendsFile({ directory, ...context,
      download: ({ offset, ciphertextBytes, consume }) => mailbox.downloadAttachment({ ...wire, objectId: reference.objectId,
        offset, ciphertextBytes, consume }, guard) }),
  });
  const accept = async ciphertext => acceptDiscoveredDMEnvelope({ address, ciphertext, storage: nativeStorage(api, peer, sender),
    attachment: receiver(), requireCurrent: active });
  return { accept, receiver, wire, downloadOriginal() { download = true; }, directory };
}

function proofResult(copy, receipt) {
  return { envelopeId: copy.address.envelopeId, sealedDigest: copy.member.manifest.ciphertextDigest,
    packetDigest: hash(copy.packet.ciphertext), recipientDeviceId: copy.address.recipientDeviceId,
    preview: copy.packet.preview === true, ...(receipt && { receiptDigest: hash(receipt) }) };
}

app.whenReady().then(async () => {
  const input = JSON.parse(readFileSync(0, 'utf8'));
  const api = require(process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE);
  const native = require(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE);
  const parties = [];
  let primary, alternate;
  try {
    for (const name of ['sender', 'qualified', 'legacy']) parties.push(await party(input, name, api, native));
    const [sender, ...recipients] = parties;
    await seedFriendship(sender, recipients[0]);
    for (const recipient of recipients) {
      await exchangeFixturePreKeys({ api, sender, recipient, senderPin: sender.proof.signalPublicKey, recipientPin: recipient.proof.signalPublicKey, clock });
    }
    const originAuthorization = id();
    const members = await Promise.all([0, 1].map(index => sealMember(input.directory, sender, recipients[0], originAuthorization, index)));
    const groupId = id();
    const commitments = members.map(({ manifest }) => ({ messageId: manifest.file.messageId, manifestDigest: dmFileManifestDigest(manifest) }));
    const submitGallery = async route => {
      const copies = [];
      for (const [index, member] of members.entries()) {
        const group = { groupId, index, members: commitments, captionDigest: dmFileCaptionDigest(caption), ...(index === 0 && { caption }) };
        for (const target of route.targets) copies.push(await submitMember(api, route, sender, target, member, group));
      }
      return copies;
    };

    primary = await openRoute(input.primary, 'primary', sender, recipients);
    const primaryCopies = await submitGallery(primary);
    primary.close();
    primary = undefined;
    alternate = await openRoute(input.alternate, 'alternate', sender, recipients);
    assert.notEqual(input.primary.sender.expected.relayId, input.alternate.sender.expected.relayId);
    assert.notEqual(input.primary.sender.expected.generationId, input.alternate.sender.expected.generationId);
    assert.notEqual(input.primary.sender.expected.fingerprint, input.alternate.sender.expected.fingerprint);
    for (const consent of input.primary.consents) {
      await assert.rejects(alternate.senderBox.lookupDirectConsent({ digest: consent.digest }, guard), { code: 'DM_RELAY_MAILBOX_DENIED' });
    }
    const alternateCopies = await submitGallery(alternate);
    const receive = [];
    for (const copy of alternateCopies) {
      const target = alternate.targets.find(item => item.peer.local.deviceId === copy.address.recipientDeviceId);
      const directory = path.join(input.directory, target.peer.name + '-received');
      await fs.mkdir(directory, { recursive: true });
      const incoming = receiveCopy(api, sender, target, copy, directory);
      const fetched = await target.mailbox.fetch(incoming.wire, guard);
      assert.deepEqual(fetched.ciphertext, copy.packet.ciphertext);
      assert.deepEqual(await incoming.accept(fetched.ciphertext), { kind: 'attachment', duplicate: false });
      receive.push({ copy, target, incoming, fetched });
    }
    await Promise.all(recipients.map(recipient => recipient.reopen()));
    for (const { copy, target, incoming, fetched } of receive) {
      assert.deepEqual(await incoming.accept(fetched.ciphertext), { kind: 'attachment', duplicate: true });
      const pending = await incoming.receiver().finish(hash(fetched.ciphertext));
      assert.equal(pending.pending, true);
      assert.equal(pending.receipt, undefined);
      assert.equal(pending.preview?.bytes, target.peer.name === 'qualified' ? copy.member.jpeg.toString('base64') : undefined);
      if (pending.preview) assert.equal(nativeImage.createFromBuffer(Buffer.from(pending.preview.bytes, 'base64')).isEmpty(), false);
    }
    await fs.writeFile(input.metadataOK, Buffer.of(1), { flag: 'wx' });

    const receipts = [];
    for (const { copy, target, incoming, fetched } of receive) {
      incoming.downloadOriginal();
      const result = await incoming.receiver().finish(hash(fetched.ciphertext));
      assert.ok(result.receipt?.length && result.duplicate === false);
      const again = await incoming.receiver().finish(hash(fetched.ciphertext));
      assert.deepEqual(again, { receipt: result.receipt, duplicate: true });
      const { address, manifest, group } = await target.peer.storage.transaction(tx => readStoredDMIncomingFile(tx, {
        profileId: target.peer.local.profileId, peerId: sender.local.profileId, messageId: copy.member.manifest.file.messageId,
      }));
      assert.deepEqual(group, copy.group);
      const original = await previewReceivedFriendsFile({ directory: incoming.directory, address, manifest, requireCurrent: active, signal });
      assert.deepEqual(Buffer.from(original.bytes), copy.member.original);
      await target.mailbox.submit({ recipientId: sender.local.profileId, recipientDeviceId: sender.local.deviceId,
        envelopeId: address.envelopeId, expiresAtMs: copy.reference.expiresAtMs, ciphertext: result.receipt }, guard);
      const reverse = { senderProfileId: address.recipientProfileId, senderDeviceId: address.recipientDeviceId,
        recipientProfileId: address.senderProfileId, recipientDeviceId: address.senderDeviceId, envelopeId: address.envelopeId };
      const received = await alternate.senderBox.fetch(wireAddress(reverse), guard);
      assert.deepEqual(received.ciphertext, result.receipt);
      assert.deepEqual(await acceptDiscoveredDMEnvelope({ address: reverse, ciphertext: received.ciphertext,
        storage: nativeStorage(api, sender, target.peer), requireCurrent: active }), { kind: 'receipt', duplicate: false });
      receipts.push(proofResult(copy, result.receipt));
    }
    console.log(JSON.stringify({ primary: primaryCopies.map(copy => proofResult(copy)), alternate: receipts }));
  } finally {
    primary?.close();
    alternate?.close();
    for (const device of parties) { await device.storage.close(); device.key.fill(0); }
  }
}).then(() => app.exit(0), error => {
  console.error(error.stack);
  app.exit(1);
});
