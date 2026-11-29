'use strict';

const assert = require('node:assert/strict');
const { createHash, createPrivateKey } = require('node:crypto');
const { once } = require('node:events');
const { readFileSync } = require('node:fs');
const { Readable } = require('node:stream');
const { connect } = require('node:tls');
const { openRelayMailbox } = require('../electron/dm-relay-mailbox.cjs');
const { uploadResumableRelayAttachment } = require('../electron/dm-relay-attachment-upload.cjs');
const { signRelayDeviceChallenge } = require('../electron/dm-relay-session.cjs');
const { signFriendsSignalIdentityProof } = require('../electron/friends-signal-identity.cjs');
const { signFriendsSignalPreKeyProof } = require('../electron/friends-signal-prekey.cjs');

const deny = error => error.code === 'DM_RELAY_MAILBOX_DENIED';
const digest = bytes => createHash('sha256').update(bytes).digest('hex');

async function exerciseDirectConsent({ sender, recipient, submission, key, termsDigest, routeExpiresAtMs }) {
  assert.equal(sender.supportsDirectConsent, true);
  assert.equal(recipient.supportsDirectConsent, true);
  let handoffs = 0;
  const fence = { withSend(start) { handoffs++; start(); } };
  const terms = { digest: termsDigest };
  const active = { active: true, sendRevision: 1, receiveRevision: 1, expiresAtMs: routeExpiresAtMs };
  assert.deepEqual(await sender.lookupDirectConsent(terms, fence), { active: false });
  await assert.rejects(sender.submit(submission), deny);
  assert.deepEqual(await sender.confirmDirectConsent(terms, fence), { committed: false });
  assert.deepEqual(await sender.confirmDirectConsent(terms, fence), { committed: false });
  assert.deepEqual(await recipient.lookupDirectConsent(terms, fence), { active: false });
  await assert.rejects(sender.submit(submission), deny);
  await assert.rejects(recipient.fetch(key), deny);
  assert.deepEqual(await recipient.confirmDirectConsent(terms, fence), { committed: true });
  assert.deepEqual(await sender.confirmDirectConsent(terms, fence), { committed: true });
  assert.deepEqual(await sender.lookupDirectConsent(terms, fence), active);
  assert.deepEqual(await recipient.lookupDirectConsent(terms, fence), active);
  const sequence = await sender.submit(submission);
  assert.equal(sequence, '41');
  assert.equal(await sender.submit(submission), sequence);
  assert.deepEqual(await recipient.fetch(key), { ciphertext: submission.ciphertext, expiresAtMs: submission.expiresAtMs });

  const invalidation = { ...terms, requestId: 'e'.repeat(64) };
  await recipient.invalidateDirectConsent(invalidation, fence);
  await recipient.invalidateDirectConsent(invalidation, fence);
  assert.deepEqual(await sender.lookupDirectConsent(terms, fence), { active: false });
  assert.deepEqual(await recipient.lookupDirectConsent(terms, fence), { active: false });
  await assert.rejects(sender.confirmDirectConsent(terms, fence), deny);
  assert.equal(handoffs, 13, 'consent, status and invalidation requests pass through the local send fence');
  await assert.rejects(sender.submit(submission), deny);
  await assert.rejects(recipient.fetch(key), deny);
  console.log('PASS bilateral Relay consent through the signed Node mailbox');
}

async function exerciseAttachmentTransport({ sender, recipient, reopenSender, reopenRecipient, submission, key, resumeRelay }) {
  assert.equal(sender.supportsAttachments, true);
  assert.equal(recipient.supportsAttachments, true);
  const bytes = Buffer.alloc(1024 * 1024 + 13);
  for (let index = 0; index < bytes.length; index++) bytes[index] = index % 251;
  const metadata = {
    requestId: '9'.repeat(64), recipientId: submission.recipientId, recipientDeviceId: submission.recipientDeviceId,
    envelopeId: key.envelopeId, expiresAtMs: submission.expiresAtMs, ciphertextBytes: bytes.length, digest: digest(bytes),
  };
  const fence = { withSend(start) { start(); } };
  const reserved = await sender.reserveAttachment(metadata, fence);
  assert.equal(sender.supportsAttachmentReferences, true);
  assert.equal(recipient.supportsAttachmentReferences, true);
  const bound = await sender.reserveAttachmentV2(metadata, fence);
  assert.equal(bound.objectId, reserved.objectId);
  assert.equal(bound.state, reserved.state);
  assert(Number.isSafeInteger(bound.routeRevision) && bound.routeRevision > 0);
  const referenceQuery = { ...key, objectId: reserved.objectId };
  await assert.rejects(recipient.fetchAttachmentReference(referenceQuery, fence), deny);
  assert.match(reserved.objectId, /^[a-f0-9]{64}$/);
  assert.equal(reserved.state, 'reserved');
  assert.deepEqual(await sender.reserveAttachment(metadata, fence), reserved);
  const attached = { ...submission, attachmentIds: [reserved.objectId] };
  await assert.rejects(sender.submitWithAttachments(attached, fence), deny);
  function* blocks() {
    for (let offset = 0; offset < bytes.length; offset += 48 * 1024) {
      yield bytes.subarray(offset, offset + 48 * 1024);
    }
  }
  const { objectId } = reserved;
  const uploaded = { objectId, state: 'published' };
  if (resumeRelay) {
    sender.close();
    const opened = [];
    let guarded = 0;
    const inheritedFence = Object.create({ withSend(start) { guarded++; start(); } });
    const upload = {
      relay: resumeRelay, objectId, ciphertextBytes: bytes.length, guard: inheritedFence,
      openSource(offset, length) {
        opened.push([offset, length]);
        return Readable.from([bytes.subarray(offset, offset + length)]);
      },
    };
    const progress = { ...uploaded, offset: bytes.length };
    assert.deepEqual(await uploadResumableRelayAttachment(upload), progress);
    assert.deepEqual(opened, [[0, 1024 * 1024], [1024 * 1024, 13]], 'reconnect must skip the committed ciphertext prefix');
    assert.deepEqual(await uploadResumableRelayAttachment({ ...upload, openSource() {
      assert.fail('published attachment opened its local source');
    } }), progress);
    assert.equal(guarded, 8, 'each attachment operation and both PATCH bodies pass the local send fence');
    sender = await reopenSender();
  } else {
    assert.deepEqual(await sender.uploadAttachment({
      objectId, ciphertextBytes: bytes.length, source: Readable.from(blocks()),
    }, fence), uploaded);
  }
  assert.deepEqual(uploaded, { objectId: reserved.objectId, state: 'published' });
  const sequence = await sender.submitWithAttachments(attached, fence);
  assert.equal(await sender.submitWithAttachments(attached, fence), sequence);
  assert.deepEqual(await recipient.fetch(key, fence), { ciphertext: submission.ciphertext, expiresAtMs: submission.expiresAtMs });
  const reference = await recipient.fetchAttachmentReference(referenceQuery, fence);
  assert.equal(reference.objectId, reserved.objectId);
  assert.equal(reference.routeRevision, bound.routeRevision);
  assert.equal(reference.expiresAtMs, submission.expiresAtMs);

  const address = { ...key, objectId: reserved.objectId, ciphertextBytes: bytes.length };
  await assert.rejects(sender.downloadAttachment({ ...address, offset: 0, consume() {
    assert.fail('sender-only session received attachment data');
  } }, fence), deny);
  let partial;
  await assert.rejects(recipient.downloadAttachment({ ...address, offset: 0, async consume(chunk) {
    partial = Buffer.from(chunk);
    throw Object.assign(new Error('synthetic local sink interruption'), { code: 'DM_RELAY_MAILBOX_BUSY' });
  } }, fence), { code: 'DM_RELAY_MAILBOX_CLOSED' });
  assert(partial?.length > 0 && partial.length < bytes.length);
  recipient.close();

  const recovered = await reopenRecipient();
  await recovered.acknowledge(key, digest(submission.ciphertext), fence);
  assert.deepEqual(await recovered.fetchAttachmentReference(referenceQuery, fence), reference);
  const rest = [partial];
  const result = await recovered.downloadAttachment({
    ...address, offset: partial.length,
    async consume(chunk) { rest.push(Buffer.from(chunk)); },
  }, fence);
  assert.deepEqual(result, { ciphertextBytes: bytes.length, offset: partial.length, receivedBytes: bytes.length - partial.length });
  assert.deepEqual(Buffer.concat(rest), bytes);
  const retry = await reopenSender();
  const unread = new Readable({ read() { assert.fail('already published retry consumed a new body'); } });
  try {
    assert.deepEqual(await retry.uploadAttachment({
      objectId: reserved.objectId, ciphertextBytes: bytes.length, source: unread,
    }, fence), uploaded);
  } finally {
    unread.destroy();
  }
  console.log('PASS Relay attachment binary transport and offset recovery');
}

async function main() {
  const fixture = JSON.parse(readFileSync(0, 'utf8'));
  const { origin, certPem, envelopeId, expiresAtMs } = fixture;
  const endpoint = new URL(origin);
  assert.equal(endpoint.protocol, 'https:');
  assert.equal(endpoint.hostname, '127.0.0.1');
  const ciphertext = Buffer.from(fixture.ciphertext ?? '', 'base64');
  const signal = AbortSignal.timeout(20_000);
  const sessions = [];

  async function openTLS(requestedOrigin, fingerprint, { signal }) {
    assert.equal(requestedOrigin, origin);
    const socket = connect({
      host: endpoint.hostname, port: Number(endpoint.port), ca: certPem, rejectUnauthorized: true,
      minVersion: 'TLSv1.3', maxVersion: 'TLSv1.3', ALPNProtocols: ['http/1.1'], signal
    });
    try {
      await once(socket, 'secureConnect', { signal });
      assert.equal(socket.getProtocol(), 'TLSv1.3');
      assert.equal(socket.authorized, true);
      assert.equal(digest(socket.getPeerCertificate().raw), fingerprint);
      return { socket, origin };
    } catch (error) {
      socket.destroy();
      throw error;
    }
  }

  function decodeKey(device) {
    const encoded = Buffer.from(device.deviceKey, 'base64');
    try {
      return createPrivateKey({ key: encoded, type: 'pkcs8', format: 'der' });
    } finally {
      encoded.fill(0);
    }
  }

  function mailboxOptions(device, deviceKey) {
    return {
      origin, expected: device.expected, signal, openTLS,
      signChallenge: input => signRelayDeviceChallenge({
        ...input, deviceKey, clock: fixture.fixtureClockMs === undefined ? Date.now : () => fixture.fixtureClockMs,
      })
    };
  }

  async function open(device, deviceKey = decodeKey(device)) {
    const client = await openRelayMailbox(mailboxOptions(device, deviceKey));
    sessions.push(client);
    return client;
  }

  try {
    const senderKey = decodeKey(fixture.sender);
    const sender = await open(fixture.sender, senderKey);
    const recipient = await open(fixture.recipient);
    if (fixture.directConsentOffer) {
      const { request, digest: expectedDigest } = fixture.directConsentOffer;
      const guard = { withSend: handoff => handoff() };
      for (const [client, peer] of [[sender, fixture.recipient.expected], [recipient, fixture.sender.expected]]) {
        assert.equal(client.supportsDirectConsentIssue, true);
        const offer = await client.issueDirectConsent(request, guard);
        assert.equal(offer.digest, expectedDigest);
        assert.equal(offer.peerProfileId, peer.profileId);
        assert.equal(offer.peerDeviceId, peer.deviceId);
        assert.equal((await client.lookupDirectConsent({ digest: offer.digest }, guard)).active, true);
      }
      console.log('PASS stored Relay consent offer recovered through both signed Node sessions');
      return;
    }
    const key = {
      senderId: fixture.sender.expected.profileId, senderDeviceId: fixture.sender.expected.deviceId, envelopeId
    };
    const submission = {
      recipientId: fixture.recipient.expected.profileId, recipientDeviceId: fixture.recipient.expected.deviceId,
      envelopeId, expiresAtMs, ciphertext
    };
    if (fixture.directConsentDigest) {
      await exerciseDirectConsent({ sender, recipient, submission, key,
        termsDigest: fixture.directConsentDigest, routeExpiresAtMs: fixture.routeExpiresAtMs });
      return;
    }
    if (fixture.attachments) {
      await exerciseAttachmentTransport({
        sender, recipient, reopenSender: () => open(fixture.sender, senderKey),
        reopenRecipient: () => open(fixture.recipient), submission, key,
        resumeRelay: fixture.resumeUpload ? mailboxOptions(fixture.sender, senderKey) : null,
      });
      return;
    }
    const sibling = await open(fixture.sibling);
    if (fixture.foreign) {
      const foreign = await open(fixture.foreign);
      const codeId = 'f'.repeat(64);
      const issued = await recipient.issueFriendCode(codeId);
      assert(issued.expiresAtMs > expiresAtMs);
      await assert.rejects(sibling.issueFriendCode(codeId), deny);
      const senderProof = signFriendsSignalIdentityProof({
        profileId: fixture.sender.expected.profileId, deviceId: fixture.sender.expected.deviceId,
        rosterHead: fixture.sender.expected.rosterHead,
        signalPublicKey: Buffer.concat([Buffer.of(0x05), Buffer.alloc(32, 0x43)]).toString('base64url'), devicePrivateKey: senderKey,
      });
      const first = { recipientId: submission.recipientId, recipientDeviceId: submission.recipientDeviceId,
        requestId: envelopeId, friendCode: issued.friendCode, expiresAtMs, ciphertext, senderProof };
      const target = { senderId: key.senderId, requestId: envelopeId };
      const empty = { items: [], nextCursor: null };
      assert.deepEqual(await recipient.pendingFriendRequests(), empty);
      assert.deepEqual(await sender.pendingFriendRequests(), empty);
      await assert.rejects(recipient.fetchFriendRequest(target), deny);
      await assert.rejects(recipient.fetchFriendRequestSender(target), deny);
      await assert.rejects(sender.submitFriendRequest(first), deny);
      await assert.rejects(recipient.submitDeviceFriendRequest(first), deny);
      await assert.rejects(sender.submitDeviceFriendRequest({ ...first, friendCode: Buffer.alloc(32).toString('base64url') }), deny);
      await assert.rejects(sender.submitDeviceFriendRequest({ ...first, recipientId: 'd'.repeat(64) }), deny);
      const claim = { recipientId: first.recipientId, recipientDeviceId: submission.recipientDeviceId,
        requestId: first.requestId, friendCode: first.friendCode };
      await assert.rejects(sender.submitDeviceFriendRequest(first), deny);
      await assert.rejects(foreign.claimSignalPreKey(claim), deny);
      await assert.rejects(sender.claimSignalPreKey({ ...claim, friendCode: Buffer.alloc(32).toString('base64url') }), deny);
      assert.equal(await sender.claimSignalPreKey(claim), null);
      const { relayId, generationId, profileId, deviceId, rosterHead } = fixture.recipient.expected;
      const publicKey = (tag, length, fill) => Buffer.concat([Buffer.of(tag), Buffer.alloc(length - 1, fill)]).toString('base64url');
      const preKeyFields = {
        relayId, generationId, profileId, deviceId, rosterHead, expiresAtMs, registrationId: 42,
        signalPublicKey: publicKey(5, 33, 10),
        signedPreKeyId: 1, signedPreKeyPublic: publicKey(5, 33, 11),
        signedPreKeySignature: Buffer.alloc(64, 20).toString('base64url'),
        ecPreKeyId: 2, ecPreKeyPublic: publicKey(5, 33, 12),
        pqPreKeyId: 3, pqPreKeyPublic: publicKey(8, 1569, 13),
        pqPreKeySignature: Buffer.alloc(64, 21).toString('base64url'),
        classification: 'ordinary', devicePrivateKey: decodeKey(fixture.recipient),
      };
      const proof = signFriendsSignalPreKeyProof(preKeyFields);
      await assert.rejects(recipient.publishSignalPreKey({ ...proof, registrationId: 43 }), deny);
      await recipient.publishSignalPreKey(proof);
      await recipient.publishSignalPreKey(proof);
      const conflicting = signFriendsSignalPreKeyProof({ ...preKeyFields, pqPreKeyId: 4 });
      await assert.rejects(recipient.publishSignalPreKey(conflicting), deny);
      assert.deepEqual(await sender.claimSignalPreKey(claim), proof);
      assert.deepEqual(await sender.claimSignalPreKey(claim), proof);
      await assert.rejects(sender.claimSignalPreKey({ ...claim, requestId: 'b'.repeat(64) }), deny);
      await assert.rejects(sender.submitDeviceFriendRequest({ ...first,
        recipientDeviceId: fixture.sibling.expected.deviceId }), deny);
      await assert.rejects(sender.submitDeviceFriendRequest({ ...first, senderProof: {
        ...senderProof, signature: Buffer.alloc(64).toString('base64url'),
      } }), deny);
      const accepted = await sender.submitDeviceFriendRequest(first);
      assert.deepEqual(accepted, { sequence: '41', expiresAtMs });
      await assert.rejects(sender.claimSignalPreKey(claim), deny);
      assert.deepEqual(await sender.submitDeviceFriendRequest(first), accepted);
      await assert.rejects(sender.submitDeviceFriendRequest({ ...first, ciphertext: Buffer.from('changed') }), deny);
      await assert.rejects(sender.submitDeviceFriendRequest({ ...first, requestId: 'c'.repeat(64) }), deny);
      await assert.rejects(sender.fetchFriendRequest(target), { code: 'DM_RELAY_MAILBOX_INVALID' });
      await assert.rejects(sender.submit(submission), deny);
      await assert.rejects(foreign.fetchFriendRequest(target), deny);
      await assert.rejects(foreign.revokeFriendCode(codeId), deny);
      await assert.rejects(recipient.revokeFriendCode('2'.repeat(64)), deny);
      assert.deepEqual(await sender.submitDeviceFriendRequest(first), accepted);
      if (!fixture.finishClean) {
        await recipient.revokeFriendCode(codeId);
        await sibling.revokeFriendCode(codeId);
        await assert.rejects(sender.submitDeviceFriendRequest(first), deny);
      }
      assert.deepEqual(await foreign.pendingFriendRequests(), empty);
      const pending = { items: [{ ...target, expiresAtMs }], nextCursor: null };
      assert.deepEqual(await recipient.pendingFriendRequests(), pending);
      assert.deepEqual(await sibling.pendingFriendRequests(), empty);
      await assert.rejects(sibling.fetchFriendRequest(target), deny);
      await assert.rejects(sibling.fetchFriendRequestSender(target), deny);
      await assert.rejects(foreign.fetchFriendRequestSender(target), deny);
      const metadata = await recipient.fetchFriendRequestSender(target);
      assert.deepEqual(metadata.proof, senderProof);
      assert.equal(metadata.roster.version, 2);
      assert(metadata.roster.record.devices.some(device => device.deviceId === senderProof.deviceId));
      assert.deepEqual(await recipient.fetchFriendRequest(target, { withSend(start) { start(); } }), { ciphertext, expiresAtMs });
      const receipt = { ...target, digest: digest(ciphertext) };
      await assert.rejects(sibling.acknowledgeFriendRequest(receipt), deny);
      await assert.rejects(foreign.acknowledgeFriendRequest(receipt), deny);
      await assert.rejects(recipient.acknowledgeFriendRequest({ ...receipt, digest: '0'.repeat(64) }), deny);
      assert.deepEqual(await recipient.pendingFriendRequests(), pending);
      await recipient.acknowledgeFriendRequest(receipt);
      await recipient.acknowledgeFriendRequest(receipt);
      assert.deepEqual(await recipient.pendingFriendRequests(), empty);
      await assert.rejects(recipient.fetchFriendRequest(target), deny);
      await assert.rejects(recipient.fetchFriendRequestSender(target), deny);
      if (fixture.finishClean) {
        assert.deepEqual(await sender.submitDeviceFriendRequest(first), accepted);
        return;
      }
      if (fixture.failClaim) {
        const another = await recipient.issueFriendCode('9'.repeat(64));
        await recipient.publishSignalPreKey(signFriendsSignalPreKeyProof({ ...preKeyFields, ecPreKeyId: 5, pqPreKeyId: 6 }));
        await assert.rejects(sender.claimSignalPreKey({ ...claim, friendCode: another.friendCode, requestId: '8'.repeat(64) }), deny);
      } else {
        await assert.rejects(recipient.issueFriendCode('9'.repeat(64)), deny);
      }
      await assert.rejects(recipient.pendingFriendRequests(), deny);
      return;
    }
    const { profileId, deviceId, rosterHead } = fixture.sender.expected;
    const signalPublicKey = Buffer.concat([Buffer.of(0x05), Buffer.alloc(32, 0x43)]).toString('base64url');
    const proof = signFriendsSignalIdentityProof({
      profileId, deviceId, rosterHead, signalPublicKey, devicePrivateKey: senderKey,
    });
    const modifiedSignature = Buffer.from(proof.signature, 'base64url');
    modifiedSignature[0] ^= 1;
    await assert.rejects(sender.publishSignalIdentity({ ...proof, signature: modifiedSignature.toString('base64url') }), deny);
    await sender.publishSignalIdentity(proof);
    await sender.publishSignalIdentity(proof);
    for (const typeByte of [0x05, 0x09]) {
      const replacement = signFriendsSignalIdentityProof({
        profileId, deviceId, rosterHead,
        signalPublicKey: Buffer.concat([Buffer.of(typeByte), Buffer.alloc(32, 0x51)]).toString('base64url'),
        devicePrivateKey: senderKey,
      });
      await assert.rejects(sender.publishSignalIdentity(replacement), deny);
    }
    await assert.rejects(recipient.fetchSignalIdentity(key), deny);

    const sequence = await sender.submit(submission);
    assert.equal(sequence, '41');
    assert.equal(await sender.submit({ ...submission, ciphertext: Buffer.from(ciphertext) }), sequence);

    const empty = { items: [], nextCursor: null };
    await assert.rejects(sender.pending(null), deny);
    assert.deepEqual(await sibling.pending(null), empty);
    assert.deepEqual(await recipient.pending(null), { items: [{ ...key, expiresAtMs }], nextCursor: null });
    await assert.rejects(sibling.fetchSignalIdentity(key), deny);
    await assert.rejects(recipient.fetchSignalIdentity({ ...key, envelopeId: 'f'.repeat(64) }), deny);
    assert.deepEqual(await recipient.fetchSignalIdentity(key), proof);

    const ciphertextDigest = digest(ciphertext);
    await assert.rejects(sibling.fetch(key), deny);
    await assert.rejects(sibling.acknowledge(key, ciphertextDigest), deny);
    assert.deepEqual(await recipient.fetch(key), { ciphertext, expiresAtMs });
    await assert.rejects(recipient.acknowledge(key, digest(Buffer.from('different synthetic packet'))), deny);
    assert.deepEqual(await recipient.fetch(key), { ciphertext, expiresAtMs });
    await recipient.acknowledge(key, ciphertextDigest);
    await recipient.acknowledge(key, ciphertextDigest);
    assert.deepEqual(await recipient.pending(null), empty);
    await assert.rejects(recipient.fetchSignalIdentity(key), deny);
    await assert.rejects(recipient.fetch(key), deny);
    assert.equal(await sender.submit(submission), sequence);
  } finally {
    await Promise.allSettled(sessions.map(client => client.close()));
  }
}

main().catch(error => {
  console.error(error.message);
  process.exitCode = 1;
});
