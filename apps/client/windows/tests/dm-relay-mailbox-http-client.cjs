'use strict';

const assert = require('node:assert/strict');
const { createHash, createPrivateKey, randomBytes } = require('node:crypto');
const { once } = require('node:events');
const { readFileSync } = require('node:fs');
const { Readable } = require('node:stream');
const { connect } = require('node:tls');
const { CredentialStore } = require('../electron/credentials.cjs');
const { openRelayMailbox } = require('../electron/dm-relay-mailbox.cjs');
const { uploadResumableRelayAttachment } = require('../electron/dm-relay-attachment-upload.cjs');
const { signRelayDeviceChallenge } = require('../electron/dm-relay-session.cjs');
const { DMRosterCheckpointStore } = require('../electron/dm-roster-checkpoint-store.cjs');
const { DMRosterReader } = require('../electron/dm-roster-reader.cjs');
const { contactCardLifetimeMs, readVerifiedSignedContactCard } = require('../electron/friends-contact-exchange.cjs');
const { FriendsIdentity } = require('../electron/friends-identity.cjs');
const { createFriendsOwnInvites } = require('../electron/friends-own-invites.cjs');
const { FriendsRelayAdmissions } = require('../electron/friends-relay-admissions.cjs');
const { FriendsRelaySelections } = require('../electron/friends-relay-selections.cjs');
const { changeCurrentFriendsCode } = require('../electron/friends-native-friend-code.cjs');
const { createNativeFriendsTargetLookup } = require('../electron/friends-native-target-lookup.cjs');
const { signFriendsSignalIdentityProof } = require('../electron/friends-signal-identity.cjs');
const { signFriendsSignalPreKeyProof } = require('../electron/friends-signal-prekey.cjs');
const { fixtureAdmissionStorage, fixtureProtector, fixtureTLS } = require('./dm-relay-roster-publication-client.cjs');

const deny = error => error.code === 'DM_RELAY_MAILBOX_DENIED';
const digest = bytes => createHash('sha256').update(bytes).digest('hex');

async function prepareFriendCodeAdapter(fixture, deviceKey, signal) {
  const { profileId, deviceId, relayId, generationId, fingerprint, rosterHead } = fixture.recipient.expected;
  const { grantId, grantExpiresAtMs, roster } = fixture.friendCodeAuthority;
  const origin = 'https://relay.pawtalk.net';
  const route = { origin, relayId, generationId, tlsFingerprint: fingerprint };
  const pinnedRoot = roster.root;
  const publicDeviceKey = roster.approval.writerKey;
  assert.equal(roster.approval.writerDevice, deviceId);
  const clock = Date.now;
  const records = new Map();
  // Signed Go fixture input, real roster/admission policy, disposable Node
  // storage and injected identity readers. TLS signs with the Go device key.
  const credentials = {
    async load(key) { return records.get(key) ?? null; },
    async save(key, value) { records.set(key, value); },
  };
  const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
  const observed = await rosters.observe({ localProfileId: profileId, pinnedRoot, proof: roster, nowMs: clock() });
  assert.equal(observed.decision, 'accepted');
  assert.equal(observed.head.digest, rosterHead);
  const admissions = new FriendsRelayAdmissions({ storage: fixtureAdmissionStorage(credentials), profileId, clock });
  const grant = { origin, relayId, generationId, fingerprint, grantId, profileId, deviceId, expiresAtMs: grantExpiresAtMs };
  const admission = await admissions.save({ expectedRevision: 0, requireCurrent: () => true, result: grant });
  assert.equal(admission.status, 'saved');
  const identity = { async get() { return { profileId, profileKey: pinnedRoot }; } };
  const devices = {
    async get(requested) {
      assert.equal(requested, profileId);
      return { profileId, deviceId, deviceKey: publicDeviceKey };
    },
    signRelayChallenge({ withCurrent, ...challenge }) {
      return withCurrent(() => signRelayDeviceChallenge({ ...challenge, deviceKey, clock }));
    },
  };
  const openTLS = fixtureTLS(fixture, origin, fingerprint);
  async function changeCode(operation, codeId, retireAt) {
    let current = true;
    let gates = 0;
    const checkedRosters = {
      readStoredProof: rosters.readStoredProof.bind(rosters),
      readCurrentDevice: rosters.readCurrentDevice.bind(rosters),
      useCurrentDevice(input, work) {
        return rosters.useCurrentDevice(input, device => {
          if (++gates === retireAt) current = false;
          return work(device);
        });
      },
    };
    const result = await changeCurrentFriendsCode({ identity, devices, rosters: checkedRosters, admissions, profileId, route,
      codeId, operation, requireCurrent: () => current, clock, signal, openTLS });
    assert.equal(gates, retireAt ?? 5, 'check begin, signature, finish, operation, and reply at protected handoffs');
    return result;
  }
  return { changeCode, devices, rosters, route, grant, clock, openTLS };
}

async function prepareFriendTargetResolver(fixture, deviceKey, signal, lookup) {
  const { profileId, deviceId: localDeviceId, relayId, generationId, fingerprint, rosterHead } = fixture.sender.expected;
  const { grantId, grantExpiresAtMs, roster } = fixture.friendTargetSenderAuthority;
  const origin = 'https://relay.pawtalk.net';
  const route = { origin, relayId, generationId, tlsFingerprint: fingerprint };
  const peerProfileId = lookup.recipientId;
  const peerRoot = fixture.friendCodeAuthority.roster.root;
  const clock = Date.now;
  const records = new Map();
  const credentials = {
    async load(key) { return records.get(key) ?? null; },
    async save(key, value) { records.set(key, value); },
  };
  const storage = fixtureAdmissionStorage(credentials);
  const rosters = new DMRosterReader(new DMRosterCheckpointStore(credentials));
  assert.equal(roster.approval.writerDevice, localDeviceId);
  const observed = await rosters.observe({ localProfileId: profileId, pinnedRoot: roster.root, proof: roster, nowMs: clock() });
  assert.equal(observed.decision, 'accepted');
  assert.equal(observed.head.digest, rosterHead);
  const admissions = new FriendsRelayAdmissions({ storage, profileId, clock });
  const requireCurrent = () => !signal.aborted;
  const saved = await admissions.save({ expectedRevision: 0, requireCurrent,
    result: { origin, relayId, generationId, fingerprint, grantId, profileId, deviceId: localDeviceId, expiresAtMs: grantExpiresAtMs } });
  assert.equal(saved.status, 'saved');
  const selections = new FriendsRelaySelections({ storage, localProfileId: profileId });
  const selected = await selections.select({ localDeviceId, peerProfileId, route, expectedRevision: 0, requireCurrent });
  assert.equal(selected.status, 'selected');
  const identity = { async get() { return { profileId, profileKey: roster.root }; } };
  const devices = {
    async get(requested) {
      assert.equal(requested, profileId);
      return { profileId, deviceId: localDeviceId, deviceKey: roster.approval.writerKey };
    },
    signRelayChallenge({ withCurrent, ...challenge }) {
      return withCurrent(() => signRelayDeviceChallenge({ ...challenge, deviceKey, clock }));
    },
  };
  const resolve = createNativeFriendsTargetLookup({ identity, devices, rosters, clock, openTLS: fixtureTLS(fixture, origin, fingerprint) });
  const remoteScope = { localProfileId: profileId, pinnedRoot: peerRoot };
  assert.equal(await rosters.readCheckpoint(remoteScope), null);
  return async function resolveCurrentTarget(expected) {
    let handoffs = 0;
    const input = { route, peerProfileId, peerRoot, profileId, localDeviceId, requestId: lookup.requestId, friendCode: lookup.friendCode,
      storage, signal, requireCurrent, async withCurrent(start, withAuthority) {
        const accepted = await selections.withCurrent(selected.selection, () => withAuthority(requireAuthority => {
          assert.equal(requireAuthority(), true);
          handoffs++;
          start();
          return true;
        }), requireCurrent);
        assert.equal(accepted, true);
      } };
    assert.equal(await resolve({ ...input, route: { ...route, tlsFingerprint: '4'.repeat(64) } }), null);
    assert.equal(handoffs, 0, 'a route outside the current selection cannot send an invitation code');
    const target = await resolve(input);
    assert.equal(target?.peerDeviceId, expected.peerDeviceId);
    assert.equal(target.issuedNotBeforeMs, expected.issuedNotBeforeMs);
    // Before submission, each lookup may get a fresh queue deadline. The
    // consumed reply is still capped by the original accepted request.
    assert.ok(target.expiresAtMs >= expected.expiresAtMs &&
      target.expiresAtMs <= Math.min(grantExpiresAtMs, roster.record.expiresAtMs, expected.roster.record.expiresAtMs));
    assert.equal(handoffs, 1);
    const checkpoint = await rosters.readCheckpoint(remoteScope);
    assert.equal(checkpoint?.head.digest, fixture.recipient.expected.rosterHead);
    assert.equal(checkpoint.head.revision, expected.roster.record.revision);
  };
}

const ownInvitesFixtureRow = 'fixture:own-invites';

// One encrypted fixture credential models a single committed writer. A new
// scoped object reads the same bytes after every commit.
function ownInviteStorage(credentials, profileId) {
  return { async transaction(work, beforeCommit) {
    const rows = new Map(JSON.parse(await credentials.load(ownInvitesFixtureRow, { required: true }) ?? '[]'));
    const keyFor = (space, id) => space + ':' + id;
    let dirty = false;
    const result = await work({
      async readInboxActivityHead({ profileId: owner }) { assert.equal(owner, profileId); return 0; },
      async getState(space, id) {
        const encoded = rows.get(keyFor(space, id));
        return encoded ? Buffer.from(encoded, 'base64') : null;
      },
      async putState(space, id, value) {
        rows.set(keyFor(space, id), value.toString('base64'));
        dirty = true;
      },
      async removeState(space, id) {
        rows.delete(keyFor(space, id));
        dirty = true;
      },
    });
    beforeCommit?.();
    if (dirty) await credentials.save(ownInvitesFixtureRow, JSON.stringify([...rows]));
    return result;
  } };
}

async function exerciseOwnInvites(fixture, adapter, signal) {
  const { devices, rosters, route, grant, clock, openTLS } = adapter;
  const { profileId, deviceId } = grant;
  const { directory } = fixture.friendCodeAuthority;
  const key = randomBytes(32);
  try {
    const credentials = () => new CredentialStore(directory, fixtureProtector(key));
    const owner = credentials();
    const rootKey = Buffer.from(fixture.friendCodeAuthority.rootKey, 'base64');
    try {
      await owner.save('pawtalk:friends:root:v1', rootKey.toString('base64url'));
    } finally { rootKey.fill(0); }
    const identity = new FriendsIdentity(owner);
    assert.equal((await identity.get()).profileId, profileId);
    const current = () => true;
    const openScope = () => ({ profileId, localDeviceId: deviceId, storage: ownInviteStorage(credentials(), profileId),
      requireCurrent: current, signal });
    const scope = openScope();
    const admissions = new FriendsRelayAdmissions({ storage: scope.storage, profileId, clock });
    assert.equal((await admissions.save({ expectedRevision: 0, result: grant, requireCurrent: current })).status, 'saved');

    const service = createFriendsOwnInvites({ identity, devices, rosters, clock, openTLS });
    assert.deepEqual(await service.listRoutes({ scope, current }), { routes: [route], nextCursor: null });
    assert.deepEqual(await service.list({ scope, route, current }), { items: [], nextCursor: null });
    let reserved;
    const issuing = createFriendsOwnInvites({ identity, devices, rosters, clock,
      async openTLS(...args) {
        const before = await service.list({ scope: openScope(), route, current });
        assert.equal(before.items.length, 1, 'issue ID must be committed before opening TLS');
        [reserved] = before.items;
        assert.match(reserved.codeId, /^[a-f0-9]{64}$/);
        assert.equal(reserved.expiresAtMs, null);
        return openTLS(...args);
      },
    });
    const issued = await issuing.issue({ scope, route, current });
    assert.equal(issued.status, 'issued');
    assert.equal(/^[A-Za-z0-9_-]{43}$/.test(issued.friendCode), true);
    const verified = readVerifiedSignedContactCard(issued.cardText, clock());
    assert.equal(verified.status, 'verified-card');
    assert.equal(verified.identity.profileId, profileId);
    assert.equal(verified.identity.purpose, 'friend-request');
    assert.deepEqual(verified.identity.routes, [route]);
    assert.equal(verified.expiresAtMs, issued.expiresAtMs);
    assert(issued.expiresAtMs <= Math.min(grant.expiresAtMs, reserved.createdAtMs + contactCardLifetimeMs));

    const reopened = openScope();
    const { items, nextCursor } = await service.list({ scope: reopened, route, current });
    assert.equal(nextCursor, null);
    assert.equal(items.length, 1);
    assert.equal(items[0].codeId, reserved.codeId);
    assert.equal(items[0].createdAtMs, reserved.createdAtMs);
    assert(items[0].expiresAtMs >= issued.expiresAtMs);
    assert.equal(Object.hasOwn(items[0], 'friendCode'), false);
    const persisted = JSON.parse(await credentials().load(ownInvitesFixtureRow, { required: true }));
    const bearerBytes = Buffer.from(issued.friendCode, 'base64url');
    try {
      for (const [, value] of persisted) {
        const raw = Buffer.from(value, 'base64');
        try {
          assert.equal(raw.includes(issued.friendCode) || raw.includes(bearerBytes), false, 'bearer must not be stored');
        } finally { raw.fill(0); }
      }
    } finally { bearerBytes.fill(0); }

    assert.deepEqual(await service.revoke({ scope: reopened, route, codeId: reserved.codeId, current }), { status: 'revoked' });
    assert.deepEqual(await service.list({ scope: openScope(), route, current }), { items: [], nextCursor: null });
  } finally {
    key.fill(0);
  }
}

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
  let sequence;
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
    let accepted;
    let submissions = 0;
    sequence = await uploadResumableRelayAttachment({ ...upload, openSource() {
      assert.fail('published attachment opened its local source');
    }, async submitPublished(mailbox, sendGuard) {
      const result = await mailbox.submitWithAttachments(attached, sendGuard);
      if (++submissions === 1) {
        accepted = result;
        mailbox.close();
        throw Object.assign(new Error('synthetic lost attached submission reply'), { code: 'DM_RELAY_MAILBOX_CLOSED' });
      }
      assert.equal(result, accepted, 'resubmitting the immutable attached packet returns the original sequence');
      return result;
    } });
    assert.equal(submissions, 2);
    assert.equal(guarded, 11, 'each control, submission, and PATCH body passes the local send fence');
    sender = await reopenSender();
  } else {
    assert.deepEqual(await sender.uploadAttachment({
      objectId, ciphertextBytes: bytes.length, source: Readable.from(blocks()),
    }, fence), uploaded);
  }
  assert.deepEqual(uploaded, { objectId: reserved.objectId, state: 'published' });
  sequence ??= await sender.submitWithAttachments(attached, fence);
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
  const retry = resumeRelay ? sender : await reopenSender();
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
        const offer = await client.issueDirectConsent({ ...request, includeRouteExpiry: true }, guard);
        assert.equal(offer.digest, expectedDigest);
        assert.equal(offer.peerProfileId, peer.profileId);
        assert.equal(offer.peerDeviceId, peer.deviceId);
        const active = await client.lookupDirectConsent({ digest: offer.digest }, guard);
        assert.equal(active.active, true);
        assert.ok(offer.routeExpiresAtMs > offer.challengeExpiresAtMs);
        assert.equal(active.expiresAtMs, offer.routeExpiresAtMs);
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
      const adapter = await prepareFriendCodeAdapter(fixture, decodeKey(fixture.recipient), signal);
      const { changeCode } = adapter;
      const codeId = 'f'.repeat(64);
      const stopped = await changeCode('issue', codeId, 4);
      assert.equal(stopped.status, 'unavailable');
      assert.equal(Object.hasOwn(stopped, 'friendCode'), false);
      const issued = await changeCode('issue', codeId);
      assert.equal(issued.status, 'issued');
      assert.equal(issued.codeId, codeId);
      assert.equal(/^[A-Za-z0-9_-]{43}$/.test(issued.friendCode), true);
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
      const lookup = { ...claim, recipientDeviceId: '', knownRevision: 0, knownHead: '' };
      let targetHandoffs = 0;
      const targetGuard = { withSend(start) { targetHandoffs++; start(); } };
      assert.equal(sender.supportsFriendTarget, true);
      await assert.rejects(sender.lookupFriendTarget(lookup), { code: 'DM_RELAY_MAILBOX_INVALID' });
      await assert.rejects(foreign.lookupFriendTarget(lookup, targetGuard), deny);
      assert.equal(targetHandoffs, 0, 'invalid and unauthorized local calls must not hand off a code');
      await assert.rejects(sender.lookupFriendTarget({ ...lookup, friendCode: Buffer.alloc(32).toString('base64url') }, targetGuard), deny);
      await assert.rejects(sender.lookupFriendTarget({ ...lookup, recipientDeviceId: 'd'.repeat(64) }, targetGuard), deny);
      const initialTarget = await sender.lookupFriendTarget(lookup, targetGuard);
      assert.equal(initialTarget.peerDeviceId, claim.recipientDeviceId);
      assert(initialTarget.issuedNotBeforeMs <= Date.now());
      assert(initialTarget.expiresAtMs > expiresAtMs);
      assert.deepEqual(initialTarget.roster, fixture.friendCodeAuthority.roster);
      assert.deepEqual(initialTarget.chain, []);
      await assert.rejects(sender.lookupFriendTarget({ ...lookup, knownRevision: initialTarget.roster.record.revision,
        knownHead: '0'.repeat(64) }, targetGuard), deny);
      const resolveNativeTarget = fixture.finishClean && await prepareFriendTargetResolver(fixture, senderKey, signal, lookup);
      if (resolveNativeTarget) await resolveNativeTarget(initialTarget);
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
      const exactLookup = { ...lookup, recipientDeviceId: claim.recipientDeviceId,
        knownRevision: initialTarget.roster.record.revision, knownHead: fixture.recipient.expected.rosterHead };
      const consumedTarget = await sender.lookupFriendTarget(exactLookup, targetGuard);
      assert.equal(consumedTarget.peerDeviceId, initialTarget.peerDeviceId);
      assert.equal(consumedTarget.issuedNotBeforeMs, initialTarget.issuedNotBeforeMs);
      assert(consumedTarget.expiresAtMs <= expiresAtMs && consumedTarget.expiresAtMs > Date.now());
      assert.deepEqual(consumedTarget.roster, initialTarget.roster);
      assert.deepEqual(consumedTarget.chain, []);
      assert.deepEqual(await sender.lookupFriendTarget(exactLookup, targetGuard), consumedTarget);
      await assert.rejects(sender.lookupFriendTarget({ ...exactLookup, requestId: 'c'.repeat(64) }, targetGuard), deny);
      await assert.rejects(sender.lookupFriendTarget({ ...exactLookup, recipientDeviceId: fixture.sibling.expected.deviceId }, targetGuard), deny);
      await assert.rejects(foreign.lookupFriendTarget(exactLookup, targetGuard), deny);
      if (resolveNativeTarget) await resolveNativeTarget(consumedTarget);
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
        assert.deepEqual(await changeCode('revoke', codeId), { status: 'revoked', codeId });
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
        const hiddenCodeId = '1'.repeat(64);
        const hidden = await changeCode('issue', hiddenCodeId, 5);
        assert.equal(hidden.status, 'indeterminate');
        assert.equal(hidden.codeId, hiddenCodeId);
        assert.equal(Object.hasOwn(hidden, 'friendCode'), false);
        assert.deepEqual(await changeCode('revoke', hiddenCodeId), { status: 'revoked', codeId: hiddenCodeId });
        await exerciseOwnInvites(fixture, adapter, signal);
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
  console.error(error.stack ?? error.message);
  process.exitCode = 1;
});
