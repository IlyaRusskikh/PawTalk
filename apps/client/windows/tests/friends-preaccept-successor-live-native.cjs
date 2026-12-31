'use strict';

// Test-only two-phase native bridge. Go owns the live pinned HTTPS room; this
// process owns the same three protected Client identities in both phases.
const assert = require('node:assert/strict');
const { createHash, createPrivateKey, createPublicKey, randomBytes, sign } = require('node:crypto');
const fs = require('node:fs/promises');
const { readFileSync } = require('node:fs');
const path = require('node:path');

const signalPath = path.resolve(process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE || '');
const addonPath = path.resolve(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE || '');
const keyFor = (seed, role) => createHash('sha256').update('dm10-native-successor-v1\0')
  .update(seed, 'hex').update(role).digest();
const privateKey = encoded => createPrivateKey({ key: Buffer.from(encoded, 'base64'), format: 'der', type: 'pkcs8' });
const publicBytes = key => Buffer.from(createPublicKey(key).export({ format: 'jwk' }).x, 'base64url');
const publicText = key => createPublicKey(key).export({ format: 'jwk' }).x;

async function prepare(home, input) {
  const { DMTransactionalState } = require('../electron/dm-transactional-state.cjs');
  const { createDMSignalBinding, provisionDMSignalIdentity, provisionDMSignalPreKeys } =
    require('../electron/dm-signal-binding.cjs');
  const { buildVerifiedOrdinaryPreKeyBundle } = require('../electron/friends-signal-prekey-bundle.cjs');
  const { FriendsPairStore } = require('../electron/friends-pair-store.cjs');
  const { saveFriendsRelationshipRequestFromTransaction } = require('../electron/friends-relationship-proof.cjs');
  const { preparePrivateFriendRequestDeviceV2, preparePrivateFriendRequestV2,
    verifyPrivateFriendRequestV2 } =
    require('../electron/friends-request-v2.cjs');
  const { signFriendsSignalPreKeyProof } = require('../electron/friends-signal-prekey.cjs');
  const api = require(signalPath);
  const native = require(addonPath);
  const senderRoot = privateKey(input.sender.rootKey);
  const senderDevice = privateKey(input.sender.deviceKey);
  const successorDevice = privateKey(input.successor.deviceKey);
  const sender = { profileId: input.sender.profileId, deviceId: input.sender.deviceId, registrationId: 42 };
  const recipient = { profileId: input.recipient.profileId, deviceId: input.recipient.deviceId,
    registrationId: 44 };
  const successor = { profileId: input.successor.profileId, deviceId: input.successor.deviceId, registrationId: 43 };
  assert.equal(input.recipient.profileId, successor.profileId);
  assert.equal(createHash('sha256').update(publicBytes(successorDevice)).digest('hex'), successor.deviceId);
  const senderDB = new DMTransactionalState(native.open(path.join(home, 'sender.db'),
    keyFor(input.seed, 'sender'), 'initialize'), sender.profileId);
  const recipientDB = new DMTransactionalState(native.open(path.join(home, 'recipient.db'),
    keyFor(input.seed, 'recipient'), 'initialize'), input.recipient.profileId);
  const successorDB = new DMTransactionalState(native.open(path.join(home, 'successor.db'),
    keyFor(input.seed, 'successor'), 'initialize'), successor.profileId);
  try {
    const requestFields = { requestId: input.requestId, senderProfileId: sender.profileId,
      senderRoot: publicText(senderRoot), recipientProfileId: input.recipient.profileId,
      issuedAtMs: input.nowMs - 2000, expiresAtMs: input.nowMs + 30_000,
      senderDeviceId: sender.deviceId, senderDeviceKey: publicText(senderDevice),
      senderRosterHead: input.sender.rosterHead, recipientDeviceId: input.recipient.deviceId,
      recipientDeviceKey: publicText(privateKey(input.recipient.deviceKey)) };
    const deviceSignature = sign(null, preparePrivateFriendRequestDeviceV2(requestFields),
      senderDevice).toString('base64url');
    const unsigned = preparePrivateFriendRequestV2({ ...requestFields, deviceSignature });
    const requestProof = { ...unsigned.proof,
      signature: sign(null, unsigned.frame, senderRoot).toString('base64url') };
    const verifiedRequest = await verifyPrivateFriendRequestV2({ proof: requestProof,
      expectedSenderProfileId: sender.profileId, expectedRecipientProfileId: successor.profileId,
      pinnedSenderRoot: publicText(senderRoot), nowMs: input.nowMs,
      verifySenderDevice: () => ({ authoritative: true, deviceId: sender.deviceId,
        deviceKey: publicText(senderDevice), rosterHead: input.sender.rosterHead }),
      verifyRecipientDevice: () => ({ authoritative: true, deviceId: input.recipient.deviceId,
        deviceKey: publicText(privateKey(input.recipient.deviceKey)) }) });
    assert.equal(verifiedRequest.status, 'verified');
    const recipientSignal = api.PrivateKey.generate();
    const recipientEc = api.PrivateKey.generate();
    const recipientSigned = api.PrivateKey.generate();
    const recipientPq = api.KEMKeyPair.generate();
    await recipientDB.transaction(async tx => {
      await provisionDMSignalIdentity(tx, recipient, recipientSignal);
      await provisionDMSignalPreKeys(tx, recipient, {
        ec: api.PreKeyRecord.new(71, recipientEc.getPublicKey(), recipientEc),
        signed: api.SignedPreKeyRecord.new(72, input.nowMs, recipientSigned.getPublicKey(),
          recipientSigned, recipientSignal.sign(recipientSigned.getPublicKey().serialize())),
        kyber: api.KyberPreKeyRecord.new(73, input.nowMs, recipientPq,
          recipientSignal.sign(recipientPq.getPublicKey().serialize())),
      });
      await tx.insertState('friends-native-fixture-v1', input.requestId,
        Buffer.from(JSON.stringify(requestProof)));
    });
    const senderSignal = api.PrivateKey.generate();
    const successorSignal = api.PrivateKey.generate();
    const ec = api.PrivateKey.generate();
    const signed = api.PrivateKey.generate();
    const pq = api.KEMKeyPair.generate();
    const signedPublic = signed.getPublicKey();
    const pqPublic = pq.getPublicKey();
    await senderDB.transaction(tx => provisionDMSignalIdentity(tx, sender, senderSignal));
    await successorDB.transaction(async tx => {
      await provisionDMSignalIdentity(tx, successor, successorSignal);
      await provisionDMSignalPreKeys(tx, successor, {
        ec: api.PreKeyRecord.new(61, ec.getPublicKey(), ec),
        signed: api.SignedPreKeyRecord.new(62, input.nowMs, signedPublic, signed,
          successorSignal.sign(signedPublic.serialize())),
        kyber: api.KyberPreKeyRecord.new(63, input.nowMs, pq,
          successorSignal.sign(pqPublic.serialize())),
      });
    });
    const pair = { localProfileId: sender.profileId, peerProfileId: successor.profileId,
      blocked: false, closedThroughMs: 0, revision: 1, changedAtMs: input.nowMs - 2000,
      friendSinceMs: null, requests: [{ requestId: input.requestId,
        requestDigest: verifiedRequest.request.requestDigest, senderProfileId: sender.profileId,
        recipientProfileId: successor.profileId, issuedAtMs: requestProof.issuedAtMs,
        expiresAtMs: requestProof.expiresAtMs, status: 'pending', version: 2,
        decisionFloor: 'decision-epoch-v2', recipientDeviceId: input.recipient.deviceId,
        senderDeviceId: sender.deviceId, senderRosterHead: input.sender.rosterHead }] };
    const pairs = new FriendsPairStore({ storage: senderDB, localProfileId: sender.profileId });
    assert.equal(await pairs.compareAndSetPair(sender.profileId, successor.profileId, null,
      { peerRoot: publicText(privateKey(input.recipient.rootKey)), peerTrust: 'tofu', pair }), true);
    await senderDB.transaction(tx => saveFriendsRelationshipRequestFromTransaction(tx, {
      localProfileId: sender.profileId, peerProfileId: successor.profileId,
      pair, proof: requestProof, nowMs: input.nowMs }));
    const preKeyProof = signFriendsSignalPreKeyProof({ devicePrivateKey: successorDevice,
      version: 1, relayId: input.relayId, generationId: input.generationId,
      profileId: successor.profileId, deviceId: successor.deviceId,
      rosterHead: input.successor.rosterHead, expiresAtMs: input.nowMs + 30_000,
      registrationId: successor.registrationId,
      signalPublicKey: Buffer.from(successorSignal.getPublicKey().serialize()).toString('base64url'),
      signedPreKeyId: 62, signedPreKeyPublic: Buffer.from(signedPublic.serialize()).toString('base64url'),
      signedPreKeySignature: Buffer.from(successorSignal.sign(signedPublic.serialize())).toString('base64url'),
      ecPreKeyId: 61, ecPreKeyPublic: Buffer.from(ec.getPublicKey().serialize()).toString('base64url'),
      pqPreKeyId: 63, pqPreKeyPublic: Buffer.from(pqPublic.serialize()).toString('base64url'),
      pqPreKeySignature: Buffer.from(successorSignal.sign(pqPublic.serialize())).toString('base64url'),
      classification: 'ordinary' });
    const recipientPreKeyProof = signFriendsSignalPreKeyProof({
      devicePrivateKey: privateKey(input.recipient.deviceKey), version: 1,
      relayId: input.relayId, generationId: input.generationId,
      profileId: recipient.profileId, deviceId: recipient.deviceId,
      rosterHead: input.recipient.rosterHead, expiresAtMs: input.nowMs + 12_000,
      registrationId: recipient.registrationId,
      signalPublicKey: Buffer.from(recipientSignal.getPublicKey().serialize()).toString('base64url'),
      signedPreKeyId: 72,
      signedPreKeyPublic: Buffer.from(recipientSigned.getPublicKey().serialize()).toString('base64url'),
      signedPreKeySignature: Buffer.from(recipientSignal.sign(recipientSigned.getPublicKey().serialize())).toString('base64url'),
      ecPreKeyId: 71, ecPreKeyPublic: Buffer.from(recipientEc.getPublicKey().serialize()).toString('base64url'),
      pqPreKeyId: 73, pqPreKeyPublic: Buffer.from(recipientPq.getPublicKey().serialize()).toString('base64url'),
      pqPreKeySignature: Buffer.from(recipientSignal.sign(recipientPq.getPublicKey().serialize())).toString('base64url'),
      classification: 'ordinary' });
    const recipientPeer = { ...recipient, publicKey: recipientSignal.getPublicKey() };
    const originalWire = await senderDB.transaction(async tx => {
      const session = createDMSignalBinding({ api, local: sender, peer: recipientPeer })(tx);
      await session.prepareSession(buildVerifiedOrdinaryPreKeyBundle(api, recipientPreKeyProof).bundle);
      return session.encryptMessage({ senderProfileId: sender.profileId, senderDeviceId: sender.deviceId,
        recipientProfileId: recipient.profileId, recipientDeviceId: recipient.deviceId,
        envelopeId: '4'.repeat(64) }, Buffer.from('original signed request verified'));
    });
    assert.equal(originalWire[0], api.CiphertextMessageType.PreKey);
    await recipientDB.transaction(async tx => {
      const session = createDMSignalBinding({ api, local: recipient,
        peer: { ...sender, publicKey: senderSignal.getPublicKey() } })(tx);
      const opened = await session.decryptMessage({ senderProfileId: sender.profileId,
        senderDeviceId: sender.deviceId, recipientProfileId: recipient.profileId,
        recipientDeviceId: recipient.deviceId, envelopeId: '4'.repeat(64) }, originalWire);
      assert.equal(opened.toString(), 'original signed request verified');
      opened.fill(0);
    });
    originalWire.fill(0);
    const recipientPair = { ...pair, localProfileId: recipient.profileId,
      peerProfileId: sender.profileId };
    const recipientPairs = new FriendsPairStore({ storage: recipientDB,
      localProfileId: recipient.profileId });
    assert.equal(await recipientPairs.compareAndSetPair(recipient.profileId, sender.profileId,
      null, { peerRoot: publicText(senderRoot), peerTrust: 'tofu', pair: recipientPair }), true);
    await recipientDB.transaction(tx => saveFriendsRelationshipRequestFromTransaction(tx, {
      localProfileId: recipient.profileId, peerProfileId: sender.profileId,
      pair: recipientPair, proof: requestProof, nowMs: input.nowMs }));
    return { requestProof, requestDigest: verifiedRequest.request.requestDigest, preKeyProof,
      recipientPreKeyProof,
      senderSignalPublicKey: Buffer.from(senderSignal.getPublicKey().serialize()).toString('base64url') };
  } finally { await Promise.allSettled([senderDB.close(), recipientDB.close(), successorDB.close()]); }
}

async function run(home, input) {
  const { DMTransactionalState } = require('../electron/dm-transactional-state.cjs');
  const { createDMSignalBinding } = require('../electron/dm-signal-binding.cjs');
  const { verifyVersionedRequest } = require('../electron/friends-request-versioned.cjs');
  const { inspectShadowDecisionChainForRequest, prepareShadowDecisionFrame } =
    require('../electron/friends-preaccept-decision-authority-prototype.cjs');
  const { commitDecisionControlPageFromTransaction } =
    require('../electron/friends-preaccept-decision-pages.cjs');
  const { importSuccessorRequestControlFromTransaction } =
    require('../electron/friends-preaccept-successor-import.cjs');
  const { observeFriendDecisionHostChain } = require('../electron/friends-decision-host-chain.cjs');
  const { FriendsPreacceptDecisionCheckpoint } =
    require('../electron/friends-preaccept-decision-checkpoint.cjs');
  const { CredentialStore } = require('../electron/credentials.cjs');
  const { fixtureProtector, fixtureTLS } = require('./dm-relay-roster-publication-client.cjs');
  const { openRelayMailbox } = require('../electron/dm-relay-mailbox.cjs');
  const { signRelayDeviceChallenge } = require('../electron/dm-relay-session.cjs');
  const { reserveSuccessorControlBearer, issueReservedSuccessorControl,
    stageSuccessorRequestControl, sendStagedSuccessorRequestControl } =
    require('../electron/friends-preaccept-successor-outbox.cjs');
  const api = require(signalPath);
  const native = require(addonPath);
  const senderKey = privateKey(input.sender.deviceKey);
  const successorKey = privateKey(input.successor.deviceKey);
  const senderRoot = privateKey(input.sender.rootKey);
  const sender = { profileId: input.sender.profileId, deviceId: input.sender.deviceId, registrationId: 42 };
  const successor = { profileId: input.successor.profileId, deviceId: input.successor.deviceId, registrationId: 43 };
  const openSender = () => new DMTransactionalState(native.open(path.join(home, 'sender.db'),
    keyFor(input.seed, 'sender'), 'open'), sender.profileId);
  let senderDB = openSender();
  const recipientDB = new DMTransactionalState(native.open(path.join(home, 'recipient.db'),
    keyFor(input.seed, 'recipient'), 'open'), input.recipient.profileId);
  let successorDB = new DMTransactionalState(native.open(path.join(home, 'successor.db'),
    keyFor(input.seed, 'successor'), 'open'), successor.profileId);
  const boxes = [];
  try {
    const now = () => input.nowMs + 7;
    const requestProof = input.prepared.requestProof;
    const storedOriginal = await recipientDB.transaction(tx => tx.getState('friends-native-fixture-v1',
      input.prepared.requestProof.requestId));
    assert.ok(storedOriginal);
    assert.deepEqual(JSON.parse(storedOriginal.toString('utf8')), requestProof);
    storedOriginal.fill(0);
    const verified = await verifyVersionedRequest({ proof: requestProof,
      expectedSenderProfileId: sender.profileId, expectedRecipientProfileId: successor.profileId,
      pinnedSenderRoot: publicText(senderRoot), nowMs: now(),
      verifySenderDevice: () => ({ authoritative: true, deviceId: sender.deviceId,
        deviceKey: publicText(senderKey), rosterHead: input.sender.rosterHead }),
      verifyRecipientDevice: () => ({ authoritative: true, deviceId: input.recipient.deviceId,
        deviceKey: publicText(privateKey(input.recipient.deviceKey)) }) });
    assert.equal(verified.status, 'verified');
    const request = verified.request;
    const scope = { localProfileId: sender.profileId, peerProfileId: successor.profileId,
      requestId: request.requestId, requestDigest: request.requestDigest };
    const record = { version: 1, scope: { localProfileId: successor.profileId,
      peerProfileId: sender.profileId, requestId: request.requestId,
      requestDigest: request.requestDigest }, genesis: input.genesis,
      transfers: [], pending: { intent: input.transfer, requesterAck: input.ack }, closure: null };
    const chain = inspectShadowDecisionChainForRequest({ request, record });
    assert.ok(chain);
    assert.equal(createHash('sha256').update(prepareShadowDecisionFrame('genesis', record.genesis))
      .digest('hex'), input.genesisFrameDigest);
    assert.equal(createHash('sha256').update(prepareShadowDecisionFrame('transfer', record.pending.intent))
      .digest('hex'), input.transferFrameDigest);
    assert.equal(chain.phase, 'transferring');
    const hostScope = input.hostArtifact.scope;
    const hostPublic = Buffer.from(input.hostIssuerPublic, 'base64url');
    const credentials = new CredentialStore(path.join(home, 'sender-host-pin'),
      fixtureProtector(keyFor(input.seed, 'host-pin')));
    const hostDecision = { artifact: input.hostArtifact, pinnedPublicKey: hostPublic,
      expectedScope: hostScope, expectedClientNonce: input.hostArtifact.clientNonce,
      expectedHostSchema: 2, checkpoint: new FriendsPreacceptDecisionCheckpoint(credentials) };
    const successorHost = { ...hostDecision, checkpoint: new FriendsPreacceptDecisionCheckpoint(
      new CredentialStore(path.join(home, 'successor-host-pin'),
        fixtureProtector(keyFor(input.seed, 'successor-host-pin')))) };
    const hostObserved = await observeFriendDecisionHostChain({ ...successorHost,
      request, record, nowMs: now() });
    assert.equal(hostObserved?.matched, true);
    const importInput = { localProfileId: successor.profileId, localDeviceId: successor.deviceId,
      pinnedSenderRoot: publicText(senderRoot),
      verifySenderDevice: () => ({ authoritative: true, deviceId: sender.deviceId,
        deviceKey: publicText(senderKey), rosterHead: input.sender.rosterHead }),
      verifyRecipientDevice: () => ({ authoritative: true, deviceId: input.recipient.deviceId,
        deviceKey: publicText(privateKey(input.recipient.deviceKey)) }),
      hostDecision: successorHost, hostObserved, requireCurrent: () => true, nowMs: now() };
    const route = { relayId: input.relayId, generationId: input.generationId };
    const device = { peerProfileId: successor.profileId, deviceId: successor.deviceId,
      deviceKey: publicText(successorKey), rosterHead: input.successor.rosterHead,
      expiresAtMs: input.prepared.preKeyProof.expiresAtMs };
    const openTLS = fixtureTLS({ origin: input.dialOrigin, certPem: input.certPem },
      input.origin, input.fingerprint, { pinOnly: true });
    const openBox = async (party, entry, key, scopes) => {
      const box = await openRelayMailbox({ origin: input.origin,
        expected: { relayId: input.relayId, generationId: input.generationId,
          profileId: party.profileId, deviceId: party.deviceId,
          rosterHead: entry.rosterHead, fingerprint: input.fingerprint, scopes },
        openTLS, signChallenge: fields => signRelayDeviceChallenge({ ...fields,
          deviceKey: key, clock: () => input.nowMs }) });
      boxes.push(box);
      return box;
    };
    const senderBox = await openBox(sender, input.sender, senderKey, 1);
    const claimed = await senderBox.claimFriendDecisionSuccessorPreKey({ requesterId: sender.profileId,
      requestId: request.requestId, decisionTransfer: input.transfer, decisionAck: input.ack });
    assert.deepEqual(claimed, input.prepared.preKeyProof);
    const bearerInput = { storage: senderDB, scope, request, requestProof,
      pinnedLocalRoot: publicText(senderRoot), record, successorDeviceId: successor.deviceId,
      hostDecision, expiresAtMs: input.nowMs + 30_000,
      verifySenderDevice: () => ({ authoritative: true, deviceId: sender.deviceId,
        deviceKey: publicText(senderKey), rosterHead: input.sender.rosterHead }),
      verifyRecipientDevice: () => ({ authoritative: true, deviceId: input.recipient.deviceId,
        deviceKey: publicText(privateKey(input.recipient.deviceKey)) }),
      requireCurrent: () => true, now };
    const reserved = await reserveSuccessorControlBearer(bearerInput);
    assert.equal(reserved.status, 'reserved');
    const withCurrent = callback => callback(() => true);
    const issueInput = { storage: senderDB, mailbox: senderBox, scope,
      successorDeviceId: successor.deviceId, request, requestProof,
      pinnedLocalRoot: publicText(senderRoot), record, hostDecision,
      requireCurrent: () => true, withCurrent, now };
    assert.equal((await issueReservedSuccessorControl(issueInput)).expiresAtMs, reserved.expiresAtMs);
    const stageInput = { ...bearerInput, api, local: sender, route, device,
      preKeyProof: claimed, opaqueBearer: reserved.opaqueBearer,
      newId: () => randomBytes(32).toString('hex') };
    const staged = await stageSuccessorRequestControl(stageInput);
    assert.equal(staged.status, 'staged');
    await senderDB.close();
    senderDB = openSender();
    assert.equal((await reserveSuccessorControlBearer({ ...bearerInput, storage: senderDB })).opaqueBearer,
      reserved.opaqueBearer);
    assert.equal((await issueReservedSuccessorControl({ ...issueInput, storage: senderDB })).expiresAtMs,
      reserved.expiresAtMs);
    const repeated = await stageSuccessorRequestControl({ ...stageInput, storage: senderDB,
      newId: () => { throw new Error('DUPLICATE_SIGNAL_ENCRYPTION'); } });
    assert.equal(repeated.status, 'already-staged');
    assert.deepEqual(repeated.packets, staged.packets);
    assert.equal((await sendStagedSuccessorRequestControl({ storage: senderDB, mailbox: senderBox,
      scope, successorDeviceId: successor.deviceId, request, requestProof,
      pinnedLocalRoot: publicText(senderRoot), record, hostDecision,
      requireCurrent: () => true, withCurrent, now })).status, 'submitted');
    assert.equal(await senderBox.release(), true);
    const successorBox = await openBox(successor, input.successor, successorKey, 2);
    let completed = null;
    const observed = [];
    for (const packet of staged.packets) {
      const pending = await successorBox.pendingOpaqueFriendEvents();
      assert.ok(pending.items.some(item => item.eventId === packet.envelopeId));
      const fetched = await successorBox.fetchOpaqueFriendEvent({ senderId: sender.profileId,
        envelopeId: packet.envelopeId });
      assert.deepEqual(fetched.ciphertext, packet.ciphertext);
      const opened = await successorDB.transaction(async tx => {
        const signal = createDMSignalBinding({ api, local: successor,
          peer: { ...sender, publicKey: api.PublicKey.deserialize(
            Buffer.from(input.prepared.senderSignalPublicKey, 'base64url')) } })(tx);
        const plaintext = await signal.decryptMessage({ senderProfileId: sender.profileId,
          senderDeviceId: sender.deviceId, recipientProfileId: successor.profileId,
          recipientDeviceId: successor.deviceId, envelopeId: packet.envelopeId }, fetched.ciphertext);
        try {
          const opened = await commitDecisionControlPageFromTransaction(tx,
            { scope: record.scope, plaintext });
          if (opened.record) {
            const payload = JSON.parse(opened.record.toString('utf8'));
            const imported = await importSuccessorRequestControlFromTransaction(tx,
              { ...importInput, payload });
            assert.equal(imported.status, 'imported');
          }
          return opened;
        }
        finally { plaintext.fill(0); }
      });
      await successorBox.ackOpaqueFriendEvent({ senderId: sender.profileId,
        envelopeId: packet.envelopeId,
        digest: createHash('sha256').update(packet.ciphertext).digest('hex') });
      observed.push({ type: packet.ciphertext[0], bytes: packet.ciphertext.length });
      if (opened.record) completed = opened.record;
    }
    assert.ok(completed);
    const payload = JSON.parse(completed.toString('utf8'));
    completed.fill(0);
    assert.equal(payload.kind, 'successor-request-transfer');
    assert.deepEqual(payload.requestProof, requestProof);
    assert.deepEqual(payload.record, record);
    assert.equal(inspectShadowDecisionChainForRequest({ request, record: payload.record }).phase,
      'transferring');
    await successorDB.close();
    successorDB = new DMTransactionalState(native.open(path.join(home, 'successor.db'),
      keyFor(input.seed, 'successor'), 'open'), successor.profileId);
    const persisted = await successorDB.transaction(tx => importSuccessorRequestControlFromTransaction(tx,
      { ...importInput, payload }));
    assert.equal(persisted.status, 'already-imported');
    const forged = structuredClone(payload);
    forged.requestProof.signature = 'A'.repeat(86);
    assert.equal((await successorDB.transaction(tx => importSuccessorRequestControlFromTransaction(tx,
      { ...importInput, payload: forged }))).status, 'unavailable');
    assert.deepEqual((await successorBox.pendingOpaqueFriendEvents()).items, []);
    assert.equal(await successorBox.release(), true);
    for (const packet of staged.packets) packet.ciphertext.fill(0);
    for (const packet of repeated.packets) packet.ciphertext.fill(0);
    return { packets: observed, requestDigest: request.requestDigest,
      successorBearer: reserved.opaqueBearer,
      successorSession: await successorDB.transaction(tx => createDMSignalBinding({ api,
        local: successor, peer: { ...sender, publicKey: api.PublicKey.deserialize(
          Buffer.from(input.prepared.senderSignalPublicKey, 'base64url')) } })(tx).hasCurrentSession()) };
  } finally {
    await Promise.allSettled(boxes.map(box => box.close()));
    await Promise.allSettled([senderDB.close(), recipientDB.close(), successorDB.close()]);
  }
}

async function main() {
  const { app } = require('electron');
  assert.equal(process.platform, 'win32');
  app.setPath('userData', path.join(process.argv[2], 'electron'));
  app.disableHardwareAcceleration();
  app.commandLine.appendSwitch('disable-background-networking');
  await app.whenReady();
  const input = JSON.parse(readFileSync(0, 'utf8'));
  const result = process.argv[3] === 'prepare' ? await prepare(process.argv[2], input) :
    process.argv[3] === 'run' ? await run(process.argv[2], input) :
      process.argv[3] === 'outcome' ? await require('./friends-preaccept-successor-outcome-native.cjs')
        .outcome(process.argv[2], input, keyFor) : null;
  assert.ok(result);
  process.stdout.write(JSON.stringify(result) + '\n', () => app.exit(0));
}
if (process.versions.electron) main().catch(error => {
  process.stderr.write((error?.stack || String(error)).slice(0, 2000) + '\n');
  require('electron').app.exit(1);
});
