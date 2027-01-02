'use strict';

// Native cryptographic qualification only. Host v4 and live pinned HTTPS are
// separate gates; this fixture must never activate the stock preaccept route.
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, sign } = require('node:crypto');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const { readFileSync } = require('node:fs');

const electronPath = path.resolve(process.env.PAWTALK_TEST_SIGNAL_RELAY_ELECTRON ||
  path.join(__dirname, '../../../../node_modules/electron/dist/electron.exe'));
const signalPath = path.resolve(process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE ||
  path.join(__dirname, '../../../../plans/friends-dm/crypto-spikes/libsignal/node_modules/@signalapp/libsignal-client'));
const addonPath = path.resolve(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE ||
  path.join(__dirname, '../../../../plans/friends-dm/current-source-sqlcipher-addon/dm-storage-compat.node'));
const id = value => String(value).padStart(64, '0');

async function worker(home, kind, version, liveInput = null) {
  const { app } = require('electron');
  const { DMTransactionalState } = require('../electron/dm-transactional-state.cjs');
  const { createDMSignalBinding, provisionDMSignalIdentity, provisionDMSignalPreKeys } =
    require('../electron/dm-signal-binding.cjs');
  const { FriendsPairStore } = require('../electron/friends-pair-store.cjs');
  const { saveFriendsRelationshipRequestFromTransaction } = require('../electron/friends-relationship-proof.cjs');
  const { preparePrivateFriendRequest, preparePrivateFriendResolution,
    verifyPrivateFriendRequest } = require('../electron/friends-request-proof.cjs');
  const { prepareDeadlineRevision, prepareDeadlineDeviceFrame } =
    require('../electron/friends-preaccept-deadline-prototype.cjs');
  const { preparePrivateFriendRequestDeviceV2, preparePrivateFriendRequestV2 } =
    require('../electron/friends-request-v2.cjs');
  const { preparePreacceptWithdrawalDeviceV2, preparePreacceptWithdrawalV2 } =
    require('../electron/friends-preaccept-withdraw-v2.cjs');
  const { stagePreacceptEvent, createPreacceptSignalSealer } =
    require('../electron/friends-preaccept-event-outbox.cjs');
  const { createPreacceptSignalReceiver, commitPreacceptEventAndReceipt } =
    require('../electron/friends-preaccept-receive.cjs');
  const { createPreacceptReceiptSignalOpener, commitPreacceptApplicationReceipt } =
    require('../electron/friends-preaccept-outcome.cjs');
  const { friendsProfileIdForRoot } = require('../electron/friends-root-public.cjs');
  const { CredentialStore } = require('../electron/credentials.cjs');
  const { FriendsPreacceptDecisionCheckpoint } = require('../electron/friends-preaccept-decision-checkpoint.cjs');
  const { inspectShadowDecisionChainForRequest, prepareShadowDecisionFrame,
    recordShadowDecisionGenesis, stageShadowDecisionTransfer,
    applyShadowRequesterDecisionAckFromTransaction, confirmShadowDecisionTransfer,
    readShadowDecisionRecordFromTransaction } =
    require('../electron/friends-preaccept-decision-authority-prototype.cjs');
  const { preparePreacceptDecisionAck } = require('../electron/friends-preaccept-decision-ack.cjs');
  const { encodeDecisionControlPages, commitDecisionControlPageFromTransaction } =
    require('../electron/friends-preaccept-decision-pages.cjs');
  const { reserveSuccessorControlBearer, issueReservedSuccessorControl,
    stageSuccessorRequestControl,
    sendStagedSuccessorRequestControl } =
    require('../electron/friends-preaccept-successor-outbox.cjs');
  const { signFriendsSignalPreKeyProof } = require('../electron/friends-signal-prekey.cjs');
  const { signatureFrame } = require('../../../../shared/framing.mjs');
  const { fixtureProtector } = require('./dm-relay-roster-publication-client.cjs');
  const { fixtureTLS } = require('./dm-relay-roster-publication-client.cjs');
  const { openRelayMailbox } = require('../electron/dm-relay-mailbox.cjs');
  const { signRelayDeviceChallenge } = require('../electron/dm-relay-session.cjs');
  assert.equal(process.platform, 'win32');
  assert.equal(process.arch, 'x64');
  assert.equal(process.versions.electron, '45.2.1');
  assert.ok(['shorten', 'withdraw'].includes(kind));
  assert.ok(['1', '2'].includes(version));
  app.setPath('userData', path.join(home, 'electron'));
  app.disableHardwareAcceleration();
  app.commandLine.appendSwitch('disable-background-networking');
  await app.whenReady();
  const api = require(signalPath);
  const native = require(addonPath);
  const fromLive = encoded => {
    const privateKey = createPrivateKey({ key: Buffer.from(encoded, 'base64'), format: 'der', type: 'pkcs8' });
    return { privateKey, publicKey: createPublicKey(privateKey) };
  };
  const roots = [0, 1].map(index => {
    const keys = liveInput ? fromLive(index === 0 ? liveInput.recipient.rootKey : liveInput.sender.rootKey)
      : generateKeyPairSync('ed25519');
    const root = keys.publicKey.export({ format: 'jwk' }).x;
    return { root, privateKey: keys.privateKey, profileId: friendsProfileIdForRoot(root) };
  });
  const recipientKey = liveInput ? fromLive(liveInput.recipient.deviceKey) : generateKeyPairSync('ed25519');
  const recipientDeviceKey = recipientKey.publicKey.export({ format: 'jwk' }).x;
  const recipientDeviceId = createHash('sha256').update(Buffer.from(recipientDeviceKey, 'base64url')).digest('hex');
  const senderKey = liveInput ? fromLive(liveInput.sender.deviceKey) : generateKeyPairSync('ed25519');
  const senderDeviceKey = senderKey.publicKey.export({ format: 'jwk' }).x;
  const senderDeviceId = createHash('sha256').update(Buffer.from(senderDeviceKey, 'base64url')).digest('hex');
  const recipient = { profileId: roots[0].profileId, deviceId: recipientDeviceId, registrationId: 41 };
  const sender = { profileId: roots[1].profileId, deviceId: senderDeviceId, registrationId: 42 };
  const identities = [api.PrivateKey.generate(), api.PrivateKey.generate()];
  const storageKeys = [randomBytes(32), randomBytes(32)];
  const files = [path.join(home, 'recipient.db'), path.join(home, 'sender.db')];
  const open = (index, mode) => new DMTransactionalState(native.open(files[index], storageKeys[index], mode),
    roots[index].profileId);
  let receiving = open(0, 'initialize');
  let sending = open(1, 'initialize');
  const liveBoxes = [];
  let liveEventId;
  let transportPage = async (_direction, packet) => ({ ciphertext: packet.ciphertext, ack: async () => {} });
  let transportReceipt = async packet => ({ ciphertext: packet.ciphertext, ack: async () => {} });
  try {
    const at = liveInput?.nowMs ?? Date.now();
    const ecPrivate = api.PrivateKey.generate();
    const signedPrivate = api.PrivateKey.generate();
    const pqPrivate = api.KEMKeyPair.generate();
    const signedPublic = signedPrivate.getPublicKey();
    const pqPublic = pqPrivate.getPublicKey();
    const bundle = api.PreKeyBundle.new(recipient.registrationId, 1, 21, ecPrivate.getPublicKey(), 22,
      signedPublic, identities[0].sign(signedPublic.serialize()), identities[0].getPublicKey(),
      23, pqPublic, identities[0].sign(pqPublic.serialize()));
    await receiving.transaction(async tx => {
      await provisionDMSignalIdentity(tx, recipient, identities[0]);
      await provisionDMSignalPreKeys(tx, recipient, {
        ec: api.PreKeyRecord.new(21, ecPrivate.getPublicKey(), ecPrivate),
        signed: api.SignedPreKeyRecord.new(22, at, signedPublic, signedPrivate,
          identities[0].sign(signedPublic.serialize())),
        kyber: api.KyberPreKeyRecord.new(23, at, pqPrivate, identities[0].sign(pqPublic.serialize())),
      });
    });
    await sending.transaction(tx => provisionDMSignalIdentity(tx, sender, identities[1]));
    const requestFields = { requestId: liveInput?.requestId ?? id(1), senderProfileId: sender.profileId,
      senderRoot: roots[1].root, recipientProfileId: recipient.profileId,
      issuedAtMs: at - 2000, expiresAtMs: at + 60_000 };
    let unsigned;
    if (version === '2') {
      const v2 = { ...requestFields, senderDeviceId: sender.deviceId,
        senderDeviceKey, senderRosterHead: liveInput?.sender.rosterHead ?? id(8), recipientDeviceId: recipient.deviceId,
        recipientDeviceKey };
      const deviceSignature = sign(null, preparePrivateFriendRequestDeviceV2(v2),
        senderKey.privateKey).toString('base64url');
      unsigned = preparePrivateFriendRequestV2({ ...v2, deviceSignature });
    } else unsigned = preparePrivateFriendRequest(requestFields);
    const requestProof = { ...unsigned.proof,
      signature: sign(null, unsigned.frame, roots[1].privateKey).toString('base64url') };
    const verified = version === '2' ? await require('../electron/friends-request-v2.cjs')
      .verifyPrivateFriendRequestV2({ proof: requestProof,
        expectedSenderProfileId: sender.profileId, expectedRecipientProfileId: recipient.profileId,
        pinnedSenderRoot: roots[1].root, nowMs: at,
        verifySenderDevice: () => ({ authoritative: true, deviceId: sender.deviceId,
          deviceKey: senderDeviceKey, rosterHead: liveInput?.sender.rosterHead ?? id(8) }),
        verifyRecipientDevice: () => ({ authoritative: true, deviceId: recipient.deviceId,
          deviceKey: recipientDeviceKey }) }) : await verifyPrivateFriendRequest({ proof: requestProof,
        expectedSenderProfileId: sender.profileId, expectedRecipientProfileId: recipient.profileId,
        pinnedSenderRoot: roots[1].root, nowMs: at });
    assert.equal(verified.status, 'verified');
    const request = verified.request;
    if (liveInput) {
      assert.equal(sender.profileId, liveInput.sender.profileId);
      assert.equal(sender.deviceId, liveInput.sender.deviceId);
      assert.equal(recipient.profileId, liveInput.recipient.profileId);
      assert.equal(recipient.deviceId, liveInput.recipient.deviceId);
      const openTLS = fixtureTLS({ origin: liveInput.dialOrigin, certPem: liveInput.certPem },
        liveInput.origin, liveInput.fingerprint, { pinOnly: true });
      const openBox = async (party, source, key) => {
        const mailbox = await openRelayMailbox({ origin: liveInput.origin,
          expected: { relayId: liveInput.relayId, generationId: liveInput.generationId,
            profileId: party.profileId, deviceId: party.deviceId, rosterHead: source.rosterHead,
            fingerprint: liveInput.fingerprint, scopes: 3 }, openTLS,
          signChallenge: fields => signRelayDeviceChallenge({ ...fields, deviceKey: key.privateKey,
            clock: () => at }) });
        assert.equal(mailbox.supportsPreacceptControl, true);
        liveBoxes.push(mailbox);
        return mailbox;
      };
      const senderBox = await openBox(sender, liveInput.sender, senderKey);
      const recipientBox = await openBox(recipient, liveInput.recipient, recipientKey);
      const bearers = { forward: randomBytes(32).toString('base64url'), reverse: randomBytes(32).toString('base64url') };
      const expiresAtMs = liveInput.expiresAtMs;
      await senderBox.issueOpaqueFriendCapability({ recipientId: recipient.profileId,
        recipientDeviceId: recipient.deviceId, requestId: request.requestId,
        opaqueBearer: bearers.forward, expiresAtMs });
      await recipientBox.issueOpaqueFriendControlCapability({ recipientId: sender.profileId,
        recipientDeviceId: sender.deviceId, requestId: request.requestId,
        opaqueBearer: bearers.reverse, expiresAtMs });
      transportPage = async (direction, packet) => {
        const source = direction === 'reverse' ? recipientBox : senderBox;
        const destination = direction === 'reverse' ? senderBox : recipientBox;
        const sourceParty = direction === 'reverse' ? recipient : sender;
        const destinationParty = direction === 'reverse' ? sender : recipient;
        const submission = { recipientId: destinationParty.profileId,
          recipientDeviceId: destinationParty.deviceId, requestId: request.requestId,
          envelopeId: packet.envelopeId, opaqueBearer: bearers[direction], expiresAtMs,
          ciphertext: packet.ciphertext };
        const sequence = await source.submitOpaqueFriendEvent(submission);
        assert.equal(await source.submitOpaqueFriendEvent(submission), sequence);
        const pending = await destination.pendingOpaqueFriendEvents();
        assert.ok(pending.items.some(item => item.eventId === packet.envelopeId &&
          item.senderId === sourceParty.profileId && item.requestId === request.requestId));
        const fetched = await destination.fetchOpaqueFriendEvent({ senderId: sourceParty.profileId,
          envelopeId: packet.envelopeId });
        assert.deepEqual(fetched.ciphertext, packet.ciphertext);
        return { ciphertext: fetched.ciphertext, ack: () => destination.ackOpaqueFriendEvent({
          senderId: sourceParty.profileId, envelopeId: packet.envelopeId,
          digest: createHash('sha256').update(packet.ciphertext).digest('hex') }) };
      };
      transportReceipt = async packet => {
        const submission = { recipientId: sender.profileId, recipientDeviceId: sender.deviceId,
          requestId: liveEventId, envelopeId: packet.envelopeId, expiresAtMs,
          ciphertext: packet.ciphertext };
        const sequence = await recipientBox.submitOpaqueFriendReceipt(submission);
        assert.equal(await recipientBox.submitOpaqueFriendReceipt(submission), sequence);
        const pending = await senderBox.pendingOpaqueFriendReceipts();
        assert.ok(pending.items.some(item => item.envelopeId === packet.envelopeId &&
          item.requestId === liveEventId));
        const fetched = await senderBox.fetchOpaqueFriendReceipt({ senderId: recipient.profileId,
          requestId: liveEventId, envelopeId: packet.envelopeId });
        assert.deepEqual(fetched.ciphertext, packet.ciphertext);
        return { ciphertext: fetched.ciphertext, ack: () => senderBox.ackOpaqueFriendReceipt({
          senderId: recipient.profileId, requestId: liveEventId, envelopeId: packet.envelopeId,
          digest: createHash('sha256').update(packet.ciphertext).digest('hex') }) };
      };
    }
    const pair = { localProfileId: sender.profileId, peerProfileId: recipient.profileId,
      blocked: false, closedThroughMs: 0, revision: 1, changedAtMs: at - 2000,
      friendSinceMs: null, requests: [{ requestId: request.requestId,
        requestDigest: request.requestDigest, senderProfileId: sender.profileId,
        recipientProfileId: recipient.profileId, issuedAtMs: request.issuedAtMs,
        expiresAtMs: request.expiresAtMs, status: 'pending',
        ...(version === '2' && { version: 2, decisionFloor: 'decision-epoch-v2',
          recipientDeviceId: recipient.deviceId, senderDeviceId: sender.deviceId,
          senderRosterHead: liveInput?.sender.rosterHead ?? id(8) }) }] };
    const senderPairs = new FriendsPairStore({ storage: sending, localProfileId: sender.profileId });
    assert.equal(await senderPairs.compareAndSetPair(sender.profileId, recipient.profileId, null,
      { peerRoot: roots[0].root, peerTrust: 'tofu', pair }), true);
    await sending.transaction(tx => saveFriendsRelationshipRequestFromTransaction(tx, {
      localProfileId: sender.profileId, peerProfileId: recipient.profileId, pair,
      proof: requestProof, nowMs: at }));
    const recipientPair = { ...pair, localProfileId: recipient.profileId, peerProfileId: sender.profileId };
    const recipientPairs = new FriendsPairStore({ storage: receiving, localProfileId: recipient.profileId });
    assert.equal(await recipientPairs.compareAndSetPair(recipient.profileId, sender.profileId, null,
      { peerRoot: roots[1].root, peerTrust: 'tofu', pair: recipientPair }), true);
    await receiving.transaction(tx => saveFriendsRelationshipRequestFromTransaction(tx, {
      localProfileId: recipient.profileId, peerProfileId: sender.profileId,
      pair: recipientPair, proof: requestProof, nowMs: at }));
    const originalWire = await sending.transaction(async tx => {
      const session = createDMSignalBinding({ api, local: sender,
        peer: { ...recipient, publicKey: identities[0].getPublicKey() } })(tx);
      await session.prepareSession(bundle);
      return session.encryptMessage({ senderProfileId: sender.profileId, senderDeviceId: sender.deviceId,
        recipientProfileId: recipient.profileId, recipientDeviceId: recipient.deviceId,
        envelopeId: id(2) }, Buffer.from('original signed request already verified'));
    });
    assert.equal(originalWire[0], api.CiphertextMessageType.PreKey);
    let prepared;
    if (kind === 'shorten') {
      const deadline = { request, senderRoot: roots[1].root, issuedAtMs: at,
        revision: 1, expiresAtMs: at + 30_000 };
      prepared = prepareDeadlineRevision({ ...deadline,
        ...(version === '2' && { deviceSignature: sign(null,
          prepareDeadlineDeviceFrame(deadline), senderKey.privateKey).toString('base64url') }) });
    }
    else if (version === '2') {
      const deviceFrame = preparePreacceptWithdrawalDeviceV2({ request, issuedAtMs: at });
      prepared = preparePreacceptWithdrawalV2({ request, issuedAtMs: at,
        deviceSignature: sign(null, deviceFrame, senderKey.privateKey).toString('base64url') });
    } else prepared = preparePrivateFriendResolution({ request, kind: 'withdraw',
      actorProfileId: sender.profileId, actorRoot: roots[1].root, issuedAtMs: at });
    assert.ok(prepared);
    const proof = { ...(prepared.event ?? prepared.proof),
      signature: sign(null, prepared.frame, roots[1].privateKey).toString('base64url') };
    const senderScope = { localProfileId: sender.profileId, localDeviceId: sender.deviceId,
      peerProfileId: recipient.profileId, requestId: request.requestId,
      relayId: liveInput?.relayId ?? id(3), generationId: liveInput?.generationId ?? id(5) };
    const sealer = createPreacceptSignalSealer({ api, local: sender,
      peer: { ...recipient, publicKey: identities[0].getPublicKey() } });
    const staged = await stagePreacceptEvent({ storage: sending, scope: senderScope,
      logicalId: id(6), kind, proof, requestProof,
      recipients: [{ deviceId: recipient.deviceId, opaqueBearer: randomBytes(32).toString('base64url') }],
      sealPacket: sealer,
      verifySenderDevice: () => ({ authoritative: true, deviceId: sender.deviceId,
        deviceKey: senderDeviceKey, rosterHead: liveInput?.sender.rosterHead ?? id(8) }),
      verifyRecipientDevice: () => ({ authoritative: true, deviceId: recipient.deviceId,
        deviceKey: recipientDeviceKey }),
      requireCurrent: () => true, now: () => at + 1 });
    assert.equal(staged.status, 'staged');
    const eventPacket = staged.packets[0];
    liveEventId = eventPacket.envelopeId;
    assert.equal(eventPacket.ciphertext[0], api.CiphertextMessageType.PreKey);
    const recipientScope = { localProfileId: recipient.profileId, localDeviceId: recipient.deviceId,
      peerProfileId: sender.profileId, peerDeviceId: sender.deviceId,
      relayId: senderScope.relayId, generationId: senderScope.generationId,
      requestId: request.requestId };
    const receiver = createPreacceptSignalReceiver({ api, local: recipient,
      peer: { ...sender, publicKey: identities[1].getPublicKey() } });
    await assert.rejects(receiving.transaction(tx => receiver({ tx, scope: recipientScope,
      eventId: eventPacket.envelopeId, receiptId: id(7), ciphertext: eventPacket.ciphertext,
      plaintext: () => { throw new Error('OFFLINE_EVENT_OPENED'); } })), /active Signal continuation/);
    await receiving.transaction(async tx => {
      const session = createDMSignalBinding({ api, local: recipient,
        peer: { ...sender, publicKey: identities[1].getPublicKey() } })(tx);
      const plaintext = await session.decryptMessage({ senderProfileId: sender.profileId,
        senderDeviceId: sender.deviceId, recipientProfileId: recipient.profileId,
        recipientDeviceId: recipient.deviceId, envelopeId: id(2) }, originalWire);
      plaintext.fill(0);
    });
    originalWire.fill(0);
    await sending.close();
    sending = open(1, 'open');
    const deliveredEvent = await transportPage('forward', eventPacket);
    const receiptInput = { storage: receiving, scope: recipientScope,
      eventId: eventPacket.envelopeId, expiresAtMs: eventPacket.expiresAtMs,
      ciphertext: deliveredEvent.ciphertext, localRoot: roots[0].root,
      senderRoot: roots[1].root, localDeviceKey: recipientDeviceKey,
      openAndSeal: receiver,
      signReceipt: frame => sign(null, frame, recipientKey.privateKey).toString('base64url'),
      verifySenderDevice: () => ({ authoritative: true, deviceId: sender.deviceId,
        deviceKey: senderDeviceKey, rosterHead: liveInput?.sender.rosterHead ?? id(8) }),
      verifyRecipientDevice: () => ({ authoritative: true, deviceId: recipient.deviceId,
        deviceKey: recipientDeviceKey }),
      requireCurrent: () => true, policy: 'community-members', maximumRequests: 8,
      now: () => at + 2 };
    const sessionKey = `${recipient.profileId}.${recipient.deviceId}:` +
      `${sender.profileId}.${sender.deviceId}`;
    const before = await receiving.transaction(tx => tx.getState('session', sessionKey));
    await assert.rejects(commitPreacceptEventAndReceipt({ ...receiptInput,
      scope: { ...recipientScope, relayId: id(9) } }), /Invalid preaccept event plaintext/);
    const after = await receiving.transaction(tx => tx.getState('session', sessionKey));
    assert.deepEqual(after, before);
    before.fill(0); after.fill(0);
    const result = await commitPreacceptEventAndReceipt(receiptInput);
    await deliveredEvent.ack();
    assert.equal(result.status, 'committed');
    assert.equal(result.outcome, kind === 'withdraw' ? 'closed' : 'shortened');
    assert.equal(result.packet.ciphertext[0], api.CiphertextMessageType.Whisper);
    const eventRequestBytes = Buffer.byteLength(JSON.stringify({ op: 'submitOpaqueFriendEvent',
      ...Object.fromEntries(Object.entries(eventPacket).filter(([field]) => field !== 'ciphertext')),
      ciphertext: eventPacket.ciphertext.toString('base64') }));
    const receiptRequestBytes = Buffer.byteLength(JSON.stringify({ op: 'submitOpaqueFriendReceipt',
      ...Object.fromEntries(Object.entries(result.packet).filter(([field]) => field !== 'ciphertext')),
      ciphertext: result.packet.ciphertext.toString('base64') }));
    // The Go HTTP reader currently allows 6,144 bytes per ordinary mailbox
    // request. These are the exact JSON shapes produced by the Client adapter.
    assert.ok(eventRequestBytes <= 6144);
    assert.ok(receiptRequestBytes <= 6144);
    await receiving.close();
    receiving = open(0, 'open');
    const deliveredReceipt = await transportReceipt(result.packet);
    const outcome = await commitPreacceptApplicationReceipt({ storage: sending, scope: senderScope,
      logicalId: id(6), eventId: eventPacket.envelopeId,
      receiptId: result.packet.envelopeId, senderDeviceId: recipient.deviceId,
      deviceKey: recipientDeviceKey, expiresAtMs: eventPacket.expiresAtMs,
      ciphertext: deliveredReceipt.ciphertext,
      openPacket: createPreacceptReceiptSignalOpener({ api, local: sender,
        peer: { ...recipient, publicKey: identities[0].getPublicKey() } }),
      requireCurrent: () => true, now: () => at + 3 });
    assert.equal(outcome.status, 'committed');
    await deliveredReceipt.ack();
    assert.equal(outcome.addressed, kind === 'withdraw' ? 'addressed-closed-unverified' : 'addressed-shortened-unverified');
    const same = await commitPreacceptApplicationReceipt({ storage: sending, scope: senderScope,
      logicalId: id(6), eventId: eventPacket.envelopeId,
      receiptId: result.packet.envelopeId, senderDeviceId: recipient.deviceId,
      deviceKey: recipientDeviceKey, expiresAtMs: eventPacket.expiresAtMs,
      ciphertext: result.packet.ciphertext,
      openPacket: () => { throw new Error('DUPLICATE_ENTERED_SIGNAL'); },
      requireCurrent: () => true, now: () => at + 4 });
    assert.equal(same.status, 'already-committed');
    await receiving.transaction(async tx => {
      const localName = `${recipient.profileId}.${recipient.deviceId}`;
      assert.deepEqual(await tx.getState('prekey-ec-spent', `${localName}:21`), Buffer.of(1));
      assert.equal(await tx.getState('prekey-ec', `${localName}:21`), null);
    });
    let controlPages = 0;
    let maxControlCipherBytes = 0;
    if (version === '2') {
      const decisionScope = { localProfileId: recipient.profileId,
        peerProfileId: sender.profileId, requestId: request.requestId,
        requestDigest: request.requestDigest };
      const signed = (type, fields, key) => ({ ...fields, signature: sign(null,
        prepareShadowDecisionFrame(type, fields), key).toString('base64url') });
      const successor = generateKeyPairSync('ed25519');
      const successorKey = successor.publicKey.export({ format: 'jwk' }).x;
      const successorId = createHash('sha256').update(Buffer.from(successorKey, 'base64url')).digest('hex');
      const genesis = signed('genesis', { version: 1, scope: decisionScope,
        holderDeviceId: recipient.deviceId, holderDeviceKey: recipientDeviceKey,
        rosterHead: liveInput?.recipient.rosterHead ?? id(8), issuedAtMs: request.issuedAtMs,
        expiresAtMs: request.expiresAtMs }, recipientKey.privateKey);
      const head = createHash('sha256').update(JSON.stringify(genesis)).digest('hex');
      const intent = signed('transfer', { version: 1, scope: decisionScope,
        fromEpoch: 1, toEpoch: 2, fromDeviceId: recipient.deviceId,
        toDeviceId: successorId, toDeviceKey: successorKey, rosterHead: id(9),
        predecessor: head, issuedAtMs: at, expiresAtMs: at + 30_000 }, recipientKey.privateKey);
      const decisionRecord = { version: 1, scope: decisionScope, genesis,
        transfers: [], pending: intent, closure: null };
      assert.equal(inspectShadowDecisionChainForRequest({ request, record: decisionRecord }).phase,
        'transferring');
      const decisionCommon = { storage: receiving, scope: decisionScope, request,
        requireCurrent: () => true, now: () => at + 3 };
      assert.equal((await recordShadowDecisionGenesis({ ...decisionCommon, input: genesis })).phase, 'active');
      assert.equal((await stageShadowDecisionTransfer({ ...decisionCommon, input: intent })).phase,
        'transferring');
      const pages = encodeDecisionControlPages({ scope: decisionScope,
        record: Buffer.from(JSON.stringify(decisionRecord)) }).pages;
      controlPages = pages.length;
      assert.ok(controlPages >= 2 && controlPages <= 16);
      const controlWire = await receiving.transaction(async tx => {
        const signal = createDMSignalBinding({ api, local: recipient,
          peer: { ...sender, publicKey: identities[1].getPublicKey() } })(tx);
        const packets = [];
        for (let index = 0; index < pages.length; index++) {
          const envelopeId = id(100 + index);
          const ciphertext = await signal.encryptMessage({ senderProfileId: recipient.profileId,
            senderDeviceId: recipient.deviceId, recipientProfileId: sender.profileId,
            recipientDeviceId: sender.deviceId, envelopeId }, pages[index]);
          assert.ok(ciphertext.length <= 3072);
          maxControlCipherBytes = Math.max(maxControlCipherBytes, ciphertext.length);
          await tx.insertState('friends-control-fixture', envelopeId, ciphertext);
          packets.push({ envelopeId, ciphertext });
        }
        return packets;
      });
      await receiving.close();
      receiving = open(0, 'open');
      let completed = null;
      for (const packet of controlWire) {
        const retry = await receiving.transaction(tx => tx.getState('friends-control-fixture', packet.envelopeId));
        assert.deepEqual(retry, packet.ciphertext);
        retry.fill(0);
        const delivered = await transportPage('reverse', packet);
        const result = await sending.transaction(async tx => {
          const signal = createDMSignalBinding({ api, local: sender,
            peer: { ...recipient, publicKey: identities[0].getPublicKey() } })(tx);
          const plaintext = await signal.decryptMessage({ senderProfileId: recipient.profileId,
            senderDeviceId: recipient.deviceId, recipientProfileId: sender.profileId,
            recipientDeviceId: sender.deviceId, envelopeId: packet.envelopeId }, delivered.ciphertext);
          try { return await commitDecisionControlPageFromTransaction(tx,
            { scope: decisionScope, plaintext }); }
          finally { plaintext.fill(0); }
        });
        await delivered.ack();
        if (result.record) completed = result.record;
      }
      assert.ok(completed);
      const imported = JSON.parse(completed.toString('utf8'));
      completed.fill(0);
      assert.equal(inspectShadowDecisionChainForRequest({ request, record: imported }).phase,
        'transferring');
      const credentialKey = randomBytes(32);
      const credentialDir = path.join(home, 'sender-decision-credentials');
      const credentials = () => new CredentialStore(credentialDir, fixtureProtector(credentialKey));
      assert.equal((await new FriendsPreacceptDecisionCheckpoint(credentials()).observe({
        request, record: imported })).decision, 'observed');
      await sending.close();
      sending = open(1, 'open');
      assert.equal((await new FriendsPreacceptDecisionCheckpoint(credentials()).observe({
        request, record: imported })).decision, 'observed');
      assert.equal((await new FriendsPreacceptDecisionCheckpoint(credentials()).observe({
        request, record: { ...imported, pending: null } })).decision, 'rollback-or-fork');
      const preparedAck = preparePreacceptDecisionAck({ request, intent, issuedAtMs: at + 5 });
      assert.ok(preparedAck);
      const requesterAck = { ...preparedAck.proof,
        signature: sign(null, preparedAck.frame, roots[1].privateKey).toString('base64url') };
      const ackPages = encodeDecisionControlPages({ scope: decisionScope,
        record: Buffer.from(JSON.stringify({ version: 1, kind: 'handoff-ack', proof: requesterAck })) }).pages;
      const ackWire = await sending.transaction(async tx => {
        const signal = createDMSignalBinding({ api, local: sender,
          peer: { ...recipient, publicKey: identities[0].getPublicKey() } })(tx);
        const packets = [];
        for (let index = 0; index < ackPages.length; index++) {
          const envelopeId = id(200 + index);
          const ciphertext = await signal.encryptMessage({ senderProfileId: sender.profileId,
            senderDeviceId: sender.deviceId, recipientProfileId: recipient.profileId,
            recipientDeviceId: recipient.deviceId, envelopeId }, ackPages[index]);
          assert.ok(ciphertext.length <= 3072);
          maxControlCipherBytes = Math.max(maxControlCipherBytes, ciphertext.length);
          await tx.insertState('friends-control-fixture', envelopeId, ciphertext);
          packets.push({ envelopeId, ciphertext });
        }
        return packets;
      });
      await sending.close();
      sending = open(1, 'open');
      let verifiedAck = false;
      for (const packet of ackWire) {
        const exactRetry = await sending.transaction(tx => tx.getState('friends-control-fixture', packet.envelopeId));
        assert.deepEqual(exactRetry, packet.ciphertext);
        exactRetry.fill(0);
        const delivered = await transportPage('forward', packet);
        await receiving.transaction(async tx => {
          const signal = createDMSignalBinding({ api, local: recipient,
            peer: { ...sender, publicKey: identities[1].getPublicKey() } })(tx);
          const plaintext = await signal.decryptMessage({ senderProfileId: sender.profileId,
            senderDeviceId: sender.deviceId, recipientProfileId: recipient.profileId,
            recipientDeviceId: recipient.deviceId, envelopeId: packet.envelopeId }, delivered.ciphertext);
          try {
            const assembled = await commitDecisionControlPageFromTransaction(tx,
              { scope: decisionScope, plaintext });
            if (assembled.record) {
              const control = JSON.parse(assembled.record.toString('utf8'));
              assembled.record.fill(0);
              assert.equal(control.kind, 'handoff-ack');
              assert.equal((await applyShadowRequesterDecisionAckFromTransaction(tx, {
                scope: decisionScope, request, proof: control.proof, nowMs: at + 6 })).status,
              'recorded');
              verifiedAck = true;
            }
          } finally { plaintext.fill(0); }
        });
        await delivered.ack();
      }
      assert.equal(verifiedAck, true);
      if (!liveInput && kind === 'shorten') {
        // A successor is a separate SQLCipher device. The original requester
        // must start a fresh Signal session; no old recipient ratchet crosses.
        const successorStoreKey = randomBytes(32);
        const successorFile = path.join(home, 'successor.db');
        let successorStore = new DMTransactionalState(native.open(successorFile, successorStoreKey, 'initialize'),
          recipient.profileId);
        try {
          const successorParty = { profileId: recipient.profileId, deviceId: successorId, registrationId: 43 };
          const successorIdentity = api.PrivateKey.generate();
          const successorEC = api.PrivateKey.generate();
          const successorSigned = api.PrivateKey.generate();
          const successorPQ = api.KEMKeyPair.generate();
          const successorSignedPublic = successorSigned.getPublicKey();
          const successorPQPublic = successorPQ.getPublicKey();
          await successorStore.transaction(async tx => {
            await provisionDMSignalIdentity(tx, successorParty, successorIdentity);
            await provisionDMSignalPreKeys(tx, successorParty, {
              ec: api.PreKeyRecord.new(61, successorEC.getPublicKey(), successorEC),
              signed: api.SignedPreKeyRecord.new(62, at, successorSignedPublic, successorSigned,
                successorIdentity.sign(successorSignedPublic.serialize())),
              kyber: api.KyberPreKeyRecord.new(63, at, successorPQ,
                successorIdentity.sign(successorPQPublic.serialize())),
            });
          });
          const relayRoute = { relayId: id(90), generationId: id(91) };
          const successorRosterHead = intent.rosterHead;
          const preKeyProof = signFriendsSignalPreKeyProof({ devicePrivateKey: successor.privateKey,
            version: 1, relayId: relayRoute.relayId, generationId: relayRoute.generationId,
            profileId: recipient.profileId, deviceId: successorId,
            rosterHead: successorRosterHead, expiresAtMs: at + 30_000,
            registrationId: successorParty.registrationId,
            signalPublicKey: Buffer.from(successorIdentity.getPublicKey().serialize()).toString('base64url'),
            signedPreKeyId: 62, signedPreKeyPublic: Buffer.from(successorSignedPublic.serialize()).toString('base64url'),
            signedPreKeySignature: Buffer.from(successorIdentity.sign(successorSignedPublic.serialize())).toString('base64url'),
            ecPreKeyId: 61, ecPreKeyPublic: Buffer.from(successorEC.getPublicKey().serialize()).toString('base64url'),
            pqPreKeyId: 63, pqPreKeyPublic: Buffer.from(successorPQPublic.serialize()).toString('base64url'),
            pqPreKeySignature: Buffer.from(successorIdentity.sign(successorPQPublic.serialize())).toString('base64url'),
            classification: 'ordinary' });
          const ackedRecord = await receiving.transaction(tx => readShadowDecisionRecordFromTransaction(tx,
            decisionScope));
          const proofIssuer = generateKeyPairSync('ed25519');
          const issuerPublic = Buffer.from(proofIssuer.publicKey.export({ format: 'jwk' }).x, 'base64url');
          const hostScope = { project: 'pawtalk-012345abcdef', serverId: 'd'.repeat(32),
            cutoverDigest: id(92), relayId: relayRoute.relayId, generationId: relayRoute.generationId };
          const hostHead = { revision: 6, operation: id(93), digest: id(94) };
          const hostDecisionRow = { requesterId: sender.profileId, requestId: request.requestId,
            friendRequestDigest: request.requestDigest, recipientId: recipient.profileId,
            currentDeviceId: recipient.deviceId, epoch: 1, headDigest: head,
            phase: 'TRANSFERRING', pendingDigest: createHash('sha256').update(JSON.stringify(intent)).digest('hex'),
            ackDigest: createHash('sha256').update(JSON.stringify(requesterAck)).digest('hex'), closedAtMs: 0 };
          const nonce = id(95);
          const hostArtifact = { schema: 2, scope: hostScope, head: hostHead,
            decision: hostDecisionRow, clientNonce: nonce, expiresAtMs: at + 5000,
            issuerKeyId: createHash('sha256').update(issuerPublic).digest('hex') };
          const hostFrame = signatureFrame('pawtalk-friend-decision-host-attestation-v2',
            hostScope.project, hostScope.serverId, hostScope.cutoverDigest,
            hostScope.relayId, hostScope.generationId, String(hostHead.revision),
            hostHead.operation, hostHead.digest, hostDecisionRow.requesterId,
            hostDecisionRow.requestId, hostDecisionRow.friendRequestDigest,
            hostDecisionRow.recipientId, hostDecisionRow.currentDeviceId,
            String(hostDecisionRow.epoch), hostDecisionRow.headDigest, hostDecisionRow.phase,
            hostDecisionRow.pendingDigest, hostDecisionRow.ackDigest,
            String(hostDecisionRow.closedAtMs), nonce, String(hostArtifact.expiresAtMs),
            hostArtifact.issuerKeyId);
          hostArtifact.signature = sign(null, hostFrame, proofIssuer.privateKey).toString('base64url');
          const hostDecision = { artifact: hostArtifact, pinnedPublicKey: issuerPublic,
            expectedScope: hostScope, expectedClientNonce: nonce, expectedHostSchema: 2,
            checkpoint: new FriendsPreacceptDecisionCheckpoint(credentials()) };
          const successorScope = { localProfileId: sender.profileId, peerProfileId: recipient.profileId,
            requestId: request.requestId, requestDigest: request.requestDigest };
          const successorDevice = { peerProfileId: recipient.profileId, deviceId: successorId,
            deviceKey: successorKey, rosterHead: successorRosterHead, expiresAtMs: at + 30_000 };
          const stageInput = { storage: sending, api, local: sender, route: relayRoute,
            device: successorDevice, preKeyProof, scope: successorScope, requestProof,
            pinnedLocalRoot: roots[1].root, record: ackedRecord, hostDecision,
            expiresAtMs: at + 30_000,
            verifySenderDevice: () => ({ authoritative: true, deviceId: sender.deviceId,
              deviceKey: senderDeviceKey, rosterHead: id(8) }),
            verifyRecipientDevice: () => ({ authoritative: true, deviceId: recipient.deviceId,
              deviceKey: recipientDeviceKey }),
            requireCurrent: () => true, now: () => at + 7,
            newId: (() => { let n = 500; return () => id(n++); })() };
          const reserved = await reserveSuccessorControlBearer({ storage: sending,
            scope: successorScope, request, requestProof, pinnedLocalRoot: roots[1].root,
            record: ackedRecord, successorDeviceId: successorId, hostDecision,
            expiresAtMs: at + 30_000, verifySenderDevice: stageInput.verifySenderDevice,
            verifyRecipientDevice: stageInput.verifyRecipientDevice, requireCurrent: () => true,
            now: () => at + 7 });
          assert.equal(reserved.status, 'reserved');
          stageInput.opaqueBearer = reserved.opaqueBearer;
          const issued = [];
          const issueInput = { storage: sending, mailbox: {
            issueFriendDecisionSuccessorControl: async (input, guard) => {
              await guard.withSend(() => issued.push(input));
              return { expiresAtMs: input.expiresAtMs };
            } }, scope: successorScope, successorDeviceId: successorId,
          request, requestProof, pinnedLocalRoot: roots[1].root,
          record: ackedRecord, hostDecision, requireCurrent: () => true,
          withCurrent: callback => callback(() => true), now: () => at + 7 };
          assert.equal((await issueReservedSuccessorControl(issueInput)).expiresAtMs, at + 30_000);
          assert.equal(issued[0].opaqueBearer, reserved.opaqueBearer);
          assert.equal((await stageSuccessorRequestControl({ ...stageInput,
            hostDecision: { ...hostDecision, artifact: { ...hostArtifact, clientNonce: id(96) } },
            newId: () => { throw new Error('UNVERIFIED_HOST_ENCRYPTED'); } })).status, 'unavailable');
          const staged = await stageSuccessorRequestControl(stageInput);
          assert.equal(staged.status, 'staged');
          assert.ok(staged.packets.length > 1);
          await sending.close();
          sending = open(1, 'open');
          const repeatedBearer = await reserveSuccessorControlBearer({ storage: sending,
            scope: successorScope, request, requestProof, pinnedLocalRoot: roots[1].root,
            record: ackedRecord, successorDeviceId: successorId, hostDecision,
            expiresAtMs: at + 30_000, verifySenderDevice: stageInput.verifySenderDevice,
            verifyRecipientDevice: stageInput.verifyRecipientDevice, requireCurrent: () => true,
            now: () => at + 7,
            newBearer: () => { throw new Error('DUPLICATE_BEARER'); } });
          assert.equal(repeatedBearer.status, 'already-reserved');
          assert.equal(repeatedBearer.opaqueBearer, reserved.opaqueBearer);
          assert.equal((await issueReservedSuccessorControl({ ...issueInput, storage: sending })).expiresAtMs,
            at + 30_000);
          assert.equal(issued[1].opaqueBearer, reserved.opaqueBearer);
          const repeated = await stageSuccessorRequestControl({ ...stageInput, storage: sending,
            newId: () => { throw new Error('DUPLICATE_ENCRYPTION'); } });
          assert.equal(repeated.status, 'already-staged');
          assert.deepEqual(repeated.packets, staged.packets);
          const submitted = [];
          const sent = await sendStagedSuccessorRequestControl({ storage: sending,
            mailbox: { supportsPreacceptEvents: true,
              submitOpaqueFriendEvent: async (packet, guard) => {
                await guard.withSend(() => submitted.push({ ...packet,
                  ciphertext: Buffer.from(packet.ciphertext) }));
                return String(submitted.length);
              } }, scope: successorScope, successorDeviceId: successorId,
            request, requestProof, pinnedLocalRoot: roots[1].root,
            record: ackedRecord, hostDecision,
            requireCurrent: () => true, withCurrent: callback => callback(() => true),
            now: () => at + 7 });
          assert.equal(sent.status, 'submitted');
          assert.equal(sent.count, staged.packets.length);
          assert.equal((await sendStagedSuccessorRequestControl({ storage: sending,
            mailbox: { supportsPreacceptEvents: true,
              submitOpaqueFriendEvent: () => { throw new Error('STALE_HOST_SENT'); } },
            scope: successorScope, successorDeviceId: successorId, request, requestProof,
            pinnedLocalRoot: roots[1].root, record: ackedRecord,
            hostDecision: { ...hostDecision, artifact: { ...hostArtifact, clientNonce: id(96) } },
            requireCurrent: () => true, withCurrent: callback => callback(() => true),
            now: () => at + 8 })).status, 'unavailable');
          assert.equal((await sendStagedSuccessorRequestControl({ storage: sending,
            mailbox: { supportsPreacceptEvents: true,
              submitOpaqueFriendEvent: () => { throw new Error('REVOKED_ROUTE_SENT'); } },
            scope: successorScope, successorDeviceId: successorId, request, requestProof,
            pinnedLocalRoot: roots[1].root,
            record: ackedRecord, hostDecision, requireCurrent: () => false,
            withCurrent: callback => callback(() => false), now: () => at + 8 })).status, 'unavailable');
          for (let index = 0; index < submitted.length; index++) {
            assert.deepEqual(submitted[index].ciphertext, staged.packets[index].ciphertext);
            assert.equal(submitted[index].opaqueBearer, stageInput.opaqueBearer);
          }
          let transferred = null;
          for (const packet of staged.packets) {
            const opened = await successorStore.transaction(async tx => {
              const signal = createDMSignalBinding({ api, local: successorParty,
                peer: { ...sender, publicKey: identities[1].getPublicKey() } })(tx);
              const plaintext = await signal.decryptMessage({ senderProfileId: sender.profileId,
                senderDeviceId: sender.deviceId, recipientProfileId: recipient.profileId,
                recipientDeviceId: successorId, envelopeId: packet.envelopeId }, packet.ciphertext);
              try { return await commitDecisionControlPageFromTransaction(tx,
                { scope: decisionScope, plaintext }); }
              finally { plaintext.fill(0); }
            });
            if (opened.record) transferred = opened.record;
          }
          assert.ok(transferred);
          const payload = JSON.parse(transferred.toString('utf8'));
          transferred.fill(0);
          assert.equal(payload.kind, 'successor-request-transfer');
          assert.deepEqual(payload.requestProof, requestProof);
          assert.deepEqual(payload.record, ackedRecord);
          assert.equal(inspectShadowDecisionChainForRequest({ request, record: payload.record }).phase,
            'transferring');
          await successorStore.close();
          successorStore = new DMTransactionalState(native.open(successorFile, successorStoreKey, 'open'),
            recipient.profileId);
          assert.equal(await successorStore.transaction(tx => createDMSignalBinding({ api,
            local: successorParty, peer: { ...sender, publicKey: identities[1].getPublicKey() } })(tx)
            .hasCurrentSession()), true);
          const protectedBytes = await fs.readFile(successorFile);
          assert.equal(protectedBytes.includes(Buffer.from(requestProof.signature)), false);
          assert.equal(protectedBytes.includes(Buffer.from(ackedRecord.pending.requesterAck.signature)), false);
          for (const packet of staged.packets) packet.ciphertext.fill(0);
          for (const packet of repeated.packets) packet.ciphertext.fill(0);
        } finally {
          await successorStore.close();
          successorStoreKey.fill(0);
        }
      }
      const confirmation = signed('confirm', { version: 1, scope: decisionScope,
        transferDigest: createHash('sha256').update(JSON.stringify(intent)).digest('hex'),
        requesterAckDigest: createHash('sha256').update(JSON.stringify(requesterAck)).digest('hex'),
        deviceId: successorId, issuedAtMs: at + 7 }, successor.privateKey);
      assert.equal((await confirmShadowDecisionTransfer({ ...decisionCommon, storage: receiving,
        now: () => at + 8, input: confirmation })).phase, 'active');
      const confirmed = await receiving.transaction(tx => readShadowDecisionRecordFromTransaction(tx,
        decisionScope));
      assert.equal(inspectShadowDecisionChainForRequest({ request, record: confirmed }).epoch, 2);
      const finalPages = encodeDecisionControlPages({ scope: decisionScope,
        record: Buffer.from(JSON.stringify(confirmed)) }).pages;
      const finalWire = await receiving.transaction(async tx => {
        const signal = createDMSignalBinding({ api, local: recipient,
          peer: { ...sender, publicKey: identities[1].getPublicKey() } })(tx);
        const packets = [];
        for (let index = 0; index < finalPages.length; index++) {
          const envelopeId = id(300 + index);
          const ciphertext = await signal.encryptMessage({ senderProfileId: recipient.profileId,
            senderDeviceId: recipient.deviceId, recipientProfileId: sender.profileId,
            recipientDeviceId: sender.deviceId, envelopeId }, finalPages[index]);
          assert.ok(ciphertext.length <= 3072);
          maxControlCipherBytes = Math.max(maxControlCipherBytes, ciphertext.length);
          await tx.insertState('friends-control-fixture', envelopeId, ciphertext);
          packets.push({ envelopeId, ciphertext });
        }
        return packets;
      });
      let verifiedFinal = false;
      for (const packet of finalWire) {
        const delivered = await transportPage('reverse', packet);
        await sending.transaction(async tx => {
          const signal = createDMSignalBinding({ api, local: sender,
            peer: { ...recipient, publicKey: identities[0].getPublicKey() } })(tx);
          const plaintext = await signal.decryptMessage({ senderProfileId: recipient.profileId,
            senderDeviceId: recipient.deviceId, recipientProfileId: sender.profileId,
            recipientDeviceId: sender.deviceId, envelopeId: packet.envelopeId }, delivered.ciphertext);
          try {
            const assembled = await commitDecisionControlPageFromTransaction(tx,
              { scope: decisionScope, plaintext });
            if (assembled.record) {
              const control = JSON.parse(assembled.record.toString('utf8'));
              assembled.record.fill(0);
              assert.equal(inspectShadowDecisionChainForRequest({ request, record: control }).epoch, 2);
              assert.equal((await new FriendsPreacceptDecisionCheckpoint(credentials()).observe({
                request, record: control })).decision, 'observed');
              verifiedFinal = true;
            }
          } finally { plaintext.fill(0); }
        });
        await delivered.ack();
      }
      assert.equal(verifiedFinal, true);
      controlPages += ackPages.length + finalPages.length;
      credentialKey.fill(0);
    }
    if (liveInput) for (const mailbox of liveBoxes) {
      assert.deepEqual(await mailbox.pendingOpaqueFriendEvents(), { items: [], nextCursor: null });
    }
    process.stdout.write(JSON.stringify({ kind, version, eventType: eventPacket.ciphertext[0],
      eventBytes: eventPacket.ciphertext.length, receiptType: result.packet.ciphertext[0],
      receiptBytes: result.packet.ciphertext.length, eventRequestBytes, controlPages,
      maxControlCipherBytes,
      receiptRequestBytes,
      ...(process.env.PAWTALK_DM10_NATIVE_PACKET_EXPORT === '1' && version === '2' && {
        eventCiphertext: eventPacket.ciphertext.toString('base64'),
        receiptCiphertext: result.packet.ciphertext.toString('base64'),
      }) }) + '\n', () => app.exit(0));
  } finally {
    await Promise.allSettled(liveBoxes.map(mailbox => mailbox.close()));
    storageKeys.forEach(key => key.fill(0));
    await Promise.allSettled([receiving.close(), sending.close()]);
  }
}

async function parent() {
  const results = [];
  for (const version of ['1', '2']) for (const kind of ['shorten', 'withdraw']) {
    const home = await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-dm10-native-'));
    try {
      const env = { ...process.env };
      delete env.ELECTRON_RUN_AS_NODE;
      const child = spawn(electronPath, [__filename, home, kind, version], { env, windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'] });
      let stdout = '';
      let stderr = '';
      child.stdout.on('data', chunk => { stdout += chunk.toString(); });
      child.stderr.on('data', chunk => { stderr += chunk.toString().slice(0, 400); });
      let timer;
      try {
        const status = await Promise.race([new Promise((resolve, reject) => {
          child.once('close', (code, signal) => resolve({ code, signal }));
          child.once('error', reject);
        }), new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('DM10 native timeout')), 45_000); })]);
        assert.equal(status.code, 0, `DM10 ${kind} native exit: ${stderr}`);
        results.push(JSON.parse(stdout.trim()));
      } finally { clearTimeout(timer); if (child.exitCode === null) child.kill('SIGKILL'); }
    } finally { await fs.rm(home, { recursive: true, force: true }); }
  }
  for (let index = 0; index < results.length; index += 2) {
    assert.equal(results[index].eventType, results[index + 1].eventType);
    assert.equal(results[index].receiptType, results[index + 1].receiptType);
    assert.equal(results[index].eventBytes, results[index + 1].eventBytes);
    assert.equal(results[index].receiptBytes, results[index + 1].receiptBytes);
    assert.equal(results[index].eventRequestBytes, results[index + 1].eventRequestBytes);
    assert.equal(results[index].receiptRequestBytes, results[index + 1].receiptRequestBytes);
    assert.equal(results[index].controlPages, results[index + 1].controlPages);
    assert.equal(results[index].maxControlCipherBytes, results[index + 1].maxControlCipherBytes);
  }
  // This compares actual libsignal wire classes and sizes. A live Go Relay
  // transcript gate must still compare the complete HTTPS-visible episode.
  if (process.env.PAWTALK_DM10_NATIVE_PACKET_EXPORT === '1') {
    process.stdout.write(JSON.stringify({ shorten: results[2], withdraw: results[3] }) + '\n');
    return;
  }
  process.stdout.write(`DM10_NATIVE_CONTINUATION_PASS event=${results[0].eventBytes}` +
    ` receipt=${results[0].receiptBytes} event_request=${results[0].eventRequestBytes}` +
    ` receipt_request=${results[0].receiptRequestBytes}` +
    ` decision_pages=${results[2].controlPages} decision_cipher=${results[2].maxControlCipherBytes}\n`);
}

if (process.versions.electron) worker(process.argv[2], process.argv[3], process.argv[4],
  process.argv[5] === '--go-live' ? JSON.parse(readFileSync(0, 'utf8')) : null).catch(error => {
  process.stderr.write((error?.stack || String(error)).slice(0, 1200) + '\n');
  require('electron').app.exit(1);
});
else parent().catch(error => { process.stderr.write(error.message + '\n'); process.exitCode = 1; });
