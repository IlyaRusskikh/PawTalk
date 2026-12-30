'use strict';

// Native cryptographic qualification only. Host v4 and live pinned HTTPS are
// separate gates; this fixture must never activate the stock preaccept route.
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { createHash, generateKeyPairSync, randomBytes, sign } = require('node:crypto');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');

const electronPath = path.resolve(process.env.PAWTALK_TEST_SIGNAL_RELAY_ELECTRON ||
  path.join(__dirname, '../../../../node_modules/electron/dist/electron.exe'));
const signalPath = path.resolve(process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE ||
  path.join(__dirname, '../../../../plans/friends-dm/crypto-spikes/libsignal/node_modules/@signalapp/libsignal-client'));
const addonPath = path.resolve(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE ||
  path.join(__dirname, '../../../../plans/friends-dm/current-source-sqlcipher-addon/dm-storage-compat.node'));
const id = value => String(value).padStart(64, '0');

async function worker(home, kind, version) {
  const { app } = require('electron');
  const { DMTransactionalState } = require('../electron/dm-transactional-state.cjs');
  const { createDMSignalBinding, provisionDMSignalIdentity, provisionDMSignalPreKeys } =
    require('../electron/dm-signal-binding.cjs');
  const { FriendsPairStore } = require('../electron/friends-pair-store.cjs');
  const { saveFriendsRelationshipRequestFromTransaction } = require('../electron/friends-relationship-proof.cjs');
  const { preparePrivateFriendRequest, preparePrivateFriendResolution,
    verifyPrivateFriendRequest } = require('../electron/friends-request-proof.cjs');
  const { prepareDeadlineRevision } = require('../electron/friends-preaccept-deadline-prototype.cjs');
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
  const roots = [0, 1].map(() => {
    const keys = generateKeyPairSync('ed25519');
    const root = keys.publicKey.export({ format: 'jwk' }).x;
    return { root, privateKey: keys.privateKey, profileId: friendsProfileIdForRoot(root) };
  });
  const recipientKey = generateKeyPairSync('ed25519');
  const recipientDeviceKey = recipientKey.publicKey.export({ format: 'jwk' }).x;
  const recipientDeviceId = createHash('sha256').update(Buffer.from(recipientDeviceKey, 'base64url')).digest('hex');
  const senderKey = generateKeyPairSync('ed25519');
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
  try {
    const at = Date.now();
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
    const requestFields = { requestId: id(1), senderProfileId: sender.profileId,
      senderRoot: roots[1].root, recipientProfileId: recipient.profileId,
      issuedAtMs: at - 2000, expiresAtMs: at + 60_000 };
    let unsigned;
    if (version === '2') {
      const v2 = { ...requestFields, senderDeviceId: sender.deviceId,
        senderDeviceKey, senderRosterHead: id(8), recipientDeviceId: recipient.deviceId,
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
          deviceKey: senderDeviceKey, rosterHead: id(8) }),
        verifyRecipientDevice: () => ({ authoritative: true, deviceId: recipient.deviceId,
          deviceKey: recipientDeviceKey }) }) : await verifyPrivateFriendRequest({ proof: requestProof,
        expectedSenderProfileId: sender.profileId, expectedRecipientProfileId: recipient.profileId,
        pinnedSenderRoot: roots[1].root, nowMs: at });
    assert.equal(verified.status, 'verified');
    const request = verified.request;
    const pair = { localProfileId: sender.profileId, peerProfileId: recipient.profileId,
      blocked: false, closedThroughMs: 0, revision: 1, changedAtMs: at - 2000,
      friendSinceMs: null, requests: [{ requestId: request.requestId,
        requestDigest: request.requestDigest, senderProfileId: sender.profileId,
        recipientProfileId: recipient.profileId, issuedAtMs: request.issuedAtMs,
        expiresAtMs: request.expiresAtMs, status: 'pending',
        ...(version === '2' && { version: 2, decisionFloor: 'decision-epoch-v2',
          recipientDeviceId: recipient.deviceId, senderDeviceId: sender.deviceId,
          senderRosterHead: id(8) }) }] };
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
    if (kind === 'shorten') prepared = prepareDeadlineRevision({ request, senderRoot: roots[1].root,
      issuedAtMs: at, revision: 1, expiresAtMs: at + 30_000 });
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
      relayId: id(3), generationId: id(5) };
    const sealer = createPreacceptSignalSealer({ api, local: sender,
      peer: { ...recipient, publicKey: identities[0].getPublicKey() } });
    const staged = await stagePreacceptEvent({ storage: sending, scope: senderScope,
      logicalId: id(6), kind, proof, requestProof,
      recipients: [{ deviceId: recipient.deviceId, opaqueBearer: randomBytes(32).toString('base64url') }],
      sealPacket: sealer,
      verifySenderDevice: () => ({ authoritative: true, deviceId: sender.deviceId,
        deviceKey: senderDeviceKey, rosterHead: id(8) }),
      verifyRecipientDevice: () => ({ authoritative: true, deviceId: recipient.deviceId,
        deviceKey: recipientDeviceKey }),
      requireCurrent: () => true, now: () => at + 1 });
    assert.equal(staged.status, 'staged');
    const eventPacket = staged.packets[0];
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
    const receiptInput = { storage: receiving, scope: recipientScope,
      eventId: eventPacket.envelopeId, expiresAtMs: eventPacket.expiresAtMs,
      ciphertext: eventPacket.ciphertext, localRoot: roots[0].root,
      senderRoot: roots[1].root, localDeviceKey: recipientDeviceKey,
      openAndSeal: receiver,
      signReceipt: frame => sign(null, frame, recipientKey.privateKey).toString('base64url'),
      verifySenderDevice: () => ({ authoritative: true, deviceId: sender.deviceId,
        deviceKey: senderDeviceKey, rosterHead: id(8) }),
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
    const outcome = await commitPreacceptApplicationReceipt({ storage: sending, scope: senderScope,
      logicalId: id(6), eventId: eventPacket.envelopeId,
      receiptId: result.packet.envelopeId, senderDeviceId: recipient.deviceId,
      deviceKey: recipientDeviceKey, expiresAtMs: eventPacket.expiresAtMs,
      ciphertext: result.packet.ciphertext,
      openPacket: createPreacceptReceiptSignalOpener({ api, local: sender,
        peer: { ...recipient, publicKey: identities[0].getPublicKey() } }),
      requireCurrent: () => true, now: () => at + 3 });
    assert.equal(outcome.status, 'committed');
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
    process.stdout.write(JSON.stringify({ kind, version, eventType: eventPacket.ciphertext[0],
      eventBytes: eventPacket.ciphertext.length, receiptType: result.packet.ciphertext[0],
      receiptBytes: result.packet.ciphertext.length, eventRequestBytes,
      receiptRequestBytes,
      ...(process.env.PAWTALK_DM10_NATIVE_PACKET_EXPORT === '1' && version === '2' && {
        eventCiphertext: eventPacket.ciphertext.toString('base64'),
        receiptCiphertext: result.packet.ciphertext.toString('base64'),
      }) }) + '\n', () => app.exit(0));
  } finally {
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
  }
  // This compares actual libsignal wire classes and sizes. A live Go Relay
  // transcript gate must still compare the complete HTTPS-visible episode.
  if (process.env.PAWTALK_DM10_NATIVE_PACKET_EXPORT === '1') {
    process.stdout.write(JSON.stringify({ shorten: results[2], withdraw: results[3] }) + '\n');
    return;
  }
  process.stdout.write(`DM10_NATIVE_CONTINUATION_PASS event=${results[0].eventBytes}` +
    ` receipt=${results[0].receiptBytes} event_request=${results[0].eventRequestBytes}` +
    ` receipt_request=${results[0].receiptRequestBytes}\n`);
}

if (process.versions.electron) worker(process.argv[2], process.argv[3], process.argv[4]).catch(error => {
  process.stderr.write((error?.stack || String(error)).slice(0, 1200) + '\n');
  require('electron').app.exit(1);
});
else parent().catch(error => { process.stderr.write(error.message + '\n'); process.exitCode = 1; });
