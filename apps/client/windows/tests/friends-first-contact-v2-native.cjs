'use strict';

// Isolated Windows qualification. No v2 network route, issuer or stock Main
// activation is installed. Secrets exist only in disposable SQLCipher profiles.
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

async function worker(home, mode) {
  const { app } = require('electron');
  const { DMTransactionalState } = require('../electron/dm-transactional-state.cjs');
  const { createDMSignalBinding, provisionDMSignalIdentity, provisionDMSignalPreKeys } =
    require('../electron/dm-signal-binding.cjs');
  const { stageOpaqueWithdrawal, commitOpaqueWithdrawalPair, commitOpaqueWithdrawalAfterRequest } =
    require('../electron/friends-first-contact-v2-inbox.cjs');
  const { commitFirstContactPacket } = require('../electron/friends-first-contact-inbox.cjs');
  const { preparePrivateFriendRequest, preparePrivateFriendResolution, verifyPrivateFriendRequest } =
    require('../electron/friends-request-proof.cjs');
  const { preparePrivateContactCard } = require('../electron/friends-contact-card.cjs');
  const { friendsProfileIdForRoot } = require('../electron/friends-root-public.cjs');
  const { FriendsPairStore } = require('../electron/friends-pair-store.cjs');
  const { readReceivedFriendWithdrawalFromTransaction } = require('../electron/friends-request-withdraw-pending.cjs');
  assert.equal(process.platform, 'win32');
  assert.equal(process.arch, 'x64');
  assert.equal(process.versions.electron, '45.2.1');
  assert.equal(path.dirname(home), path.resolve(os.tmpdir()));
  assert.match(path.basename(home), /^pawtalk-ear18-v2-/);
  assert.ok(['withdraw-first', 'request-first'].includes(mode));
  app.setPath('userData', path.join(home, 'electron'));
  app.disableHardwareAcceleration();
  app.commandLine.appendSwitch('disable-background-networking');
  await app.whenReady();
  const api = require(signalPath);
  const native = require(addonPath);
  const roots = [0, 1].map(() => {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const root = publicKey.export({ format: 'jwk' }).x;
    return { root, privateKey, profileId: friendsProfileIdForRoot(root) };
  });
  const recipient = { profileId: roots[0].profileId, deviceId: id(3), registrationId: 41 };
  const sender = { profileId: roots[1].profileId, deviceId: id(4), registrationId: 42 };
  const identities = [api.PrivateKey.generate(), api.PrivateKey.generate()];
  const storageKeys = [randomBytes(32), randomBytes(32)];
  const files = [path.join(home, 'recipient.db'), path.join(home, 'sender.db')];
  const open = (index, mode) => new DMTransactionalState(native.open(files[index], storageKeys[index], mode),
    roots[index].profileId);
  let receiving = open(0, 'initialize');
  const sending = open(1, 'initialize');
  try {
    const nowMs = Date.now();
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
        signed: api.SignedPreKeyRecord.new(22, nowMs, signedPublic, signedPrivate,
          identities[0].sign(signedPublic.serialize())),
        kyber: api.KyberPreKeyRecord.new(23, nowMs, pqPrivate, identities[0].sign(pqPublic.serialize())),
      });
    });
    await sending.transaction(tx => provisionDMSignalIdentity(tx, sender, identities[1]));
    const requestEventId = id(1);
    const unsigned = preparePrivateFriendRequest({ requestId: requestEventId, senderProfileId: sender.profileId,
      senderRoot: roots[1].root, recipientProfileId: recipient.profileId,
      issuedAtMs: nowMs - 2000, expiresAtMs: nowMs + 60_000 });
    const requestProof = { ...unsigned.proof,
      signature: sign(null, unsigned.frame, roots[1].privateKey).toString('base64url') };
    const verified = await verifyPrivateFriendRequest({ proof: requestProof,
      expectedSenderProfileId: sender.profileId, expectedRecipientProfileId: recipient.profileId,
      pinnedSenderRoot: roots[1].root, nowMs });
    assert.equal(verified.status, 'verified');
    const resolution = preparePrivateFriendResolution({ request: verified.request, kind: 'withdraw',
      actorProfileId: sender.profileId, actorRoot: roots[1].root, issuedAtMs: nowMs - 1000 });
    const withdrawalProof = { ...resolution.proof,
      signature: sign(null, resolution.frame, roots[1].privateKey).toString('base64url') };
    const withdrawalEventId = createHash('sha256').update(JSON.stringify(withdrawalProof)).digest('hex');
    const preparedCard = preparePrivateContactCard({ profileId: sender.profileId, profileRoot: roots[1].root,
      purpose: 'identity-only', routes: [], expiresAtMs: nowMs + 10_000,
      maxLifetimeMs: 24 * 60 * 60 * 1000, clock: () => nowMs - 1000 });
    assert.equal(preparedCard.status, 'prepared-card');
    const senderCard = { ...preparedCard.card,
      signature: sign(null, preparedCard.frame, roots[1].privateKey).toString('base64url') };
    const plaintexts = [
      Buffer.from(JSON.stringify({ version: 1, kind: 'friend-request', proof: requestProof, senderCard })),
      Buffer.from(JSON.stringify({ version: 2, kind: 'friend-withdraw', requestProof, withdrawalProof })),
    ];
    const wires = await sending.transaction(async tx => {
      const binding = createDMSignalBinding({ api, local: sender,
        peer: { ...recipient, publicKey: identities[0].getPublicKey() } })(tx);
      await binding.prepareSession(bundle);
      const address = envelopeId => ({ senderProfileId: sender.profileId, senderDeviceId: sender.deviceId,
        recipientProfileId: recipient.profileId, recipientDeviceId: recipient.deviceId, envelopeId });
      return [await binding.encryptMessage(address(requestEventId), plaintexts[0]),
        await binding.encryptMessage(address(withdrawalEventId), plaintexts[1])];
    });
    plaintexts.forEach(bytes => bytes.fill(0));
    assert.equal(wires[0][0], api.CiphertextMessageType.PreKey);
    assert.equal(wires[1][0], api.CiphertextMessageType.PreKey);
    const input = { localProfileId: recipient.profileId, localRoot: roots[0].root, localDeviceId: recipient.deviceId,
      senderProfileId: sender.profileId, senderRoot: roots[1].root, senderDeviceId: sender.deviceId,
      eventId: withdrawalEventId, expiresAtMs: nowMs + 30_000,
      requireCurrent: () => true, now: Date.now, policy: 'community-members', maximumRequests: 8 };
    if (mode === 'request-first') {
      let activeTx;
      let binding;
      const openPacket = ({ tx, address, ciphertext }) => {
        if (tx !== activeTx) {
          activeTx = tx;
          binding = createDMSignalBinding({ api, local: recipient,
            peer: { ...sender, publicKey: identities[1].getPublicKey() } })(tx);
        }
        return binding.decryptMessage(address, ciphertext);
      };
      assert.deepEqual(await commitFirstContactPacket({ storage: receiving,
        localProfileId: recipient.profileId, localRoot: roots[0].root, localDeviceId: recipient.deviceId,
        senderProfileId: sender.profileId, senderRoot: roots[1].root, senderDeviceId: sender.deviceId,
        requestId: requestEventId, expiresAtMs: input.expiresAtMs, ciphertext: wires[0],
        openPacket, requireCurrent: input.requireCurrent, now: input.now,
        policy: input.policy, maximumRequests: input.maximumRequests, deferOnOpaqueStage: true,
      }), { status: 'committed', decision: 'pending' });
      await receiving.close();
      receiving = open(0, 'open');
      const localName = `${recipient.profileId}.${recipient.deviceId}`;
      const remoteName = `${sender.profileId}.${sender.deviceId}`;
      const sessionKey = `${localName}:${remoteName}`;
      const before = await receiving.transaction(tx => tx.getState('session', sessionKey));
      assert.ok(before);
      const forged = { ...withdrawalProof, signature: 'A'.repeat(86) };
      const forgedEventId = createHash('sha256').update(JSON.stringify(forged)).digest('hex');
      const forgedPlaintext = Buffer.from(JSON.stringify({ version: 2, kind: 'friend-withdraw',
        requestProof, withdrawalProof: forged }));
      const forgedWire = await sending.transaction(async tx => {
        const signal = createDMSignalBinding({ api, local: sender,
          peer: { ...recipient, publicKey: identities[0].getPublicKey() } })(tx);
        return signal.encryptMessage({ senderProfileId: sender.profileId, senderDeviceId: sender.deviceId,
          recipientProfileId: recipient.profileId, recipientDeviceId: recipient.deviceId,
          envelopeId: forgedEventId }, forgedPlaintext);
      });
      forgedPlaintext.fill(0);
      await assert.rejects(commitOpaqueWithdrawalAfterRequest({ ...input, eventId: forgedEventId,
        storage: receiving, requestEventId, ciphertext: forgedWire, openPacket }), /invalid-proof/);
      const after = await receiving.transaction(tx => tx.getState('session', sessionKey));
      assert.deepEqual(after, before);
      before.fill(0); after.fill(0); forgedWire.fill(0);
      await receiving.close();
      receiving = open(0, 'open');
      assert.deepEqual(await commitOpaqueWithdrawalAfterRequest({ ...input, storage: receiving,
        requestEventId, ciphertext: wires[1], openPacket }),
      { status: 'committed', decision: 'withdrawn-locally' });
      await receiving.close();
      receiving = open(0, 'open');
      const row = await new FriendsPairStore({ storage: receiving, localProfileId: recipient.profileId })
        .readPair(recipient.profileId, sender.profileId);
      assert.equal(row.pair.requests.find(request => request.requestId === requestEventId).status, 'withdrawn');
      await receiving.transaction(async tx => {
        assert.ok(await tx.getState('session', sessionKey));
        assert.deepEqual(await tx.getState('prekey-ec-spent', `${localName}:21`), Buffer.of(1));
      });
      assert.deepEqual(await commitOpaqueWithdrawalAfterRequest({ ...input, storage: receiving,
        requestEventId, ciphertext: wires[1],
        openPacket() { throw new Error('DUPLICATE_ENTERED_SIGNAL'); } }), { status: 'duplicate' });
      process.stdout.write('EAR18_V2_NATIVE_REQUEST_FIRST_PASS\n', () => app.exit(0));
      return;
    }
    assert.deepEqual(await stageOpaqueWithdrawal({ ...input, storage: receiving, ciphertext: wires[1] }),
      { status: 'staged' });
    const sentinel = new Error('ROLLBACK_SECOND_ALONE');
    await assert.rejects(receiving.transaction(async tx => {
      await tx.removeState('friends-first-contact-v2-stage',
        [recipient.profileId, recipient.deviceId, sender.profileId].join('.'));
      await tx.removeState('friends-first-contact-v2-index',
        [recipient.profileId, recipient.deviceId].join('.'));
      throw sentinel;
    }), error => error === sentinel);
    await receiving.close();
    receiving = open(0, 'open');
    await receiving.transaction(async tx => {
      assert.ok(await tx.getState('friends-first-contact-v2-stage',
        [recipient.profileId, recipient.deviceId, sender.profileId].join('.')));
      assert.ok(await tx.getState('friends-first-contact-v2-index',
        [recipient.profileId, recipient.deviceId].join('.')));
    });
    assert.deepEqual(await stageOpaqueWithdrawal({ ...input, storage: receiving, ciphertext: wires[1] }),
      { status: 'staged' });
    let secondAlone = false;
    try {
      await receiving.transaction(async tx => {
        const binding = createDMSignalBinding({ api, local: recipient,
          peer: { ...sender, publicKey: identities[1].getPublicKey() } })(tx);
        const address = { senderProfileId: sender.profileId, senderDeviceId: sender.deviceId,
          recipientProfileId: recipient.profileId, recipientDeviceId: recipient.deviceId,
          envelopeId: withdrawalEventId };
        const plaintext = await binding.decryptMessage(address, wires[1]);
        plaintext.fill(0);
        secondAlone = true;
        throw sentinel;
      });
    } catch (error) { if (error !== sentinel && !error?.retryable) throw error; }
    assert.equal(secondAlone, true);
    await receiving.transaction(async tx => {
      const localName = `${recipient.profileId}.${recipient.deviceId}`;
      const remoteName = `${sender.profileId}.${sender.deviceId}`;
      assert.equal(await tx.getState('session', `${localName}:${remoteName}`), null);
      assert.ok(await tx.getState('prekey-ec', `${localName}:21`));
    });
    let reverseOrder = false;
    try {
      await receiving.transaction(async tx => {
        const binding = createDMSignalBinding({ api, local: recipient,
          peer: { ...sender, publicKey: identities[1].getPublicKey() } })(tx);
        const address = envelopeId => ({ senderProfileId: sender.profileId, senderDeviceId: sender.deviceId,
          recipientProfileId: recipient.profileId, recipientDeviceId: recipient.deviceId, envelopeId });
        (await binding.decryptMessage(address(withdrawalEventId), wires[1])).fill(0);
        (await binding.decryptMessage(address(requestEventId), wires[0])).fill(0);
        reverseOrder = true;
        throw sentinel;
      });
    } catch (error) { if (error !== sentinel && !error?.retryable) throw error; }
    assert.equal(reverseOrder, true);
    await receiving.close();
    receiving = open(0, 'open');
    let activeTx;
    let binding;
    const openPacket = ({ tx, address, ciphertext }) => {
      if (tx !== activeTx) {
        activeTx = tx;
        binding = createDMSignalBinding({ api, local: recipient,
          peer: { ...sender, publicKey: identities[1].getPublicKey() } })(tx);
      }
      return binding.decryptMessage(address, ciphertext);
    };
    assert.deepEqual(await commitOpaqueWithdrawalPair({ ...input, storage: receiving, requestEventId,
      requestCiphertext: wires[0], openPacket }), { status: 'committed', decision: 'tombstoned' });
    assert.equal(await new FriendsPairStore({ storage: receiving, localProfileId: recipient.profileId })
      .readPair(recipient.profileId, sender.profileId), null);
    await receiving.close();
    receiving = open(0, 'open');
    await receiving.transaction(async tx => {
      const tombstone = await readReceivedFriendWithdrawalFromTransaction(tx, { localProfileId: recipient.profileId,
        senderProfileId: sender.profileId, senderRoot: roots[1].root, requestProof, nowMs: Date.now() });
      assert.equal(tombstone.requestId, requestEventId);
      const localName = `${recipient.profileId}.${recipient.deviceId}`;
      const remoteName = `${sender.profileId}.${sender.deviceId}`;
      assert.ok(await tx.getState('session', `${localName}:${remoteName}`));
      assert.equal(await tx.getState('prekey-ec', `${localName}:21`), null);
      assert.deepEqual(await tx.getState('prekey-ec-spent', `${localName}:21`), Buffer.of(1));
    });
    assert.deepEqual(await stageOpaqueWithdrawal({ ...input, storage: receiving, ciphertext: wires[1] }),
      { status: 'duplicate' });
    process.stdout.write('EAR18_V2_NATIVE_PASS\n', () => app.exit(0));
  } finally {
    storageKeys.forEach(key => key.fill(0));
    await Promise.allSettled([receiving.close(), sending.close()]);
  }
}

async function parent() {
  for (const mode of ['withdraw-first', 'request-first']) {
    const home = await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-ear18-v2-'));
    try {
      const env = { ...process.env };
      delete env.ELECTRON_RUN_AS_NODE;
      const child = spawn(electronPath, [__filename, home, mode], { env, windowsHide: true,
        stdio: ['ignore', 'pipe', 'pipe'] });
      let stdout = '';
      let error = '';
      child.stdout.on('data', chunk => { stdout += chunk.toString(); });
      child.stderr.on('data', chunk => { if (!error) error = chunk.toString().split(/\r?\n/, 1)[0].slice(0, 120); });
      let timer;
      try {
        const result = await Promise.race([
          new Promise((resolve, reject) => {
            child.once('close', (code, signal) => resolve({ code, signal }));
            child.once('error', reject);
          }),
          new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('Native v2 timeout')), 45_000); }),
        ]);
        assert.equal(result.code, 0, `Native v2 ${mode} exit: ${error}`);
        assert.equal(stdout.trim(), mode === 'withdraw-first' ? 'EAR18_V2_NATIVE_PASS' :
          'EAR18_V2_NATIVE_REQUEST_FIRST_PASS');
        process.stdout.write(`EAR18_V2_NATIVE_${mode.toUpperCase().replace('-', '_')}_PASS\n`);
      } finally { clearTimeout(timer); if (child.exitCode === null) child.kill('SIGKILL'); }
    } finally { await fs.rm(home, { recursive: true, force: true }); }
  }
}

if (process.versions.electron) worker(process.argv[2], process.argv[3]).catch(error => {
  const firstFrame = String(error?.stack || '').match(/friends-first-contact-v2-native\.cjs:(\d+:\d+)/)?.[1] || '';
  process.stderr.write((error?.code || error?.name || 'NATIVE_FAILURE') + ' ' + firstFrame + '\n');
  require('electron').app.exit(1);
});
else parent().catch(error => { process.stderr.write(error.message + '\n'); process.exitCode = 1; });
