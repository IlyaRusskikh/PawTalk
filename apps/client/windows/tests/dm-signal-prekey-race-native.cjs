'use strict';

// Isolated Windows qualification: two independent Relay views supply the same
// ordinary bundle to distinct initiators. There is no network transport here.
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { createHash, randomBytes } = require('node:crypto');
const fs = require('node:fs/promises');
const { readFileSync } = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const profiles = [
  { profileId: '1'.repeat(64), deviceId: 'a'.repeat(64), registrationId: 41 },
  { profileId: '2'.repeat(64), deviceId: 'b'.repeat(64), registrationId: 42 },
  { profileId: '3'.repeat(64), deviceId: 'c'.repeat(64), registrationId: 43 },
];
const digest = value => createHash('sha256').update(value).digest('hex');
const electronPath = path.resolve(process.env.PAWTALK_TEST_SIGNAL_RELAY_ELECTRON ||
  path.join(__dirname, '../../../../node_modules/electron/dist/electron.exe'));
const signalPath = path.resolve(process.env.PAWTALK_TEST_LIBSIGNAL_PACKAGE ||
  path.join(__dirname, '../../../../plans/friends-dm/crypto-spikes/libsignal/node_modules/@signalapp/libsignal-client'));
const addonPath = path.resolve(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE ||
  path.join(__dirname, '../../../../plans/friends-dm/current-source-sqlcipher-addon/dm-storage-compat.node'));

async function worker(phase, home) {
  const { app } = require('electron');
  const { DMTransactionalState } = require('../electron/dm-transactional-state.cjs');
  const { createDMSignalBinding, provisionDMSignalIdentity, provisionDMSignalPreKeys } =
    require('../electron/dm-signal-binding.cjs');
  assert.equal(process.platform, 'win32');
  assert.equal(process.arch, 'x64');
  assert.equal(process.versions.electron, '45.2.1');
  assert.ok(['race', 'reopen'].includes(phase));
  assert.equal(path.dirname(home), path.resolve(os.tmpdir()));
  assert.match(path.basename(home), /^pawtalk-prekey-race-/);
  app.setPath('userData', path.join(home, 'electron'));
  app.disableHardwareAcceleration();
  app.commandLine.appendSwitch('disable-background-networking');
  await app.whenReady();
  const { keys, winner } = JSON.parse(readFileSync(0, 'utf8'));
  const api = require(signalPath);
  const native = require(addonPath);
  const stores = [];
  const open = (index, mode) => {
    const key = Buffer.from(keys[index], 'base64url');
    assert.equal(key.length, 32);
    const db = path.join(home, `device-${index}.db`);
    const state = new DMTransactionalState(native.open(db, key, mode), profiles[index].profileId);
    key.fill(0);
    stores.push(state);
    return state;
  };
  const name = identity => `${identity.profileId}.${identity.deviceId}`;
  const stateKey = (id, index = 0) => `${name(profiles[index])}:${id}`;
  const verify = async (recipient, expectedWinner) => {
    await recipient.transaction(async tx => {
      for (const [ns, id] of [['prekey-ec', 21], ['prekey-pq', 23]]) {
        assert.equal(await tx.getState(ns, stateKey(id)), null);
        assert.deepEqual(await tx.getState(`${ns}-spent`, stateKey(id)), Buffer.of(1));
      }
      for (let i = 1; i < 3; i++) {
        const row = await tx.getState('session', `${name(profiles[0])}:${name(profiles[i])}`);
        assert.equal(row !== null, i === expectedWinner + 1);
        row?.fill(0);
      }
    });
  };
  try {
    if (phase === 'reopen') {
      const recipient = open(0, 'open');
      await verify(recipient, winner);
      process.stdout.write('REOPENED\n', () => app.exit(0));
      return;
    }
    const recipient = open(0, 'initialize');
    const first = open(1, 'initialize');
    const second = open(2, 'initialize');
    const identities = profiles.map(() => api.PrivateKey.generate());
    const ecPrivate = api.PrivateKey.generate();
    const signedPrivate = api.PrivateKey.generate();
    const pqPrivate = api.KEMKeyPair.generate();
    const now = Date.now();
    const signedPublic = signedPrivate.getPublicKey();
    const pqPublic = pqPrivate.getPublicKey();
    const bundle = api.PreKeyBundle.new(profiles[0].registrationId, 1, 21, ecPrivate.getPublicKey(), 22,
      signedPublic, identities[0].sign(signedPublic.serialize()), identities[0].getPublicKey(),
      23, pqPublic, identities[0].sign(pqPublic.serialize()));
    await recipient.transaction(async tx => {
      await provisionDMSignalIdentity(tx, profiles[0], identities[0]);
      await provisionDMSignalPreKeys(tx, profiles[0], {
        ec: api.PreKeyRecord.new(21, ecPrivate.getPublicKey(), ecPrivate),
        signed: api.SignedPreKeyRecord.new(22, now, signedPublic, signedPrivate,
          identities[0].sign(signedPublic.serialize())),
        kyber: api.KyberPreKeyRecord.new(23, now, pqPrivate, identities[0].sign(pqPublic.serialize())),
      });
    });
    for (const [i, store] of [[1, first], [2, second]]) {
      await store.transaction(tx => provisionDMSignalIdentity(tx, profiles[i], identities[i]));
    }
    const packets = await Promise.all([[first, 1], [second, 2]].map(async ([store, i]) => {
      const address = { senderProfileId: profiles[i].profileId, senderDeviceId: profiles[i].deviceId,
        recipientProfileId: profiles[0].profileId, recipientDeviceId: profiles[0].deviceId,
        envelopeId: String(i).repeat(64) };
      const wire = await store.transaction(async tx => {
        const binding = createDMSignalBinding({ api, local: profiles[i],
          peer: { ...profiles[0], publicKey: identities[0].getPublicKey() } })(tx);
        await binding.prepareSession(bundle);
        return binding.encryptMessage(address, Buffer.from(`synthetic-relay-${i}`));
      });
      assert.equal(wire[0], api.CiphertextMessageType.PreKey);
      return { address, wire };
    }));
    const results = await Promise.allSettled(packets.map((packet, index) => recipient.transaction(tx =>
      createDMSignalBinding({ api, local: profiles[0],
        peer: { ...profiles[index + 1], publicKey: identities[index + 1].getPublicKey() } })(tx)
        .decryptMessage(packet.address, packet.wire))));
    assert.equal(results.filter(result => result.status === 'fulfilled').length, 1);
    assert.equal(results.filter(result => result.status === 'rejected').length, 1);
    const accepted = results.findIndex(result => result.status === 'fulfilled');
    assert.deepEqual(results[accepted].value, Buffer.from(`synthetic-relay-${accepted + 1}`));
    await verify(recipient, accepted);
    await Promise.all(stores.map(store => store.close()));
    stores.length = 0;
    process.stdout.write(`ARMED ${accepted}\n`, () => {});
    await new Promise(() => {});
  } finally {
    await Promise.allSettled(stores.map(store => store.close()));
  }
}

async function launch(phase, home, payload) {
  const env = { ...process.env };
  delete env.ELECTRON_RUN_AS_NODE;
  const child = spawn(electronPath, [__filename, phase, home],
    { env, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] });
  child.stdin.end(JSON.stringify(payload));
  let output = '';
  let firstError = '';
  child.stdout.on('data', chunk => { output += chunk.toString(); });
  child.stderr.on('data', chunk => { if (!firstError) firstError = chunk.toString().split(/\r?\n/, 1)[0].slice(0, 120); });
  const closed = new Promise(resolve => child.once('close', (code, signal) => resolve({ code, signal })));
  const expected = phase === 'race' ? /^ARMED ([01])$/m : /^REOPENED$/m;
  let timer;
  try {
    const match = await Promise.race([
      new Promise((resolve, reject) => {
        child.stdout.on('data', () => { const found = output.match(expected); if (found) resolve(found); });
        child.once('close', code => { if (!output.match(expected)) reject(new Error(`${phase} exit ${code}: ${firstError}`)); });
        child.once('error', reject);
      }),
      new Promise((_, reject) => { timer = setTimeout(() => reject(new Error(`${phase} timeout`)), 30000); }),
    ]);
    if (phase === 'race') {
      assert.equal(child.kill('SIGKILL'), true);
      assert.notEqual((await closed).code, 0);
    } else assert.equal((await closed).code, 0);
    return match[1];
  } finally {
    clearTimeout(timer);
    if (child.exitCode === null) child.kill('SIGKILL');
    await closed;
  }
}

async function parent() {
  assert.equal(process.platform, 'win32');
  assert.equal(JSON.parse(await fs.readFile(path.join(signalPath, 'package.json'), 'utf8')).version, '0.108.7');
  const hashes = { electron: digest(await fs.readFile(electronPath)),
    signal: digest(await fs.readFile(path.join(path.dirname(signalPath), 'libsignal-client-win32',
      'prebuilds', 'win32-x64', '@signalapp+libsignal-client.node'))),
    storage: digest(await fs.readFile(addonPath)) };
  const home = await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-prekey-race-'));
  const keys = profiles.map(() => randomBytes(32));
  try {
    const payload = { keys: keys.map(key => key.toString('base64url')) };
    const winner = Number(await launch('race', home, payload));
    await launch('reopen', home, { ...payload, winner });
    console.log(JSON.stringify({ result: 'PASS', winner, hashes, crash: 'after-one-prekey-commit-before-response',
      nativeStores: 3, competingInitiators: 2, reusedBundle: true }));
  } finally {
    keys.forEach(key => key.fill(0));
    assert.equal(path.dirname(home), path.resolve(os.tmpdir()));
    assert.match(path.basename(home), /^pawtalk-prekey-race-/);
    await fs.rm(home, { recursive: true, force: true, maxRetries: 4, retryDelay: 100 });
  }
}

(process.argv[2] ? worker(process.argv[2], path.resolve(process.argv[3])) : parent()).catch(error => {
  console.error(error?.code || error?.name || 'PREKEY_RACE_FAILURE');
  process.exitCode = 1;
});
