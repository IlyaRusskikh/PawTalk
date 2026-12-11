'use strict';

const assert = require('node:assert/strict');
const { createHash, generateKeyPairSync, randomBytes, sign } = require('node:crypto');
const { mkdtempSync, mkdirSync, writeFileSync } = require('node:fs');
const { tmpdir } = require('node:os');
const path = require('node:path');
const { app } = require('electron');
const { DMTransactionalState } = require('../electron/dm-transactional-state.cjs');
const journal = require('../electron/friends-lifecycle-journal.cjs');

const home = mkdtempSync(path.join(process.env.PAWTALK_LIFECYCLE_TEMP_ROOT || tmpdir(), 'pawtalk-lifecycle-native-'));
const userData = path.join(home, 'electron');
mkdirSync(userData);
app.setPath('userData', userData);
app.disableHardwareAcceleration();
app.commandLine.appendSwitch('disable-background-networking');
const id = value => value.repeat(64);
const profileId = id('a');
const peerId = id('b');
const rosterHead = id('c');
const resultPath = process.env.PAWTALK_LIFECYCLE_RESULT;

async function exercise() {
  const modulePath = path.resolve(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE || '');
  assert.notEqual(modulePath, path.resolve(''), 'native SQLCipher addon path is required');
  const native = require(modulePath);
  const key = randomBytes(32);
  const dbPath = path.join(home, 'lifecycle.db');
  const open = mode => new DMTransactionalState(native.open(dbPath, key, mode), profileId);
  const { privateKey, publicKey } = generateKeyPairSync('ed25519');
  const deviceKey = publicKey.export({ format: 'jwk' }).x;
  const deviceId = createHash('sha256').update(Buffer.from(deviceKey, 'base64url')).digest('hex');
  const identity = { deviceId, deviceKey, rosterHead };
  const signer = async input => input.preview === true ? identity : { ...identity,
    signature: sign(null, journal.closureFrame(input), privateKey).toString('base64url') };
  const scope = { profileId, deviceId, peerId };
  const append = (storage, episodeId, revision, changedAtMs) => storage.transaction(tx =>
    journal.appendLocalSignedLifecycleClosureFromTransaction(tx, { profileId, peerId, episodeId,
      action: 'block', pairRevision: revision, changedAtMs, sign: signer }));
  let storage = open('initialize');
  try {
    await assert.rejects(storage.transaction(async tx => {
      await tx.putState('fixture-pair', 'current', Buffer.of(1));
      assert.equal(await journal.appendLocalSignedLifecycleClosureFromTransaction(tx, { profileId, peerId,
        episodeId: id('1'), action: 'block', pairRevision: 4, changedAtMs: 1000, sign: signer }), true);
      throw new Error('injected writer crash');
    }), /injected writer crash/);
    assert.equal(await storage.transaction(tx => tx.getState('fixture-pair', 'current')), null);
    assert.deepEqual(await storage.transaction(tx => journal.readSignedLifecycleClosuresFromTransaction(tx, scope)), []);
    const concurrent = await Promise.all([append(storage, id('1'), 4, 1000), append(storage, id('1'), 4, 1000)]);
    assert.deepEqual(concurrent.sort(), [false, true]);
    assert.equal(await append(storage, id('2'), 9, 2000), true);
    await storage.close();
    storage = open('open');
    const rows = await storage.transaction(tx => journal.readSignedLifecycleClosuresFromTransaction(tx, scope));
    assert.deepEqual(rows.map(row => row.sequence), [1, 2]);
    assert.equal(rows[1].predecessor, journal.entryDigest(rows[0]));
    assert.equal(await append(storage, id('1'), 10, 3000), false);
    assert.equal(await append(storage, id('3'), 8, 3000), false);
    console.log('PASS native SQLCipher lifecycle journal: atomic rollback, duplicate race, exact signed chain, reopen and stale replay');
  } finally {
    await storage.close();
    key.fill(0);
  }
}

app.whenReady().then(exercise).then(() => {
  if (resultPath) writeFileSync(resultPath, 'PASS native SQLCipher lifecycle journal: atomic rollback, duplicate race, exact signed chain, reopen and stale replay\n', { flag: 'wx' });
  // The host runner removes this disposable userData tree after Electron has
  // exited; deleting it while Electron still writes its cache races on NTFS.
  app.exit(0);
  process.exit(0);
}, error => {
  if (resultPath) writeFileSync(resultPath, `FAIL ${error?.code ?? error?.name ?? 'unknown'}\n`, { flag: 'wx' });
  console.error(error?.stack || error);
  app.exit(1);
  process.exit(1);
});
