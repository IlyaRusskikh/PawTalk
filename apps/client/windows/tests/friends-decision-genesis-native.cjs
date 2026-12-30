'use strict';

// Qualified native protected-storage checkpoint for the v5 recipient genesis.
// Host confirmation and live pinned HTTPS are exercised by the Go fixture.
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const { createHash, generateKeyPairSync, randomBytes, sign } = require('node:crypto');
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');

const electronPath = path.resolve(process.env.PAWTALK_TEST_SIGNAL_RELAY_ELECTRON ||
  path.join(__dirname, '../../../../node_modules/electron/dist/electron.exe'));
const addonPath = path.resolve(process.env.PAWTALK_TEST_DM_STORAGE_NATIVE ||
  path.join(__dirname, '../../../../plans/friends-dm/current-source-sqlcipher-addon/dm-storage-compat.node'));

async function worker(home) {
  const { app } = require('electron');
  const { DMTransactionalState } = require('../electron/dm-transactional-state.cjs');
  const { friendsProfileIdForRoot } = require('../electron/friends-root-public.cjs');
  const { stageDecisionGenesisFromTransaction, readDecisionGenesisFromTransaction } =
    require('../electron/friends-first-contact-decision-genesis.cjs');
  assert.equal(process.platform, 'win32');
  app.setPath('userData', path.join(home, 'electron'));
  app.disableHardwareAcceleration();
  app.commandLine.appendSwitch('disable-background-networking');
  await app.whenReady();
  const native = require(addonPath);
  const local = generateKeyPairSync('ed25519');
  const peer = generateKeyPairSync('ed25519');
  const localKey = local.publicKey.export({ format: 'jwk' }).x;
  const localProfileId = friendsProfileIdForRoot(localKey);
  const peerProfileId = friendsProfileIdForRoot(peer.publicKey.export({ format: 'jwk' }).x);
  const localDeviceId = createHash('sha256').update(Buffer.from(localKey, 'base64url')).digest('hex');
  const requestId = randomBytes(32).toString('hex');
  const requestDigest = randomBytes(32).toString('hex');
  const address = { localProfileId, localDeviceId, peerProfileId, requestId };
  const file = path.join(home, 'recipient.db');
  const storageKey = randomBytes(32);
  const open = mode => new DMTransactionalState(native.open(file, storageKey, mode), localProfileId);
  let storage = open('initialize');
  let proof;
  try {
    proof = await storage.transaction(tx => stageDecisionGenesisFromTransaction(tx, {
      address, requestDigest, holderDeviceKey: localKey, rosterHead: randomBytes(32).toString('hex'),
      issuedAtMs: 1_800_000_000_000, expiresAtMs: 1_800_000_030_000,
      signFrame: frame => sign(null, frame, local.privateKey).toString('base64url'),
    }));
    await storage.close();
    storage = open('open');
    assert.deepEqual(await storage.transaction(tx => readDecisionGenesisFromTransaction(tx, address, requestDigest)), proof);
    await assert.rejects(storage.transaction(tx => readDecisionGenesisFromTransaction(tx, address,
      randomBytes(32).toString('hex'))), /Invalid protected decision genesis/);
    const physical = await fs.readFile(file);
    assert.equal(physical.includes(Buffer.from(proof.signature)), false);
    assert.equal(physical.includes(Buffer.from(requestDigest)), false);
    process.stdout.write('DM10_NATIVE_GENESIS_PROTECTED_PASS\n', () => app.exit(0));
  } finally {
    storageKey.fill(0);
    await storage.close();
  }
}

async function parent() {
  const home = await fs.mkdtemp(path.join(os.tmpdir(), 'pawtalk-dm10-genesis-'));
  try {
    const env = { ...process.env };
    delete env.ELECTRON_RUN_AS_NODE;
    const child = spawn(electronPath, [__filename, home], { env, windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe'] });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', chunk => { stdout += chunk.toString(); });
    child.stderr.on('data', chunk => { stderr += chunk.toString().slice(0, 1000); });
    let timer;
    try {
      const status = await Promise.race([new Promise((resolve, reject) => {
        child.once('close', (code, signal) => resolve({ code, signal }));
        child.once('error', reject);
      }), new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('Native genesis timeout')), 45_000); })]);
      assert.equal(status.code, 0, `Native genesis exit: ${stderr}`);
      assert.equal(stdout.trim(), 'DM10_NATIVE_GENESIS_PROTECTED_PASS');
      process.stdout.write(stdout);
    } finally { clearTimeout(timer); if (child.exitCode === null) child.kill('SIGKILL'); }
  } finally { await fs.rm(home, { recursive: true, force: true }); }
}

if (process.versions.electron) worker(process.argv[2]).catch(error => {
  process.stderr.write((error?.stack || String(error)).slice(0, 1200) + '\n');
  require('electron').app.exit(1);
});
else parent().catch(error => { process.stderr.write(error.message + '\n'); process.exitCode = 1; });
