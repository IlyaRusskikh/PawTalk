import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { cp, mkdir, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { assertFriendsProductionStage, assertSourceQualification, assertStorageQualification,
  prepareFriendsProductionStage } =
  require('../scripts/friends-production-stage.cjs');
const { runtimePackages } = require('../electron/friends-runtime-closure.cjs');
const { withPreparedFriendsNative, signalPackages } = require('../scripts/friends-native-packaging.cjs');
const { createFriendsStagedBuildProfile } = require('../scripts/friends-stock-build-profile.cjs');
const qaPolicy = require('../scripts/friends-stock-qa-policy.cjs');
const productionPolicy = require('../scripts/friends-stock-production-policy.cjs');
const builder = path.resolve(import.meta.dirname, '../electron-builder.cjs');
const sourceQaBuilder = path.resolve(import.meta.dirname, '../electron-builder.friends-source-qa.cjs');
const repositoryRoot = path.resolve(import.meta.dirname, '../../../..');
const publishedSignal = path.join(repositoryRoot,
  'node_modules/@signalapp/libsignal-client-win32/prebuilds/win32-x64/@signalapp+libsignal-client.node');
const digest = value => createHash('sha256').update(value).digest('hex');
const env = { GITHUB_ACTIONS: 'true', CI: 'true', GITHUB_RUN_ID: '12345',
  GITHUB_RUN_ATTEMPT: '2', GITHUB_SHA: 'a'.repeat(40) };

test('ordinary Client keeps Friends native assets dormant unless an exact stage is supplied', () => {
  const cleanEnv = { ...process.env };
  delete cleanEnv.PAWTALK_FRIENDS_PRODUCTION_STAGE;
  const command = `process.stdout.write(JSON.stringify(require(${JSON.stringify(builder)})))`;
  const defaultBuild = spawnSync(process.execPath, ['-e', command], {
    env: cleanEnv, encoding: 'utf8', windowsHide: true,
  });
  assert.equal(defaultBuild.status, 0, defaultBuild.stderr);
  const normal = spawnSync(process.execPath, ['-e', `process.stdout.write(JSON.stringify(require(${JSON.stringify(builder)})))`], {
    env: { ...cleanEnv, PAWTALK_FRIENDS_PRODUCTION_STAGE: '' }, encoding: 'utf8', windowsHide: true,
  });
  assert.notEqual(normal.status, 0);
  assert.match(normal.stderr, /Unqualified Friends production staging request/);
  const stock = JSON.parse(defaultBuild.stdout);
  assert.equal(stock.extraMetadata.pawtalkFriendsNativeMessaging, undefined);
  assert.ok(stock.extraResources.every(resource => !/^(?:friends-signal|friends-native-receipt\.json|pawtalk_(?:friends_dpapi|dm_storage)\.node)/u
    .test(resource.to)));
  assert.ok(stock.extraResources.every(resource => resource.to !== 'pawtalk_hello.node'));
  const activeQa = spawnSync(process.execPath, ['-e', `require(${JSON.stringify(sourceQaBuilder)})`], {
    env: cleanEnv, encoding: 'utf8', windowsHide: true,
  });
  assert.notEqual(activeQa.status, 0);
  assert.match(activeQa.stderr, /requires the hosted manual qualification job/);
});

test('source-built Signal and SQLCipher receipts bind exact files, sources and hosted run', async () => {
  const temp = await mkdtemp(path.join(os.tmpdir(), 'pawtalk-friends-production-receipts-'));
  try {
    const binary = path.join(temp, 'signal_node.dll');
    const map = path.join(temp, 'signal_node.map');
    const addon = path.join(temp, 'pawtalk_dm_storage.node');
    const signalBytes = Buffer.from('synthetic source-built Signal');
    const mapBytes = Buffer.from('synthetic link inventory');
    const storageBytes = Buffer.from('synthetic MSVC storage addon');
    await Promise.all([
      writeFile(binary, signalBytes), writeFile(map, mapBytes), writeFile(addon, storageBytes),
    ]);
    const signal = {
      scope: 'independent Windows libsignal-node source/link experiment',
      githubRunId: env.GITHUB_RUN_ID, githubRunAttempt: env.GITHUB_RUN_ATTEMPT,
      githubHeadSha: env.GITHUB_SHA,
      sourceCommit: '68ba4f58a6c41553ac31c955d34d961b181e062b',
      sourceArchiveSha256: '37fc8da102d0abee52692757fd6af7631c6837e5c22fc5e121aa88fe116ef8ec',
      cargoLockSha256: 'd8ce6f809ccfb56129c53311284904eacf1d56ba391492c21db26e99428c8326',
      upstreamBuildScriptSha256: 'd27016ff838ed6e752cc1a7e4deea9b52d5efb837caa8ed399e1a5e7b50e706d',
      upstreamBuildHelpersSha256: '0818b7121240dcc6b29178c43cbf4019670bfba322e1fdaf855287da1d24f334',
      publishedNpmNodeSha256: '674b1d4c9b8c2b89d6fe4d0d59be520c37145e99421be10b7ada070b5fd728b3',
      rebuiltDllSha256: digest(signalBytes), rebuiltLinkerMapSha256: digest(mapBytes),
      rebuiltLinkerMapBytes: mapBytes.length, exactByteMatch: false,
      conclusion: 'INDEPENDENT_REBUILD_ONLY_NOT_PUBLISHED_LINK_PROOF',
    };
    const storage = {
      scope: 'official MSVC SQLCipher/OpenSSL Electron addon',
      githubRunId: env.GITHUB_RUN_ID, githubRunAttempt: env.GITHUB_RUN_ATTEMPT,
      githubHeadSha: env.GITHUB_SHA,
      sqlcipherVersion: '4.20.0', opensslVersion: '3.5.9', electronVersion: '45.2.1',
      sqlcipherArchiveSha256: '5699e1c8660e275dd8b015f030e310ba9fcc9d00993f6b0c80535d91dfac629d',
      opensslArchiveSha256: '603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a',
      addonSha256: digest(storageBytes), result: 'SQLCIPHER_OPENSSL_ADDON_QUALIFIED',
    };
    assert.doesNotThrow(() => assertSourceQualification(signal, env, binary, map));
    assert.doesNotThrow(() => assertStorageQualification(storage, env, addon, '45.2.1'));
    assert.throws(() => assertSourceQualification(signal, { ...env, GITHUB_RUN_ATTEMPT: '3' }, binary, map),
      /receipt differs/);
    assert.throws(() => assertStorageQualification({ ...storage, sqlcipherVersion: '4.19.0' }, env, addon, '45.2.1'),
      /receipt differs/);
    await writeFile(binary, Buffer.from('modified binary'));
    assert.throws(() => assertSourceQualification(signal, env, binary, map), /differs from its receipt/);
    await writeFile(addon, Buffer.from('modified storage'));
    assert.throws(() => assertStorageQualification(storage, env, addon, '45.2.1'), /differs from its receipt/);
  } finally {
    assert.equal(path.dirname(temp), path.resolve(os.tmpdir()));
    assert.ok(path.basename(temp).startsWith('pawtalk-friends-production-receipts-'));
    await rm(temp, { recursive: true });
  }
});

test('source-qualified stage copies complete runtime and rejects a later byte change', {
  skip: process.platform !== 'win32' || !existsSync(publishedSignal),
}, async () => {
  const temp = await mkdtemp(path.join(os.tmpdir(), 'pawtalk-friends-production-stage-'));
  try {
    const root = path.join(temp, 'root');
    const modules = path.join(root, 'node_modules');
    await mkdir(modules, { recursive: true });
    await cp(path.join(repositoryRoot, 'package-lock.json'), path.join(root, 'package-lock.json'));
    await writeFile(path.join(root, 'package.json'), JSON.stringify({ devDependencies: { electron: '45.2.1' } }));
    for (const name of runtimePackages) {
      await mkdir(path.dirname(path.join(modules, name)), { recursive: true });
      await cp(path.join(repositoryRoot, 'node_modules', name), path.join(modules, name), { recursive: true });
    }
    const binary = path.join(temp, 'source-built.node');
    const map = path.join(temp, 'source-built.map');
    const storage = path.join(temp, 'storage.node');
    const dpapi = path.join(temp, 'dpapi.node');
    const hello = path.join(temp, 'hello.node');
    await Promise.all([
      cp(publishedSignal, binary), writeFile(map, 'synthetic linker map'),
      writeFile(storage, 'synthetic storage'), writeFile(dpapi, 'synthetic DPAPI'),
      writeFile(hello, 'synthetic Hello'),
    ]);
    const binaryDigest = digest(await readFile(binary));
    const sourceReceipt = {
      scope: 'independent Windows libsignal-node source/link experiment',
      githubRunId: env.GITHUB_RUN_ID, githubRunAttempt: env.GITHUB_RUN_ATTEMPT,
      githubHeadSha: env.GITHUB_SHA,
      sourceCommit: '68ba4f58a6c41553ac31c955d34d961b181e062b',
      sourceArchiveSha256: '37fc8da102d0abee52692757fd6af7631c6837e5c22fc5e121aa88fe116ef8ec',
      cargoLockSha256: 'd8ce6f809ccfb56129c53311284904eacf1d56ba391492c21db26e99428c8326',
      upstreamBuildScriptSha256: 'd27016ff838ed6e752cc1a7e4deea9b52d5efb837caa8ed399e1a5e7b50e706d',
      upstreamBuildHelpersSha256: '0818b7121240dcc6b29178c43cbf4019670bfba322e1fdaf855287da1d24f334',
      publishedNpmNodeSha256: binaryDigest,
      rebuiltDllSha256: binaryDigest, rebuiltLinkerMapSha256: digest('synthetic linker map'),
      rebuiltLinkerMapBytes: Buffer.byteLength('synthetic linker map'), exactByteMatch: true,
      conclusion: 'EXACT_BYTE_MATCH_REQUIRES_INDEPENDENT_REVIEW',
    };
    const storageReceipt = {
      scope: 'official MSVC SQLCipher/OpenSSL Electron addon',
      githubRunId: env.GITHUB_RUN_ID, githubRunAttempt: env.GITHUB_RUN_ATTEMPT,
      githubHeadSha: env.GITHUB_SHA,
      sqlcipherVersion: '4.20.0', opensslVersion: '3.5.9', electronVersion: '45.2.1',
      sqlcipherArchiveSha256: '5699e1c8660e275dd8b015f030e310ba9fcc9d00993f6b0c80535d91dfac629d',
      opensslArchiveSha256: '603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a',
      addonSha256: digest('synthetic storage'), result: 'SQLCIPHER_OPENSSL_ADDON_QUALIFIED',
    };
    const output = path.join(root, 'release', 'friends-production-stage');
    const manifest = prepareFriendsProductionStage({ root, output, sourceReceipt,
      sourceBinary: binary, sourceMap: map, storageReceipt, storageAddon: storage,
      dpapiAddon: dpapi, helloAddon: hello, env });
    assert.equal(manifest.productionActivation, false);
    assert.equal(manifest.pawLockActivation, false);
    assert.equal(manifest.signalNativeSha256, binaryDigest);
    assert.equal(manifest.helloSha256, digest('synthetic Hello'));
    assert.equal(existsSync(path.join(output, 'friends-signal/node_modules/@signalapp/types/node_modules/.bin')), false,
      'Install-time npm command shims are outside the installed Signal runtime');
    assert.deepEqual(assertFriendsProductionStage(output, env), manifest);
    const stagedProfile = createFriendsStagedBuildProfile({ stage: output, policy: qaPolicy, env });
    assert.equal(stagedProfile.version, 5);
    assert.equal(stagedProfile.sharedCommunityQualification, true);
    assert.equal(stagedProfile.nativeDigests.signalNative, manifest.signalNativeSha256);
    assert.equal(stagedProfile.nativeDigests.storage, manifest.storageSha256);
    assert.equal(stagedProfile.nativeDigests.dpapi, manifest.dpapiSha256);
    assert.equal(stagedProfile.runtimeClosureSha256, manifest.signalRuntimeClosureSha256);
    assert.throws(() => createFriendsStagedBuildProfile({ stage: output, policy: qaPolicy,
      env: { ...env, GITHUB_RUN_ATTEMPT: '3' } }), /receipt differs/);
    const packageConfig = withPreparedFriendsNative({ extraMetadata: {}, extraResources: [] }, {
      root, env: { ...env, PAWTALK_FRIENDS_PRODUCTION_STAGE: 'prepared-source-native' },
    });
    assert.equal(packageConfig.extraMetadata.pawtalkPawLockNativeQualified, false);
    assert.ok(packageConfig.extraResources.some(resource => resource.to === 'pawtalk_hello.node'));
    assert.deepEqual(packageConfig.extraMetadata.pawtalkFriendsNativeMessaging,
      createFriendsStagedBuildProfile({ stage: output, policy: productionPolicy, env }));
    assert.equal(packageConfig.extraMetadata.pawtalkFriendsNativeMessaging.version, 4);
    assert.equal(packageConfig.extraMetadata.pawtalkFriendsNativeMessaging.sharedCommunityQualification, undefined);
    assert.deepEqual(packageConfig.extraResources.slice(3, -1), signalPackages.map(name => ({
      from: path.join(output, 'friends-signal', 'node_modules', name),
      to: `friends-signal/node_modules/${name}`,
    })));
    assert.ok(packageConfig.extraResources.every(resource =>
      resource.from !== path.join(output, 'friends-signal')),
    'Do not copy a root node_modules tree through electron-builder');
    const stagedHello = path.join(output, 'pawtalk_hello.node');
    await writeFile(stagedHello, 'modified Hello');
    assert.throws(() => assertFriendsProductionStage(output, env), /helloSha256 differs/);
    await writeFile(stagedHello, 'synthetic Hello');
    const copiedManifest = path.join(output, 'friends-signal/node_modules/@signalapp/libsignal-client/package.json');
    await writeFile(copiedManifest, `${await readFile(copiedManifest, 'utf8')}\n`);
    assert.throws(() => assertFriendsProductionStage(output, env), /runtime closure differs/);
    assert.throws(() => createFriendsStagedBuildProfile({ stage: output, policy: qaPolicy, env }),
      /runtime closure differs/);
  } finally {
    assert.equal(path.dirname(temp), path.resolve(os.tmpdir()));
    assert.ok(path.basename(temp).startsWith('pawtalk-friends-production-stage-'));
    await rm(temp, { recursive: true });
  }
});
