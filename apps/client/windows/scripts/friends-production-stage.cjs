'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { friendsRuntimeClosureDigest, runtimePackages } =
  require('../electron/friends-runtime-closure.cjs');

const sourceCommit = '68ba4f58a6c41553ac31c955d34d961b181e062b';
const sourceArchiveSha256 = '37fc8da102d0abee52692757fd6af7631c6837e5c22fc5e121aa88fe116ef8ec';
const cargoLockSha256 = 'd8ce6f809ccfb56129c53311284904eacf1d56ba391492c21db26e99428c8326';
const publishedNpmNodeSha256 = '674b1d4c9b8c2b89d6fe4d0d59be520c37145e99421be10b7ada070b5fd728b3';
const signalBuildScriptSha256 = 'd27016ff838ed6e752cc1a7e4deea9b52d5efb837caa8ed399e1a5e7b50e706d';
const signalBuildHelpersSha256 = '0818b7121240dcc6b29178c43cbf4019670bfba322e1fdaf855287da1d24f334';
const signalIntegrity = Object.freeze({
  'libsignal-client': 'sha512-MMpZQi0shs7xEdMOgFjyJDDJZKxilE5S27RdRbT0QCxstbgScLj3l4k4bTFB+u3JKwLH/MI949DV7MyWP2TiYQ==',
  'libsignal-client-win32': 'sha512-NiT+b41kBb7D8V/mRWaoKD+KZk8MSdE7Lt16ovWs16//Xmv2C8kJbRig3yaCfj2qar/PzE+UEnYUpBzHCu+Saw==',
});
const sqlcipherArchiveSha256 = '5699e1c8660e275dd8b015f030e310ba9fcc9d00993f6b0c80535d91dfac629d';
const opensslArchiveSha256 = '603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a';
const hashPattern = /^[a-f0-9]{64}$/u;
const commitPattern = /^[a-f0-9]{40}$/u;
const sha256 = file => createHash('sha256').update(fs.readFileSync(file)).digest('hex');

function treeDigest(directory) {
  const hash = createHash('sha256');
  let count = 0;
  function visit(relative) {
    for (const child of fs.readdirSync(path.join(directory, relative)).sort()) {
      const name = path.join(relative, child);
      if (name === 'friends-native-receipt.json') continue;
      const file = path.join(directory, name);
      const type = fs.lstatSync(file);
      if (type.isSymbolicLink()) throw new Error('Friends native stage contains a link');
      if (type.isDirectory()) visit(name);
      else if (type.isFile()) {
        hash.update(name.replaceAll('\\', '/')).update('\0').update(sha256(file)).update('\n');
        count += 1;
      } else throw new Error('Friends native stage contains an unsupported entry');
    }
  }
  visit('');
  if (!count) throw new Error('Friends native stage is empty');
  return hash.digest('hex');
}

function assertHostedBuild(env) {
  if (env.GITHUB_ACTIONS !== 'true' || env.CI !== 'true' ||
      !/^[1-9][0-9]*$/u.test(env.GITHUB_RUN_ID ?? '') ||
      !/^[1-9][0-9]*$/u.test(env.GITHUB_RUN_ATTEMPT ?? '') ||
      !commitPattern.test(env.GITHUB_SHA ?? '')) {
    throw new Error('Friends production native stage requires an exact hosted build');
  }
  return { githubRunId: env.GITHUB_RUN_ID, githubRunAttempt: env.GITHUB_RUN_ATTEMPT,
    githubHeadSha: env.GITHUB_SHA };
}

function assertRegularFile(file) {
  const type = fs.lstatSync(file);
  if (!type.isFile() || type.isSymbolicLink()) {
    throw new Error(`Friends production source is not a regular file: ${file}`);
  }
}

function assertExactReceipt(receipt, expected, label) {
  if (!receipt || typeof receipt !== 'object' || Array.isArray(receipt) ||
      Object.entries(expected).some(([key, value]) => receipt[key] !== value)) {
    throw new Error(`${label} receipt differs from the exact qualified build`);
  }
}

function assertSourceQualification(receipt, env, binary, map) {
  const run = assertHostedBuild(env);
  assertExactReceipt(receipt, {
    scope: 'independent Windows libsignal-node source/link experiment', ...run,
    sourceCommit, sourceArchiveSha256, cargoLockSha256, publishedNpmNodeSha256,
    upstreamBuildScriptSha256: signalBuildScriptSha256,
    upstreamBuildHelpersSha256: signalBuildHelpersSha256,
  }, 'Signal source/link');
  if (receipt.conclusion !== 'INDEPENDENT_REBUILD_ONLY_NOT_PUBLISHED_LINK_PROOF' &&
      receipt.conclusion !== 'EXACT_BYTE_MATCH_REQUIRES_INDEPENDENT_REVIEW') {
    throw new Error('Signal source/link conclusion is unqualified');
  }
  if (typeof receipt.exactByteMatch !== 'boolean' ||
      (receipt.exactByteMatch ? 'EXACT_BYTE_MATCH_REQUIRES_INDEPENDENT_REVIEW' :
        'INDEPENDENT_REBUILD_ONLY_NOT_PUBLISHED_LINK_PROOF') !== receipt.conclusion) {
    throw new Error('Signal source/link conclusion differs from its byte match');
  }
  for (const key of ['rebuiltDllSha256', 'rebuiltLinkerMapSha256']) {
    if (!hashPattern.test(receipt[key] ?? '')) throw new Error(`Signal ${key} is missing`);
  }
  if (!Number.isSafeInteger(receipt.rebuiltLinkerMapBytes) ||
      receipt.rebuiltLinkerMapBytes < 1 || receipt.rebuiltLinkerMapBytes > 256 * 1024 * 1024) {
    throw new Error('Signal linker map size is unqualified');
  }
  assertRegularFile(binary);
  assertRegularFile(map);
  if (sha256(binary) !== receipt.rebuiltDllSha256 ||
      fs.statSync(map).size !== receipt.rebuiltLinkerMapBytes ||
      sha256(map) !== receipt.rebuiltLinkerMapSha256 ||
      (receipt.exactByteMatch === true) !== (receipt.rebuiltDllSha256 === publishedNpmNodeSha256)) {
    throw new Error('Signal source-built binary or linker map differs from its receipt');
  }
}

function assertStorageQualification(receipt, env, addon, electronVersion) {
  assertExactReceipt(receipt, {
    scope: 'official MSVC SQLCipher/OpenSSL Electron addon', ...assertHostedBuild(env),
    sqlcipherVersion: '4.20.0', opensslVersion: '3.5.9', electronVersion,
    sqlcipherArchiveSha256, opensslArchiveSha256,
    result: 'SQLCIPHER_OPENSSL_ADDON_QUALIFIED',
  }, 'SQLCipher/OpenSSL');
  assertRegularFile(addon);
  if (!hashPattern.test(receipt.addonSha256 ?? '') || sha256(addon) !== receipt.addonSha256) {
    throw new Error('SQLCipher/OpenSSL addon differs from its receipt');
  }
}

function assertPinnedSignalNpm(root) {
  const lock = JSON.parse(fs.readFileSync(path.join(root, 'package-lock.json'), 'utf8'));
  for (const name of ['libsignal-client', 'libsignal-client-win32']) {
    const entry = lock.packages?.[`node_modules/@signalapp/${name}`];
    const manifest = JSON.parse(fs.readFileSync(path.join(root, 'node_modules/@signalapp', name, 'package.json'), 'utf8'));
    if (entry?.version !== '0.108.7' || entry.integrity !== signalIntegrity[name] ||
        manifest.name !== `@signalapp/${name}` || manifest.version !== entry.version ||
        manifest.license !== 'AGPL-3.0-only') {
      throw new Error(`Friends production Signal npm package is unqualified: ${name}`);
    }
  }
  const prebuilt = path.join(root, 'node_modules/@signalapp/libsignal-client-win32/prebuilds/win32-x64',
    '@signalapp+libsignal-client.node');
  assertRegularFile(prebuilt);
  if (sha256(prebuilt) !== publishedNpmNodeSha256) {
    throw new Error('Pinned npm Signal prebuild differs before source-built staging');
  }
  friendsRuntimeClosureDigest(path.join(root, 'node_modules'));
}

function prepareFriendsProductionStage({ root, output, sourceReceipt, sourceBinary, sourceMap,
  storageReceipt, storageAddon, dpapiAddon, helloAddon, env = process.env }) {
  const run = assertHostedBuild(env);
  if (!path.isAbsolute(root) || !path.isAbsolute(output) ||
      !path.isAbsolute(sourceBinary) || !path.isAbsolute(sourceMap) ||
      !path.isAbsolute(storageAddon) || !path.isAbsolute(dpapiAddon) ||
      typeof helloAddon !== 'string' || !path.isAbsolute(helloAddon)) {
    throw new Error('Friends production paths must be absolute');
  }
  const release = path.join(root, 'release');
  if (path.dirname(output) !== release || fs.existsSync(output)) {
    throw new Error('Friends production stage must be fresh under release');
  }
  if (fs.existsSync(release)) {
    const type = fs.lstatSync(release);
    if (!type.isDirectory() || type.isSymbolicLink()) {
      throw new Error('Friends production release directory is unsafe');
    }
  }
  const electronVersion = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'))
    .devDependencies?.electron;
  if (electronVersion !== '45.2.1') throw new Error('Friends Electron version differs');
  assertSourceQualification(sourceReceipt, env, sourceBinary, sourceMap);
  assertStorageQualification(storageReceipt, env, storageAddon, electronVersion);
  assertRegularFile(dpapiAddon);
  assertRegularFile(helloAddon);
  assertPinnedSignalNpm(root);
  fs.mkdirSync(release, { recursive: true });
  fs.mkdirSync(output);
  const dpapi = path.join(output, 'pawtalk_friends_dpapi.node');
  const storage = path.join(output, 'pawtalk_dm_storage.node');
  const hello = path.join(output, 'pawtalk_hello.node');
  const modules = path.join(output, 'friends-signal', 'node_modules');
  fs.mkdirSync(modules, { recursive: true });
  fs.copyFileSync(dpapiAddon, dpapi);
  fs.copyFileSync(storageAddon, storage);
  fs.copyFileSync(helloAddon, hello);
  for (const name of runtimePackages) {
    const source = path.join(root, 'node_modules', name);
    const destination = path.join(modules, name);
    fs.mkdirSync(path.dirname(destination), { recursive: true });
    // npm's nested .bin command shims are install-time tools, and
    // electron-builder excludes them from extraResources. Commit only the
    // runtime tree that can be compared byte-for-byte with installed bytes.
    fs.cpSync(source, destination, { recursive: true, dereference: false,
      filter: file => {
        const parts = path.relative(source, file).split(path.sep);
        return !parts.some((part, index) => part === '.bin' && parts[index - 1] === 'node_modules');
      } });
  }
  const stagedSignal = path.join(modules, '@signalapp/libsignal-client-win32/prebuilds/win32-x64',
    '@signalapp+libsignal-client.node');
  fs.copyFileSync(sourceBinary, stagedSignal);
  const manifest = {
    version: 1, scope: 'dormant source-qualified native assets for ordinary Client packaging',
    ...run, sourceCommit, sourceArchiveSha256, cargoLockSha256,
    sqlcipherVersion: '4.20.0', opensslVersion: '3.5.9', electronVersion,
    sqlcipherArchiveSha256, opensslArchiveSha256,
    signalLinkerMapSha256: sourceReceipt.rebuiltLinkerMapSha256,
    productionActivation: false, pawLockActivation: false,
    dpapiSha256: sha256(dpapi), storageSha256: sha256(storage),
    helloSha256: sha256(hello),
    signalNativeSha256: sha256(stagedSignal),
    signalRuntimeClosureSha256: friendsRuntimeClosureDigest(modules),
    stageTreeSha256: treeDigest(output),
  };
  fs.writeFileSync(path.join(output, 'friends-native-receipt.json'), JSON.stringify(manifest) + '\n');
  assertFriendsProductionStage(output, env);
  return manifest;
}

function assertFriendsProductionStage(output, env = process.env) {
  const run = assertHostedBuild(env);
  if (!path.isAbsolute(output)) throw new Error('Friends production stage path must be absolute');
  const stageType = fs.lstatSync(output);
  if (!stageType.isDirectory() || stageType.isSymbolicLink()) {
    throw new Error('Friends production stage directory is unsafe');
  }
  const receiptFile = path.join(output, 'friends-native-receipt.json');
  assertRegularFile(receiptFile);
  const receipt = JSON.parse(fs.readFileSync(receiptFile, 'utf8'));
  assertExactReceipt(receipt, {
    version: 1, scope: 'dormant source-qualified native assets for ordinary Client packaging',
    ...run, sourceCommit, sourceArchiveSha256, cargoLockSha256,
    sqlcipherVersion: '4.20.0', opensslVersion: '3.5.9', electronVersion: '45.2.1',
    sqlcipherArchiveSha256, opensslArchiveSha256,
    productionActivation: false, pawLockActivation: false,
  }, 'Friends native stage');
  const files = {
    dpapiSha256: path.join(output, 'pawtalk_friends_dpapi.node'),
    storageSha256: path.join(output, 'pawtalk_dm_storage.node'),
    helloSha256: path.join(output, 'pawtalk_hello.node'),
    signalNativeSha256: path.join(output, 'friends-signal/node_modules/@signalapp/libsignal-client-win32/prebuilds/win32-x64',
      '@signalapp+libsignal-client.node'),
  };
  for (const [key, file] of Object.entries(files)) {
    assertRegularFile(file);
    if (!hashPattern.test(receipt[key] ?? '') || sha256(file) !== receipt[key]) {
      throw new Error(`Friends native stage ${key} differs`);
    }
  }
  if (!hashPattern.test(receipt.signalLinkerMapSha256 ?? '')) {
    throw new Error('Friends native stage Signal linker map is missing');
  }
  if (!hashPattern.test(receipt.signalRuntimeClosureSha256 ?? '') ||
      friendsRuntimeClosureDigest(path.join(output, 'friends-signal', 'node_modules')) !==
      receipt.signalRuntimeClosureSha256) {
    throw new Error('Friends native stage runtime closure differs');
  }
  if (!hashPattern.test(receipt.stageTreeSha256 ?? '') || treeDigest(output) !== receipt.stageTreeSha256) {
    throw new Error('Friends native stage tree differs');
  }
  return receipt;
}

module.exports = { assertFriendsProductionStage, assertSourceQualification,
  assertStorageQualification, prepareFriendsProductionStage };
