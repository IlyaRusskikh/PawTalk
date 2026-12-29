import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';
import path from 'node:path';
import test from 'node:test';

const require = createRequire(import.meta.url);
const stockPath = path.resolve(import.meta.dirname, '../electron-builder.cjs');
const qaPath = path.resolve(import.meta.dirname, '../electron-builder.friends-qa.cjs');
const profileBuilderPath = path.resolve(import.meta.dirname, '../scripts/friends-stock-build-profile.cjs');
const stock = require(stockPath);
const { assertOrdinaryFriendsDisabled, friendsNativeResources } =
  require('../scripts/friends-native-packaging.cjs');
const nativeNames = ['pawtalk_friends_dpapi.node', 'pawtalk_dm_storage.node', 'pawtalk_hello.node'];
const signalPackages = [
  '@signalapp/libsignal-client', '@signalapp/libsignal-client-win32',
  '@signalapp/libsignal-client/node_modules/type-fest',
  '@signalapp/types', '@signalapp/types/node_modules/semver',
  '@signalapp/types/node_modules/type-fest',
  '@signalapp/types/node_modules/zod',
  'node-gyp-build', 'type-fest', 'zod', 'buffer',
  'semver', 'uuid', 'base64-js', 'ieee754',
];

test('ordinary Client package excludes unqualified Friends native resources', () => {
  for (const name of nativeNames) {
    assert.ok(!stock.extraResources.some(resource => resource.to === name), name);
  }
  assert.ok(!stock.extraResources.some(resource => resource.to.startsWith('friends-signal/')));
  assert.equal(require('../../../../package.json').dependencies?.['@signalapp/libsignal-client'], '0.108.7');
});

test('ordinary Client packaging fails closed on a Friends profile or native resource', () => {
  assert.equal(assertOrdinaryFriendsDisabled(stock), stock);
  assert.throws(() => assertOrdinaryFriendsDisabled({ ...stock, extraMetadata: {
    ...stock.extraMetadata, pawtalkPawLockNativeQualified: true,
  } }), /separately qualified production policy/);
  assert.throws(() => assertOrdinaryFriendsDisabled({ ...stock, extraMetadata: {
    ...stock.extraMetadata, pawtalkFriendsNativeMessaging: { version: 1 },
  } }), /separately qualified production policy/);
  for (const resource of friendsNativeResources) {
    assert.throws(() => assertOrdinaryFriendsDisabled({ ...stock,
      extraResources: [...stock.extraResources, resource] }),
    /separately qualified production policy/, resource.to);
  }
});

test('Friends stock candidate requires an explicit hosted manual job', () => {
  const command = `require(${JSON.stringify(qaPath)})`;
  for (const fields of [
    {},
    { GITHUB_ACTIONS: 'true', CI: 'true', GITHUB_EVENT_NAME: 'push' },
    { GITHUB_ACTIONS: 'true', CI: 'true', GITHUB_EVENT_NAME: 'workflow_dispatch' },
  ]) {
    const result = spawnSync(process.execPath, ['-e', command], {
      env: { ...process.env, GITHUB_ACTIONS: '', CI: '', GITHUB_EVENT_NAME: '',
        PAWTALK_FRIENDS_STOCK_QA: '', ...fields }, encoding: 'utf8', windowsHide: true,
    });
    assert.notEqual(result.status, 0);
    assert.match(result.stderr, /hosted manual qualification job/);
  }
});

test('Friends stock candidate changes only output isolation, isolated dependencies and its build profile', () => {
  // This config test supplies build artifacts to the profile builder. Its real
  // source/lock validation is exercised separately with temporary fixtures.
  const command = `const helper = require(${JSON.stringify(profileBuilderPath)});
helper.createFriendsStockBuildProfile = ({ policy }) => ({ version: policy.attachments?.previewQualification ? 4 : policy.attachments ? 3 : 2, ...policy,
  runtimeClosureSha256: 'b'.repeat(64),
  nativeDigests: Object.fromEntries(['dpapi', 'storage', 'signalNative', 'signalJavaScript',
    'signalManifest', 'platformManifest'].map(key => [key, 'a'.repeat(64)])) });
process.stdout.write(JSON.stringify(require(${JSON.stringify(qaPath)})));`;
  const qa = spawnSync(process.execPath, ['-e', command], {
    env: { ...process.env, GITHUB_ACTIONS: 'true', CI: 'true',
      GITHUB_EVENT_NAME: 'workflow_dispatch',
      PAWTALK_FRIENDS_STOCK_QA: 'qualified-native-candidate' },
    encoding: 'utf8', windowsHide: true,
  });
  assert.equal(qa.status, 0, qa.stderr);
  const config = JSON.parse(qa.stdout);
  assert.deepEqual({ ...config, extraMetadata: stock.extraMetadata, directories: stock.directories,
    extraResources: stock.extraResources }, stock);
  assert.deepEqual(Object.keys(config.extraMetadata ?? {}).sort(),
    [...Object.keys(stock.extraMetadata ?? {}), 'pawtalkFriendsNativeMessaging'].sort());
  const profile = config.extraMetadata.pawtalkFriendsNativeMessaging;
  assert.equal(profile.version, 4);
  assert.equal(profile.directTextTTL, 10 * 60_000);
  assert.deepEqual(profile.attachments, { fileTTL: 10 * 60_000, relayGalleryCapability: true,
    previewQualification: true });
  assert.equal(profile.runtimeClosureSha256, 'b'.repeat(64));
  assert.deepEqual(Object.keys(profile.nativeDigests).sort(),
    ['dpapi', 'storage', 'signalNative', 'signalJavaScript', 'signalManifest', 'platformManifest'].sort());
  assert.equal(config.directories.output, 'release/friends-stock-qa');
  const added = config.extraResources.slice(stock.extraResources.length);
  assert.deepEqual(added.slice(0, 3).map(resource => resource.to), nativeNames);
  assert.deepEqual(added.slice(0, 3).map(resource => resource.from), [
    'apps/client/windows/native/friends-protection/build/Release/pawtalk_friends_dpapi.node',
    'apps/client/windows/native/dm-storage/build/Release/pawtalk_dm_storage.node',
    'apps/client/windows/native/build/Release/pawtalk_hello.node',
  ]);
  assert.deepEqual(added.slice(3), signalPackages.map(name => ({
    from: `node_modules/${name}`, to: `friends-signal/node_modules/${name}`,
  })));
});
