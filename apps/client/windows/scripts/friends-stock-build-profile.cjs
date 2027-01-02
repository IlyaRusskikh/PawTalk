'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { parseStockProfile } = require('../electron/friends-stock-messaging.cjs');
const { friendsRuntimeClosureDigest } = require('../electron/friends-runtime-closure.cjs');
const { assertFriendsProductionStage } = require('./friends-production-stage.cjs');

const signalVersion = '0.108.7';
const sourcePaths = Object.freeze({
  dpapi: 'apps/client/windows/native/friends-protection/build/Release/pawtalk_friends_dpapi.node',
  storage: 'apps/client/windows/native/dm-storage/build/Release/pawtalk_dm_storage.node',
  signalNative: 'node_modules/@signalapp/libsignal-client-win32/prebuilds/win32-x64/@signalapp+libsignal-client.node',
  signalJavaScript: 'node_modules/@signalapp/libsignal-client/dist/index.js',
  signalManifest: 'node_modules/@signalapp/libsignal-client/package.json',
  platformManifest: 'node_modules/@signalapp/libsignal-client-win32/package.json',
});

// This produces metadata for a selected build, never for the ordinary builder.
// The installed-candidate verifier compares every copied runtime byte with the
// pinned source tree; a manifest hash alone does not establish provenance.
function createFriendsStockBuildProfile({ root, policy, readFile = fs.readFileSync }) {
  if (typeof root !== 'string' || !path.isAbsolute(root) || typeof readFile !== 'function') {
    throw new Error('Friends stock build source is unavailable');
  }
  const lock = JSON.parse(readFile(path.join(root, 'package-lock.json')));
  for (const name of ['libsignal-client', 'libsignal-client-win32']) {
    const entry = lock?.packages?.[`node_modules/@signalapp/${name}`];
    if (entry?.version !== signalVersion || !/^sha512-[A-Za-z0-9+/]+=*$/u.test(entry.integrity ?? '')) {
      throw new Error('Friends stock Signal lock is unqualified');
    }
  }
  const signal = JSON.parse(readFile(path.join(root, sourcePaths.signalManifest)));
  const platform = JSON.parse(readFile(path.join(root, sourcePaths.platformManifest)));
  if (signal.name !== '@signalapp/libsignal-client' || signal.version !== signalVersion ||
      platform.name !== '@signalapp/libsignal-client-win32' || platform.version !== signalVersion) {
    throw new Error('Friends stock Signal source is unqualified');
  }
  const nativeDigests = Object.fromEntries(Object.entries(sourcePaths).map(([key, file]) =>
    [key, createHash('sha256').update(readFile(path.join(root, file))).digest('hex')]));
  const runtimeClosureSha256 = friendsRuntimeClosureDigest(path.join(root, 'node_modules'));
  const profile = { version: policy.ownContentQualification === true ? 6 :
    policy.sharedCommunityQualification === true ? 5 :
    policy.attachments?.previewQualification ? 4 : policy.attachments ? 3 : 2,
    ...policy, nativeDigests, runtimeClosureSha256 };
  parseStockProfile(profile);
  return profile;
}

// The active source-stage QA package uses the exact receipt-verified native
// files that the ordinary installer can carry. It is still an unpublished QA
// profile; this function never selects activation in the ordinary builder.
function createFriendsStagedBuildProfile({ stage, policy, env = process.env,
  readFile = fs.readFileSync }) {
  if (typeof stage !== 'string' || !path.isAbsolute(stage) || typeof readFile !== 'function') {
    throw new Error('Friends staged build source is unavailable');
  }
  const receipt = assertFriendsProductionStage(stage, env);
  const files = {
    dpapi: 'pawtalk_friends_dpapi.node',
    storage: 'pawtalk_dm_storage.node',
    signalNative: 'friends-signal/node_modules/@signalapp/libsignal-client-win32/prebuilds/win32-x64/@signalapp+libsignal-client.node',
    signalJavaScript: 'friends-signal/node_modules/@signalapp/libsignal-client/dist/index.js',
    signalManifest: 'friends-signal/node_modules/@signalapp/libsignal-client/package.json',
    platformManifest: 'friends-signal/node_modules/@signalapp/libsignal-client-win32/package.json',
  };
  const nativeDigests = Object.fromEntries(Object.entries(files).map(([key, file]) =>
    [key, createHash('sha256').update(readFile(path.join(stage, file))).digest('hex')]));
  if (nativeDigests.dpapi !== receipt.dpapiSha256 ||
      nativeDigests.storage !== receipt.storageSha256 ||
      nativeDigests.signalNative !== receipt.signalNativeSha256) {
    throw new Error('Friends staged build binaries differ from their receipt');
  }
  const runtimeClosureSha256 = friendsRuntimeClosureDigest(path.join(stage, 'friends-signal', 'node_modules'));
  if (runtimeClosureSha256 !== receipt.signalRuntimeClosureSha256) {
    throw new Error('Friends staged build runtime differs from its receipt');
  }
  const profile = { version: policy.ownContentQualification === true ? 6 :
    policy.sharedCommunityQualification === true ? 5 :
    policy.attachments?.previewQualification ? 4 : policy.attachments ? 3 : 2,
    ...policy, nativeDigests, runtimeClosureSha256 };
  parseStockProfile(profile);
  return profile;
}

module.exports = { createFriendsStockBuildProfile, createFriendsStagedBuildProfile, sourcePaths };
