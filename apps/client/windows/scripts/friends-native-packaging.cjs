'use strict';

const path = require('node:path');
const { assertFriendsProductionStage } = require('./friends-production-stage.cjs');
const { createFriendsStagedBuildProfile } = require('./friends-stock-build-profile.cjs');
const productionPolicy = require('./friends-stock-production-policy.cjs');

// The same runtime files are used by the unpublished native candidate and by
// its installed-byte verifier. Listing them here keeps the qualification
// inventory separate from the ordinary Client's packaging policy.
const signalPackages = Object.freeze([
  '@signalapp/libsignal-client', '@signalapp/libsignal-client-win32',
  '@signalapp/libsignal-client/node_modules/type-fest',
  '@signalapp/types', '@signalapp/types/node_modules/semver',
  '@signalapp/types/node_modules/type-fest',
  '@signalapp/types/node_modules/zod',
  'node-gyp-build', 'type-fest', 'zod', 'buffer',
  'semver', 'uuid', 'base64-js', 'ieee754',
]);

const friendsNativeResources = Object.freeze([
  Object.freeze({ from: 'apps/client/windows/native/friends-protection/build/Release/pawtalk_friends_dpapi.node',
    to: 'pawtalk_friends_dpapi.node' }),
  Object.freeze({ from: 'apps/client/windows/native/dm-storage/build/Release/pawtalk_dm_storage.node',
    to: 'pawtalk_dm_storage.node' }),
  Object.freeze({ from: 'apps/client/windows/native/build/Release/pawtalk_hello.node',
    to: 'pawtalk_hello.node' }),
  ...signalPackages.map(name => Object.freeze({
    from: `node_modules/${name}`, to: `friends-signal/node_modules/${name}`,
  })),
]);

function assertOrdinaryFriendsDisabled(config) {
  if (config?.extraMetadata?.pawtalkFriendsNativeMessaging !== undefined ||
      config?.extraMetadata?.pawtalkPawLockNativeQualified === true ||
      !Array.isArray(config?.extraResources) ||
      config.extraResources.some(resource => typeof resource?.to !== 'string' ||
        resource.to === 'pawtalk_friends_dpapi.node' ||
        resource.to === 'pawtalk_dm_storage.node' ||
        resource.to === 'pawtalk_hello.node' ||
        resource.to === 'friends-signal' || resource.to.startsWith('friends-signal/'))) {
    throw new Error('Ordinary Friends packaging requires a separately qualified production policy');
  }
  return config;
}

// Selecting the exact source-qualified stage also selects the ordinary Friends
// provider. No stage means the unchanged Community-only package. The installed
// verifier checks every packaged byte against this same stage before release.
function withPreparedFriendsNative(config, { root, env = process.env } = {}) {
  assertOrdinaryFriendsDisabled(config);
  if (env.PAWTALK_FRIENDS_PRODUCTION_STAGE === undefined) return config;
  if (env.PAWTALK_FRIENDS_PRODUCTION_STAGE !== 'prepared-source-native' ||
      typeof root !== 'string' || !path.isAbsolute(root)) {
    throw new Error('Unqualified Friends production staging request');
  }
  const stage = path.join(root, 'release', 'friends-production-stage');
  assertFriendsProductionStage(stage, env);
  return {
    ...config,
    extraMetadata: { ...config.extraMetadata,
      pawtalkPawLockNativeQualified: false,
      pawtalkFriendsNativeMessaging: createFriendsStagedBuildProfile({
        stage, policy: productionPolicy, env }),
    },
    extraResources: [
      ...config.extraResources,
      { from: path.join(stage, 'pawtalk_friends_dpapi.node'), to: 'pawtalk_friends_dpapi.node' },
      { from: path.join(stage, 'pawtalk_dm_storage.node'), to: 'pawtalk_dm_storage.node' },
      { from: path.join(stage, 'pawtalk_hello.node'), to: 'pawtalk_hello.node' },
      // electron-builder excludes a root node_modules directory when copying
      // a whole extraResources tree. Copy the pinned package roots directly.
      // electron-builder also excludes nested node_modules inside each copied
      // package. List those pinned package roots explicitly from the same
      // qualified stage, so the installed tree matches its byte commitment.
      ...signalPackages.map(name => ({
        from: path.join(stage, 'friends-signal', 'node_modules', name),
        to: `friends-signal/node_modules/${name}`,
      })),
      { from: path.join(stage, 'friends-native-receipt.json'), to: 'friends-native-receipt.json' },
    ],
  };
}

module.exports = { assertOrdinaryFriendsDisabled, friendsNativeResources, signalPackages,
  withPreparedFriendsNative };
