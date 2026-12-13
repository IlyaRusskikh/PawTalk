'use strict';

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
  ...signalPackages.map(name => Object.freeze({
    from: `node_modules/${name}`, to: `friends-signal/node_modules/${name}`,
  })),
]);

function assertOrdinaryFriendsDisabled(config) {
  if (config?.extraMetadata?.pawtalkFriendsNativeMessaging !== undefined ||
      !Array.isArray(config?.extraResources) ||
      config.extraResources.some(resource => typeof resource?.to !== 'string' ||
        resource.to === 'pawtalk_friends_dpapi.node' ||
        resource.to === 'pawtalk_dm_storage.node' ||
        resource.to === 'friends-signal' || resource.to.startsWith('friends-signal/'))) {
    throw new Error('Ordinary Friends packaging requires a separately qualified production policy');
  }
  return config;
}

module.exports = { assertOrdinaryFriendsDisabled, friendsNativeResources, signalPackages };
