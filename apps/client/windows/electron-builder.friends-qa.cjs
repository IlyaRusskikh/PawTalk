// Explicit, unpublished stock Client candidate. This file is selected only by
// the hosted manual qualification job; normal package/package:dir use the
// unchanged electron-builder.cjs and do not activate Friends native storage.
if (process.env.GITHUB_ACTIONS !== 'true' || process.env.CI !== 'true' ||
    process.env.GITHUB_EVENT_NAME !== 'workflow_dispatch' ||
    process.env.PAWTALK_FRIENDS_STOCK_QA !== 'qualified-native-candidate') {
  throw new Error('Friends stock candidate requires the hosted manual qualification job');
}

const stock = require('./electron-builder.cjs');
const path = require('node:path');
const { createFriendsStockBuildProfile } = require('./scripts/friends-stock-build-profile.cjs');
const signalPackages = [
  '@signalapp/libsignal-client', '@signalapp/libsignal-client-win32',
  '@signalapp/libsignal-client/node_modules/type-fest',
  '@signalapp/types', '@signalapp/types/node_modules/semver',
  '@signalapp/types/node_modules/type-fest',
  '@signalapp/types/node_modules/zod',
  'node-gyp-build', 'type-fest', 'zod', 'buffer',
  'semver', 'uuid', 'base64-js', 'ieee754',
];
module.exports = {
  ...stock,
  extraMetadata: {
    ...stock.extraMetadata,
    // Unpublished, hosted QA values. The ordinary installer has no profile.
    pawtalkFriendsNativeMessaging: createFriendsStockBuildProfile({
      root: path.resolve(__dirname, '../../..'),
      policy: { policy: 'community-members', maximumRequests: 4, directTextTTL: 30_000,
        rosterLifetimeMs: 120_000, writerLifetimeMs: 240_000,
        ordinaryPreKeys: { lifetimeMs: 90_000, pairsPerRelay: 2 } },
    }),
  },
  directories: { ...stock.directories, output: 'release/friends-stock-qa' },
  extraResources: [
    ...stock.extraResources,
    {
      from: 'apps/client/windows/native/friends-protection/build/Release/pawtalk_friends_dpapi.node',
      to: 'pawtalk_friends_dpapi.node',
    },
    {
      from: 'apps/client/windows/native/dm-storage/build/Release/pawtalk_dm_storage.node',
      to: 'pawtalk_dm_storage.node',
    },
    ...signalPackages.map(name => ({
      from: `node_modules/${name}`,
      to: `friends-signal/node_modules/${name}`,
    })),
  ],
};
