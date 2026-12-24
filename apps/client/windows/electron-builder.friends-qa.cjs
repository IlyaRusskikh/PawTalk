// Explicit, unpublished stock Client candidate. This file is selected only by
// the hosted manual qualification job; normal package/package:dir use the
// unchanged electron-builder.cjs and do not activate Friends native storage.
if (process.env.GITHUB_ACTIONS !== 'true' || process.env.CI !== 'true' ||
    process.env.GITHUB_EVENT_NAME !== 'workflow_dispatch' ||
    process.env.PAWTALK_FRIENDS_STOCK_QA !== 'qualified-native-candidate' ||
    process.env.PAWTALK_FRIENDS_PRODUCTION_STAGE !== undefined) {
  throw new Error('Friends stock candidate requires the hosted manual qualification job');
}

const stock = require('./electron-builder.cjs');
const path = require('node:path');
const { createFriendsStockBuildProfile } = require('./scripts/friends-stock-build-profile.cjs');
const { friendsNativeResources } = require('./scripts/friends-native-packaging.cjs');
const qaPolicy = require('./scripts/friends-stock-qa-policy.cjs');
module.exports = {
  ...stock,
  extraMetadata: {
    ...stock.extraMetadata,
    // Unpublished, hosted QA values. The ordinary installer has no profile.
    pawtalkFriendsNativeMessaging: createFriendsStockBuildProfile({
      root: path.resolve(__dirname, '../../..'),
      policy: qaPolicy,
    }),
  },
  directories: { ...stock.directories, output: 'release/friends-stock-qa' },
  extraResources: [
    ...stock.extraResources,
    ...friendsNativeResources,
  ],
};
