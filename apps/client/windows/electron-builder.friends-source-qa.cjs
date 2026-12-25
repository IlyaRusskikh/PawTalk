// Unpublished active Friends qualification using the exact source-built
// Signal and official MSVC SQLCipher/DPAPI stage of this hosted run. The
// ordinary Client builder activates only with the same qualified native stage.
if (process.env.GITHUB_ACTIONS !== 'true' || process.env.CI !== 'true' ||
    process.env.GITHUB_EVENT_NAME !== 'workflow_dispatch' ||
    process.env.PAWTALK_FRIENDS_SOURCE_ACTIVE_QA !== 'source-stage-e2e' ||
    process.env.PAWTALK_FRIENDS_PRODUCTION_STAGE !== 'prepared-source-native') {
  throw new Error('Friends source-stage candidate requires the hosted manual qualification job');
}

const path = require('node:path');
const stock = require('./electron-builder.cjs');
const { createFriendsStagedBuildProfile } = require('./scripts/friends-stock-build-profile.cjs');
const qaPolicy = require('./scripts/friends-stock-qa-policy.cjs');
const root = path.resolve(__dirname, '../../..');
module.exports = {
  ...stock,
  directories: { ...stock.directories, output: 'release/friends-source-active-qa' },
  extraMetadata: { ...stock.extraMetadata,
    pawtalkFriendsNativeMessaging: createFriendsStagedBuildProfile({
      stage: path.join(root, 'release', 'friends-production-stage'), policy: qaPolicy }),
  },
};
