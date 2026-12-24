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
module.exports = {
  ...stock,
  extraMetadata: {
    ...stock.extraMetadata,
    // Unpublished, hosted QA values. The ordinary installer has no profile.
    pawtalkFriendsNativeMessaging: createFriendsStockBuildProfile({
      root: path.resolve(__dirname, '../../..'),
      policy: { policy: 'community-members', maximumRequests: 4,
        // Two installed clients share one foreground desktop in this hosted
        // scenario. A receiver interval alone exceeds the short 30 s text
        // TTL, so keep the encrypted packet live across those intervals.
        directTextTTL: 10 * 60_000,
        // The installed Manager scenario performs several real Host F/C
        // transitions before first contact. Keep its signed roster live for
        // that scenario; short-expiry behavior has separate protocol tests.
        rosterLifetimeMs: 10 * 60_000, writerLifetimeMs: 20 * 60_000,
        // The managed installed run spans multiple real Host DRAIN/OPEN
        // transitions. Its claimed pair must remain usable across that
        // bounded run; short-expiry behavior has separate protocol tests.
        ordinaryPreKeys: { lifetimeMs: 10 * 60_000, pairsPerRelay: 2 },
        attachments: { fileTTL: 10 * 60_000, relayGalleryCapability: true } },
    }),
  },
  directories: { ...stock.directories, output: 'release/friends-stock-qa' },
  extraResources: [
    ...stock.extraResources,
    ...friendsNativeResources,
  ],
};
