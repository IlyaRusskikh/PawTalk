// EAR-14 installed upgrade fixture. This is an unpublished manual QA package,
// with the production Friends profile deliberately absent. It exercises the
// installed Client's real safeStorage/DPAPI and SQLCipher storage adapters.
if (process.env.GITHUB_ACTIONS !== 'true' || process.env.CI !== 'true' ||
    process.env.GITHUB_EVENT_NAME !== 'workflow_dispatch' ||
    process.env.PAWTALK_EAR14_INSTALLED_QA !== '1' ||
    process.env.PAWTALK_FRIENDS_PRODUCTION_STAGE !== undefined) {
  throw new Error('EAR-14 fixture requires the disposable hosted manual qualification job');
}

const base = require('./electron-builder.cjs');
module.exports = {
  ...base,
  directories: { ...base.directories, output: 'release/ear14-direct-qa' },
  publish: { provider: 'generic', url: 'https://example.invalid/pawtalk-ear14-qa/' },
  extraMetadata: { ...base.extraMetadata, pawtalkEar14Fixture: 'direct-dpapi' },
  extraResources: [
    ...base.extraResources,
    { from: 'apps/client/windows/native/dm-storage/build/Release/pawtalk_dm_storage.node',
      to: 'pawtalk_dm_storage.node' },
    { from: 'apps/client/windows/native/friends-protection/build/Release/pawtalk_friends_dpapi.node',
      to: 'pawtalk_friends_dpapi.node' },
  ],
};
