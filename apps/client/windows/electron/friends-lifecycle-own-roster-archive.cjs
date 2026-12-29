'use strict';

const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');
const { readLifecycleAuthorsFromTransaction, archiveLifecycleRosterChainFromTransaction,
  confirmLifecycleRosterArchiveFromTransaction } = require('./friends-lifecycle-freshness.cjs');

const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const pageSize = 64;
const maxPeers = 4096;

// Bind only while a protected local profile store is open. Each page commits
// before the caller persists its bounded CredentialStore checkpoint. A crash
// after any page leaves archive ahead of checkpoint, which is safe to replay.
function createLocalLifecycleRosterArchive({ storage, localProfileId, clock = Date.now }) {
  if (!hex(localProfileId) || typeof storage?.transaction !== 'function' || typeof clock !== 'function')
    throw new TypeError('Protected local lifecycle archive required');
  const pairs = new FriendsPairStore({ storage, localProfileId });
  async function visit({ profileId, requireCurrent }, work) {
    if (profileId !== localProfileId || typeof requireCurrent !== 'function' || requireCurrent() !== true) return false;
    let after = '';
    let visited = 0;
    while (true) {
      if (requireCurrent() !== true) return false;
      const page = await storage.transaction(async tx => {
        const peers = await tx.listFriendsPairPeers(localProfileId, after, pageSize);
        for (const peerId of peers) {
          if (!hex(peerId) || peerId <= after || requireCurrent() !== true) return null;
          const pair = await pairs.readPairFromTransaction(tx, localProfileId, peerId);
          const episodeId = acceptedFriendsEpisode(pair?.pair, localProfileId, peerId);
          if (!episodeId) continue;
          const scope = { profileId: peerId, peerId: localProfileId, episodeId };
          const ledger = await readLifecycleAuthorsFromTransaction(tx, scope);
          if (ledger && await work(tx, scope, requireCurrent) !== true) return null;
        }
        return peers;
      }, () => { if (requireCurrent() !== true) throw new Error('Local lifecycle archive authority ended'); });
      if (!page) return false;
      visited += page.length;
      if (visited > maxPeers) return false;
      if (page.length < pageSize) return true;
      after = page.at(-1);
    }
  }
  async function archive({ profileId, proofs, nowMs, requireCurrent }) {
    if (!Array.isArray(proofs) || proofs.length < 2 || proofs.length > 17 ||
        !Number.isSafeInteger(nowMs) || nowMs <= 0) return null;
    const saved = await visit({ profileId, requireCurrent }, async (tx, scope, live) =>
      ['archived', 'unchanged', 'legacy'].includes(await archiveLifecycleRosterChainFromTransaction(tx,
        { scope, proofs, nowMs, requireCurrent: live })));
    return saved ? 'archived' : null;
  }
  async function confirm({ profileId, currentRosterHead, requireCurrent }) {
    if (!hex(currentRosterHead)) return false;
    return visit({ profileId, requireCurrent }, (tx, scope, live) =>
      confirmLifecycleRosterArchiveFromTransaction(tx,
        { scope, currentRosterHead, requireCurrent: live }));
  }
  return Object.freeze({ archive, confirm });
}

module.exports = { createLocalLifecycleRosterArchive };
