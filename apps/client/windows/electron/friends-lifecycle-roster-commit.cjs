'use strict';

// The injected archive must commit its SQLCipher transaction before persist()
// changes the bounded CredentialStore checkpoint. An absent archive leaves
// lifecycle reconciliation pending; it does not block ordinary roster edits.
async function archiveBeforeRosterCommit({ lifecycleArchive, profileId, proofs, nowMs,
  requireCurrent, persist }) {
  if (typeof requireCurrent !== 'function' || typeof persist !== 'function' || requireCurrent() !== true) return false;
  if (lifecycleArchive) {
    if (typeof lifecycleArchive.archive !== 'function') return false;
    const result = await lifecycleArchive.archive({ profileId, proofs, nowMs, requireCurrent });
    if (!['archived', 'unchanged', 'legacy'].includes(result) || requireCurrent() !== true) return false;
  }
  return requireCurrent() === true ? persist() : false;
}

async function confirmRosterArchive({ lifecycleArchive, profileId, rosterHead, requireCurrent }) {
  if (!lifecycleArchive || typeof lifecycleArchive.confirm !== 'function' || requireCurrent() !== true) return false;
  try { return await lifecycleArchive.confirm({ profileId, currentRosterHead: rosterHead, requireCurrent }) === true; }
  catch { return false; }
}

module.exports = { archiveBeforeRosterCommit, confirmRosterArchive };
