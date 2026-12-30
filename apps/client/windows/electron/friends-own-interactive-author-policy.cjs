'use strict';

// Author jobs may run only with the ordinary peer lifecycle control and the
// original protected interactive source. A sibling's imported copy is never
// an authority for an outgoing original event.
function createOwnInteractiveAuthorPolicy({ lifecycleControl, interactive, direct }) {
  const limits = interactive?.limits?.journal;
  const freshness = direct?.lifecycleFreshness;
  const readOriginal = direct?.interactiveOutbox?.readLocalAuthoredSourceFromTransaction;
  if (typeof lifecycleControl?.forStorage !== 'function' ||
      typeof freshness?.request !== 'function' ||
      typeof readOriginal !== 'function' || !limits ||
      !Number.isSafeInteger(limits.maxEventBytes) || limits.maxEventBytes <= 0 ||
      !Number.isSafeInteger(limits.maxEvents) || limits.maxEvents <= 0 ||
      !Number.isSafeInteger(limits.maxJournalBytes) || limits.maxJournalBytes <= 0) return null;
  return Object.freeze({ limits,
    forStorage: storage => lifecycleControl.forStorage(storage),
    requestFreshness: input => freshness.request(input), readOriginal });
}

module.exports = { createOwnInteractiveAuthorPolicy };
