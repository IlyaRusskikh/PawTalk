'use strict';

// Client ceilings for the source-qualified ordinary Windows installer. A
// message or file still expires sooner when its exact Relay lease does.
const monthMs = 30 * 24 * 60 * 60_000;
module.exports = Object.freeze({
  policy: 'community-members', maximumRequests: 8,
  directTextTTL: monthMs,
  rosterLifetimeMs: 30 * 60_000, writerLifetimeMs: 40 * 60_000,
  ordinaryPreKeys: Object.freeze({ lifetimeMs: 10 * 60_000, pairsPerRelay: 2 }),
  attachments: Object.freeze({ fileTTL: monthMs, relayGalleryCapability: true,
    previewQualification: true }),
});
