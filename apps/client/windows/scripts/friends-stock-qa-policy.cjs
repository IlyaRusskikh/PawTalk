'use strict';

// Bounded values for unpublished installed Friends qualification. The long
// windows cover two clients sharing one foreground desktop and managed Host
// DRAIN/OPEN transitions; short-expiry behavior has separate protocol tests.
module.exports = Object.freeze({
  policy: 'community-members', maximumRequests: 4,
  directTextTTL: 10 * 60_000,
  rosterLifetimeMs: 30 * 60_000, writerLifetimeMs: 40 * 60_000,
  ordinaryPreKeys: Object.freeze({ lifetimeMs: 10 * 60_000, pairsPerRelay: 2 }),
  attachments: Object.freeze({ fileTTL: 10 * 60_000, relayGalleryCapability: true, previewQualification: true }),
  // Unpublished installed qualification only. The production policy omits
  // this capability until Host freshness and two-client acceptance pass.
  sharedCommunityQualification: true,
  ...(process.env.PAWTALK_DM03_INSTALLED_QA === 'persistent-content' && {
    ownContentQualification: true,
  }),
});
