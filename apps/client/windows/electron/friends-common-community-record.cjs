'use strict';

const { consentScope, readSharedCommunityConsent } = require('./friends-common-community-consent.cjs');
const { validSharedCommunityConsentAction } = require('./friends-common-community-action.cjs');
const { recordAcceptedLocalSharedCommunityAction, readPreparedLocalSharedCommunityAction } =
  require('./friends-common-community-local-action.cjs');

const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const unavailable = () => new Error('Shared Community consent unavailable');

// The signed action is fixed before the first network attempt. Retrying an
// uncertain response uses those identical bytes and the same revision.
async function recordOwnSharedCommunityConsent({ storage, mailbox, consent,
  action, episodeId, currentEpisode, withCurrent, requireCurrent, signal,
  clock = Date.now }) {
  if (typeof storage?.transaction !== 'function' ||
      typeof mailbox?.recordSharedCommunityConsent !== 'function' ||
      !validSharedCommunityConsentAction(action) || !id(episodeId) ||
      typeof currentEpisode !== 'function' || typeof withCurrent !== 'function' ||
      typeof requireCurrent !== 'function' || typeof clock !== 'function') throw unavailable();
  const scope = consentScope(consent);
  if (action.ownerFriendsProfileId !== scope.localProfileId ||
      action.peerFriendsProfileId !== scope.peerProfileId ||
      action.communityProfileId !== scope.communityProfileId ||
      action.serverId !== scope.serverId || action.cutoverDigest !== scope.cutoverDigest) throw unavailable();
  async function authorized(tx) {
    const now = clock();
    if (!Number.isSafeInteger(now) || now < 1 || now >= action.expiresAtMs ||
        requireCurrent() !== true || signal?.aborted) return false;
    const intent = await readSharedCommunityConsent(tx, scope);
    const prepared = await readPreparedLocalSharedCommunityAction(tx,
      { consent: scope, relayId: action.relayId, generationId: action.generationId,
        friendsDeviceId: action.friendsDeviceId, currentEpisode });
    return Boolean(prepared && prepared.episodeId === episodeId &&
      JSON.stringify(prepared.action) === JSON.stringify(action) &&
      intent && intent.episodeId === episodeId &&
      intent.revision === action.revision && intent.state === action.state &&
      (action.state === 'revoked' || await currentEpisode(tx, scope) === episodeId));
  }
  if (!await withCurrent(() => storage.transaction(authorized))) throw unavailable();
  const reply = await mailbox.recordSharedCommunityConsent(action, { signal,
    withSend: start => withCurrent(() => storage.transaction(async tx => {
      if (!await authorized(tx)) throw unavailable();
      start();
    })) });
  if (reply?.revision !== action.revision) throw unavailable();
  await withCurrent(() => storage.transaction(async tx => {
    if (!await authorized(tx)) throw unavailable();
    await recordAcceptedLocalSharedCommunityAction(tx,
      { consent: scope, action, episodeId, relayRevision: reply.revision, currentEpisode });
  }));
  return { status: 'recorded', revision: reply.revision };
}

module.exports = { recordOwnSharedCommunityConsent };
