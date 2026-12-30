'use strict';

const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');
const { readFriendsRelationshipEvidenceFromTransaction } = require('./friends-relationship-proof.cjs');
const { readLocalFriendsClosedPairFromTransaction } = require('./friends-relationship-closure.cjs');
const { readCommonCommunityHostPin } = require('./friends-common-community-host-pin.cjs');
const { readSharedCommunityConsent, currentSharedCommunityConsent } =
  require('./friends-common-community-consent.cjs');
const { verifyCommonCommunityClientDisclosure } = require('./friends-common-community-host-proof.cjs');
const { verifyCommonCommunityStoredReply } = require('./friends-common-community-stored-proof.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');

const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const unavailable = Object.freeze({ status: 'unavailable' });

function originalRootsMatch(evidence, localProfileId, peerProfileId, localRoot, peerRoot) {
  return evidence.requests.every(({ request, acceptance }) => {
    const senderRoot = request.senderProfileId === localProfileId ? localRoot : peerRoot;
    const actorRoot = request.senderProfileId === localProfileId ? peerRoot : localRoot;
    return request.senderRoot === senderRoot &&
      (!acceptance || acceptance.actorRoot === actorRoot) &&
      [localProfileId, peerProfileId].includes(request.senderProfileId);
  });
}

// Read original accepted evidence, the closure fence and the independent Host
// pin from the same protected snapshot. The Relay response is never used to
// select a pin, a friendship episode or a Community display name.
async function readCardAuthority(tx, { storage, localProfileId, peerProfileId, localRoot, scope, request, nowMs }) {
  const pair = await new FriendsPairStore({ storage, localProfileId })
    .readPairFromTransaction(tx, localProfileId, peerProfileId);
  const episodeId = acceptedFriendsEpisode(pair?.pair, localProfileId, peerProfileId);
  if (!episodeId || pair.peerRoot === localRoot || friendsProfileIdForRoot(pair.peerRoot) !== peerProfileId ||
      pair.pair.changedAtMs > nowMs) return null;
  const closed = await readLocalFriendsClosedPairFromTransaction(tx, { localProfileId, peerProfileId });
  if (closed?.episodeId === episodeId) return null;
  const evidence = await readFriendsRelationshipEvidenceFromTransaction(tx,
    { localProfileId, peerProfileId, pair: pair.pair, nowMs });
  if (evidence?.episodeId !== episodeId ||
      !originalRootsMatch(evidence, localProfileId, peerProfileId, localRoot, pair.peerRoot)) return null;
  const localParty = [request.first, request.second].find(party => party.friendsProfileId === localProfileId);
  if (!localParty || !id(localParty.communityProfileId)) return null;
  const consent = await readSharedCommunityConsent(tx, { localProfileId, localRoot,
    peerProfileId, peerRoot: pair.peerRoot, serverId: scope.serverId,
    cutoverDigest: scope.cutoverDigest, communityProfileId: localParty.communityProfileId });
  if (!currentSharedCommunityConsent(consent, episodeId)) return null;
  const pin = await readCommonCommunityHostPin(tx, localProfileId, scope);
  if (!pin) return null;
  return { episodeId, pairRevision: pair.pair.revision, peerRoot: pair.peerRoot,
    consentRevision: consent.revision, pin };
}

// This currently verifies the closed two-live-signature QA reply. The
// production offline-consent ledger will need its own exact reply contract.
// A verified card is momentary. Call again on opening or refresh; never cache
// this result as a grant or display it after its bounded Host lifetime.
async function verifyCurrentCommonCommunityCard({ storage, localProfileId, peerProfileId,
  localRoot, scope, request, proof, hostAttestation, resolveCurrentCommunityDevice,
  requireCurrent, clock = Date.now }) {
  if (!storage?.transaction || !id(localProfileId) || !id(peerProfileId) ||
      localProfileId === peerProfileId || friendsProfileIdForRoot(localRoot) !== localProfileId ||
      typeof resolveCurrentCommunityDevice !== 'function' || typeof requireCurrent !== 'function' ||
      typeof clock !== 'function' || requireCurrent() !== true) return unavailable;
  const parties = [request?.first, request?.second];
  if (!parties.some(party => party?.friendsProfileId === localProfileId) ||
      !parties.some(party => party?.friendsProfileId === peerProfileId) ||
      parties.some(party => !id(party?.friendsDeviceId)) ||
      request?.serverId !== scope?.serverId || proof?.serverId !== scope?.serverId) return unavailable;
  try {
    const started = clock();
    const before = await storage.transaction(tx => readCardAuthority(tx,
      { storage, localProfileId, peerProfileId, localRoot, scope, request, nowMs: started }));
    if (!before || requireCurrent() !== true) return unavailable;
    const verified = await verifyCommonCommunityClientDisclosure({ request, proof, hostAttestation,
      pinnedHostKey: Buffer.from(before.pin.publicKey, 'base64url'), expectedScope: scope,
      resolveCurrentCommunityDevice, requireCurrent,
      verifyAcceptedFriendship: async ({ first, second }) =>
        [first.friendsProfileId, second.friendsProfileId].includes(localProfileId) &&
        [first.friendsProfileId, second.friendsProfileId].includes(peerProfileId), clock });
    if (!verified || requireCurrent() !== true) return unavailable;
    const finished = clock();
    const after = await storage.transaction(tx => readCardAuthority(tx,
      { storage, localProfileId, peerProfileId, localRoot, scope, request, nowMs: finished }));
    if (!after || after.episodeId !== before.episodeId || after.pairRevision !== before.pairRevision ||
        after.peerRoot !== before.peerRoot || after.pin.issuerKeyId !== before.pin.issuerKeyId ||
        requireCurrent() !== true || finished < started || finished >= hostAttestation.expiresAtMs) return unavailable;
    return Object.freeze({ status: 'ready', serverId: scope.serverId,
      expiresAtMs: hostAttestation.expiresAtMs });
  } catch { return unavailable; }
}

// v3 reads the independently Host-attested, durable two-direction consent
// ledger. A local intent alone cannot grant disclosure, and an older Host
// response cannot outlive a changed local friendship or consent revision.
async function verifyCurrentStoredCommonCommunityCard({ storage, localProfileId, peerProfileId,
  localRoot, scope, storedRequest, proof, hostAttestation, requireCurrent, clock = Date.now }) {
  const request = storedRequest?.request;
  if (!storage?.transaction || !id(localProfileId) || !id(peerProfileId) ||
      localProfileId === peerProfileId || friendsProfileIdForRoot(localRoot) !== localProfileId ||
      typeof requireCurrent !== 'function' || typeof clock !== 'function' || requireCurrent() !== true ||
      ![request?.first?.friendsProfileId, request?.second?.friendsProfileId].includes(localProfileId) ||
      ![request?.first?.friendsProfileId, request?.second?.friendsProfileId].includes(peerProfileId)) return unavailable;
  try {
    const started = clock();
    const before = await storage.transaction(tx => readCardAuthority(tx,
      { storage, localProfileId, peerProfileId, localRoot, scope, request, nowMs: started }));
    const ownRevision = request.first.friendsProfileId === localProfileId ?
      storedRequest.firstRevision : storedRequest.secondRevision;
    if (!before || before.consentRevision !== ownRevision || requireCurrent() !== true ||
        !verifyCommonCommunityStoredReply({ storedRequest, proof, hostAttestation,
          pinnedHostKey: Buffer.from(before.pin.publicKey, 'base64url'), expectedScope: scope,
          nowMs: started })) return unavailable;
    const finished = clock();
    const after = await storage.transaction(tx => readCardAuthority(tx,
      { storage, localProfileId, peerProfileId, localRoot, scope, request, nowMs: finished }));
    if (!after || after.episodeId !== before.episodeId || after.pairRevision !== before.pairRevision ||
        after.peerRoot !== before.peerRoot || after.consentRevision !== before.consentRevision ||
        after.pin.issuerKeyId !== before.pin.issuerKeyId || requireCurrent() !== true ||
        finished < started || !verifyCommonCommunityStoredReply({ storedRequest, proof, hostAttestation,
          pinnedHostKey: Buffer.from(after.pin.publicKey, 'base64url'), expectedScope: scope,
          nowMs: finished })) return unavailable;
    return Object.freeze({ status: 'ready', serverId: scope.serverId,
      expiresAtMs: hostAttestation.expiresAtMs });
  } catch { return unavailable; }
}

module.exports = { verifyCurrentCommonCommunityCard, verifyCurrentStoredCommonCommunityCard,
  readCurrentCommonCommunityCardAuthority: readCardAuthority };
