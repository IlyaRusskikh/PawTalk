'use strict';

const { openRelayMailbox, readAuthenticatedDirectMailboxRoute } = require('./dm-relay-mailbox.cjs');
const { DMRosterCheckpointStore } = require('./dm-roster-checkpoint-store.cjs');
const { DMRosterReader, readSignedRosterDevice } = require('./dm-roster-reader.cjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');
const { FriendsDeviceIdentity } = require('./friends-device-identity.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { FriendsRelayAdmissions } = require('./friends-relay-admissions.cjs');
const { FriendsRelaySelections } = require('./friends-relay-selections.cjs');
const { acquireNativeFriendsRequestRoute } = require('./friends-native-request-route.cjs');
const { verifyPresencePublisherChain } = require('./presence/friends-presence-publisher.cjs');
const { readFriendsConsentRevocationFromTransaction, settleFriendsConsentRevocationFromTransaction } =
  require('./friends-consent-revocations.cjs');

const directScopes = 4 | 8;
const isRevision = value => Number.isSafeInteger(value) && value > 0;
const isId = value => typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);

function sameRoute(left, right) {
  return left.relayId === right.relayId && left.generationId === right.generationId &&
    left.origin === right.origin && left.tlsFingerprint === right.tlsFingerprint;
}

function sameAuthority(expected, actual) {
  const fields = Object.keys(actual);
  return expected !== null && typeof expected === 'object' && Reflect.ownKeys(expected).length === fields.length &&
    fields.every(field => Object.hasOwn(expected, field) && expected[field] === actual[field]);
}

function mailboxMatches(mailbox, local, route) {
  try {
    return mailbox.supportsDirectConsentIssue &&
      sameRoute(readAuthenticatedDirectMailboxRoute(mailbox, local.profileId, local.deviceId, 'send'), route) &&
      sameRoute(readAuthenticatedDirectMailboxRoute(mailbox, local.profileId, local.deviceId, 'receive'), route);
  } catch (error) {
    if (error?.code !== 'DM_RELAY_MAILBOX_DENIED') throw error;
    return false;
  }
}

// This provider handles the Relay consent control plane. E2EE session keys
// and authority to use an observed active route are separate concerns.
function createFriendsNativeConsentProvider({ credentials, friendsIdentity, trackRevocations = false, now = Date.now, openTLS,
  lifecycleArchive }) {
  if (lifecycleArchive !== undefined &&
      (typeof lifecycleArchive?.archiveLifecycleRosterChainFromTransaction !== 'function' ||
        typeof lifecycleArchive.confirmLifecycleRosterArchiveFromTransaction !== 'function')) {
    throw new TypeError('Invalid lifecycle roster archive');
  }
  const checkpoints = new DMRosterCheckpointStore(credentials);
  const rosters = new DMRosterReader(checkpoints);
  const devices = new FriendsDeviceIdentity({ credentials, friendsIdentity });
  const sessionPools = new WeakMap();
  const refreshRevisions = new Map();

  // Acquire the common local and peer checkpoint gates once. One verified
  // device is an anchor for the whole already-verified peer proof: the
  // roster gate is scoped to pinned root, and useCurrentDevice checks its
  // exact signed head again while holding that gate.
  async function withTextRoster({ storage, profileId, peerId, expectedPairRevision, friendSinceMs, signal, requireCurrent }, work) {
    const live = () => !signal?.aborted && requireCurrent() === true;
    if (!isId(profileId) || !isId(peerId) || profileId === peerId || typeof work !== 'function' || !live()) return null;
    let observedAt = 0;
    function readTime() {
      const at = now();
      if (!isRevision(at) || at < observedAt) return null;
      observedAt = at;
      return at;
    }
    const identity = await friendsIdentity.get();
    const local = identity?.profileId === profileId ? await devices.get(profileId) : null;
    if (local?.profileId !== profileId || !isId(local.deviceId) || !live()) return null;
    const picks = new FriendsRelaySelections({ storage, localProfileId: profileId });
    const selected = await picks.read({ localDeviceId: local.deviceId, peerProfileId: peerId });
    if (!selected.route || !live()) return null;
    const { origin, relayId, generationId, tlsFingerprint: fingerprint } = selected.route;
    const admissions = new FriendsRelayAdmissions({ storage, profileId, clock: now });
    const { result: saved } = await admissions.read({ relayId, deviceId: local.deviceId });
    if (!saved || !live()) return null;
    const grant = { origin, relayId, generationId, fingerprint, grantId: saved.grantId, profileId, deviceId: local.deviceId };
    const admission = await admissions.acquire({ scope: grant, requireCurrent: live, signal });
    if (!admission) return null;
    const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
    return picks.withCurrent(selected, () => admission.withCurrentGrant(grant, async requireGrant => {
      const pair = await pairs.readPair(profileId, peerId);
      const at = readTime();
      if (!pair || pair.peerRoot === identity.profileKey || pair.pair.blocked || !isRevision(pair.pair.friendSinceMs) ||
          (expectedPairRevision !== undefined && pair.pair.revision !== expectedPairRevision) ||
          (friendSinceMs !== undefined && pair.pair.friendSinceMs !== friendSinceMs) || at === null ||
          pair.pair.changedAtMs > at || !requireGrant()) return null;
      const localScope = { localProfileId: profileId, pinnedRoot: identity.profileKey, deviceId: local.deviceId };
      const peerScope = { localProfileId: profileId, pinnedRoot: pair.peerRoot };
      const [localProof, peerProof] = await Promise.all([
        rosters.readStoredProof({ ...localScope, nowMs: at }),
        rosters.readStoredProof({ ...peerScope, nowMs: at }),
      ]);
      const checkedAt = readTime();
      if (!localProof || !peerProof || checkedAt === null || !requireGrant()) return null;
      const deviceIds = Object.freeze(peerProof.record.devices.map(device => device.deviceId));
      return rosters.useCurrentDevice({ ...localScope, proof: localProof, nowMs: checkedAt }, ownRoster => {
        const peerAt = readTime();
        if (ownRoster.deviceKey !== local.deviceKey || peerAt === null || !requireGrant()) return null;
        return rosters.useCurrentDevice({ ...peerScope, proof: peerProof, deviceId: deviceIds[0], nowMs: peerAt }, async roster => {
          const expiresAtMs = Math.min(ownRoster.expiresAtMs, roster.expiresAtMs, admission.admission.result.expiresAtMs);
          let open = true;
          function current() {
            if (!open || !requireGrant()) return false;
            const time = readTime();
            return time !== null && time < expiresAtMs;
          }
          if (!current()) return null;
          const authority = Object.freeze({ grantId: grant.grantId, grantRevision: admission.admission.revision,
            localRosterHead: ownRoster.rosterHead, peerRosterHead: roster.rosterHead });
          try {
            return await work(Object.freeze({ rosterHead: roster.rosterHead, deviceIds, expiresAtMs, authority,
              route: selected.route, localDeviceId: local.deviceId, selectionRevision: selected.revision,
              pairRevision: pair.pair.revision, friendSinceMs: pair.pair.friendSinceMs, requireCurrent: current,
              verifyContactPresencePublisher({ publisherProofs, peerId: publisherId, peerDeviceId, nowMs }) {
                if (!current() || publisherId !== peerId || !deviceIds.includes(peerDeviceId)) return null;
                return verifyPresencePublisherChain({ proofs: publisherProofs, profileKey: pair.peerRoot, roster: peerProof, nowMs });
              },
              async verifyPair(tx) {
                if (!current()) return false;
                const latest = await pairs.readPairFromTransaction(tx, profileId, peerId);
                return latest?.peerRoot === pair.peerRoot && !latest.pair.blocked &&
                  latest.pair.revision === pair.pair.revision && latest.pair.friendSinceMs === pair.pair.friendSinceMs && current();
              },
            }));
          } finally {
            open = false;
          }
        });
      });
    }), live);
  }

  function resolveTextRoster(input) {
    return withTextRoster(input, ({ requireCurrent, verifyPair, verifyContactPresencePublisher, ...roster }) => Object.freeze(roster));
  }

  async function authorize({ context, binding, storage, signal, requireCurrent, expectedAuthority, localOnly = false,
    fileGalleryCapability = false }, previousAuthority, discover = false, alternate = false) {
    const { localProfileId, localDeviceId, peerProfileId, peerDeviceId, pairRevision, friendSinceMs,
      selectionRevision, route, episodeId } = context;
    if (!isRevision(selectionRevision) || localProfileId === peerProfileId || typeof localOnly !== 'boolean' ||
        typeof fileGalleryCapability !== 'boolean' ||
        (localOnly && expectedAuthority === undefined)) return null;
    let observedAt = 0;
    function readTime() {
      const time = now();
      if (!Number.isSafeInteger(time) || time <= 0 || time < observedAt) return null;
      observedAt = time;
      return time;
    }
    const live = () => !signal.aborted && requireCurrent() === true;
    if (!live()) return null;
    const identity = await friendsIdentity.get();
    if (!live() || identity?.profileId !== localProfileId) return null;
    const local = await devices.get(localProfileId);
    if (!live() || local?.deviceId !== localDeviceId) return null;
    const picks = new FriendsRelaySelections({ storage, localProfileId });
    const picked = await picks.acquire({ localDeviceId, peerProfileId, route, requireCurrent: live });
    if (!picked || picked.selection.revision !== selectionRevision) return null;
    const admissions = new FriendsRelayAdmissions({ storage, profileId: localProfileId, clock: now });
    const { result: saved } = await admissions.read({ relayId: route.relayId, deviceId: localDeviceId });
    if (!saved || !live()) return null;
    const grant = { origin: route.origin, relayId: route.relayId, generationId: route.generationId, fingerprint: route.tlsFingerprint,
      grantId: saved.grantId, profileId: localProfileId, deviceId: localDeviceId };
    const admission = await admissions.acquire({ scope: grant, requireCurrent: live, signal });
    if (!admission) return null;
    const pairs = new FriendsPairStore({ storage, localProfileId });
    const peer = await pairs.readPair(localProfileId, peerProfileId);
    const at = readTime();
    if (!live() || at === null || !peer || peer.peerRoot === identity.profileKey || peer.pair.blocked || peer.pair.friendSinceMs !== friendSinceMs ||
        peer.pair.revision !== pairRevision || peer.pair.changedAtMs > at ||
        (episodeId !== undefined && acceptedFriendsEpisode(peer.pair, localProfileId, peerProfileId) !== episodeId)) return null;

    const localInput = { localProfileId, pinnedRoot: identity.profileKey, deviceId: localDeviceId };
    const peerInput = { localProfileId, pinnedRoot: peer.peerRoot, deviceId: peerDeviceId, ...(discover && { allowExpired: true }) };
    const proofs = await Promise.all([localInput, peerInput].map(input => rosters.readStoredProof({ ...input, nowMs: at })));
    if (proofs.some(proof => !proof) || !live()) return null;
    // Discovery for an explicitly selected replacement may start from a
    // checkpoint where the old peer device has already been removed.
    const reference = alternate ? proofs[1].record.devices[0]?.deviceId : peerDeviceId;
    const localScope = { ...localInput, proof: proofs[0] };
    const peerScope = { ...peerInput, deviceId: reference, proof: proofs[1] };
    const [localRoster, peerRoster] = await Promise.all([localScope, peerScope].map(input => rosters.readCurrentDevice({ ...input, nowMs: at })));
    if (!localRoster || !peerRoster || localRoster.deviceKey !== local.deviceKey || !live()) return null;
    const authority = Object.freeze({ grantId: grant.grantId, grantRevision: admission.admission.revision,
      localRosterHead: localRoster.rosterHead, peerRosterHead: peerRoster.rosterHead });
    if (expectedAuthority !== undefined && !sameAuthority(expectedAuthority, authority)) return null;
    if (previousAuthority !== undefined) {
      if (!previousAuthority || previousAuthority.grantId !== authority.grantId || previousAuthority.grantRevision !== authority.grantRevision) return null;
    }
    if (alternate) {
      const retained = await rosters.readRetainedDevice({ ...localInput,
        previousHead: previousAuthority.localRosterHead, currentHead: authority.localRosterHead, nowMs: at });
      if (retained?.deviceKey !== localRoster.deviceKey || !live()) return null;
    }
    if (previousAuthority && !discover && !alternate) {
      if (previousAuthority.localRosterHead === authority.localRosterHead && previousAuthority.peerRosterHead === authority.peerRosterHead) return null;
      const [retainedLocal, retainedPeer] = await Promise.all([
        rosters.readRetainedDevice({ ...localInput, previousHead: previousAuthority.localRosterHead, currentHead: authority.localRosterHead, nowMs: at }),
        rosters.readRetainedDevice({ ...peerInput, previousHead: previousAuthority.peerRosterHead, currentHead: authority.peerRosterHead, nowMs: at }),
      ]);
      if (retainedLocal?.deviceKey !== localRoster.deviceKey || retainedPeer?.deviceKey !== peerRoster.deviceKey || !live()) return null;
    }
    const expiresAtMs = Math.min(admission.admission.result.expiresAtMs, localRoster.expiresAtMs,
      discover ? Infinity : peerRoster.expiresAtMs, context.expiresAtMs);
    function current() {
      const time = readTime();
      return time !== null && time < expiresAtMs && live() && picked.policyCurrent() && admission.policyCurrent();
    }

    function pairCurrent(latest) {
      return latest?.peerRoot === peer.peerRoot && !latest.pair.blocked && latest.pair.revision === pairRevision &&
        latest.pair.friendSinceMs === friendSinceMs && current() &&
        (episodeId === undefined || acceptedFriendsEpisode(latest.pair, localProfileId, peerProfileId) === episodeId);
    }

    function withLocalAuthority(work) {
      return admission.withCurrentGrant(grant, requireGrant => {
        const checkedAt = readTime();
        if (checkedAt === null || !current() || !requireGrant()) return null;
        return rosters.useCurrentDevice({ ...localScope, nowMs: checkedAt }, left => {
          const localCurrent = () => current() && requireGrant();
          if (left.rosterHead !== localRoster.rosterHead || left.deviceKey !== localRoster.deviceKey || !localCurrent()) return null;
          return work(localCurrent);
        });
      });
    }

    function withCurrent(work) {
      if (!current()) return null;
      return picked.withCurrent(() => withLocalAuthority(requireLocal => {
        const checkedAt = readTime();
        if (checkedAt === null || !requireLocal()) return null;
        return rosters.useCurrentDevice({ ...peerScope, nowMs: checkedAt }, async right => {
          if (right.rosterHead !== peerRoster.rosterHead || right.deviceKey !== peerRoster.deviceKey || !requireLocal()) return null;
          const latest = await pairs.readPair(localProfileId, peerProfileId);
          if (!pairCurrent(latest) || !requireLocal()) return null;
          return work();
        });
      }));
    }

    if (!current()) return null;
    const peerDevice = Object.freeze({ peerProfileId, deviceId: peerDeviceId, deviceKey: peerRoster.deviceKey,
      rosterHead: peerRoster.rosterHead, expiresAtMs: peerRoster.expiresAtMs,
      verifyContactPresencePublisher({ publisherProofs, peerId, peerDeviceId: writerId, nowMs }) {
        if (!current() || peerId !== peerProfileId || writerId !== peerDeviceId) return null;
        return verifyPresencePublisherChain({ proofs: publisherProofs, profileKey: peer.peerRoot, roster: peerScope.proof, nowMs });
      } });
    const issueCapability = method => ({ api, signal: operationSignal, routeExpiresAtMs, requireRoute, previewBinding }) =>
      devices[method]({ profileId: localProfileId, deviceId: localDeviceId, rosterProof: proofs[0], rosters, storage, api,
        clock: now, signal: operationSignal }, { relayId: route.relayId, generationId: route.generationId,
        rosterHead: localRoster.rosterHead, authorityExpiresAtMs: Math.min(expiresAtMs, routeExpiresAtMs),
        requireCurrent: () => current() && requireRoute() === true,
        ...(method === 'issueFilePreviewCapability' && { consentDigest: previewBinding?.consentDigest,
          routeRevision: previewBinding?.routeRevision, supported: previewBinding?.supported }) });
    const scoped = { authority, binding, expiresAtMs, requireCurrent: current, withCurrent,
      ...(!alternate && { peerDevice, peerDeviceCount: proofs[1].record.devices.length }),
      async verifyPair(tx) {
        return pairCurrent(await pairs.readPairFromTransaction(tx, localProfileId, peerProfileId));
      },
      ...(!alternate && !discover && !localOnly && {
        issueReadReceiptCapability: issueCapability('issueReadReceiptCapability'),
        issueFileGalleryCapability: issueCapability('issueFileGalleryCapability'),
        ...(fileGalleryCapability && {
          localPreviewDevice: Object.freeze({ peerProfileId: localProfileId, deviceId: localDeviceId, deviceKey: localRoster.deviceKey,
            rosterHead: localRoster.rosterHead, expiresAtMs: localRoster.expiresAtMs }),
          issueFilePreviewCapability: issueCapability('issueFilePreviewCapability'),
        }),
        ...(fileGalleryCapability && { async issueSignalIdentityProof({ api, signal: operationSignal, requireRoute }) {
          const live = () => !operationSignal.aborted && current() && requireRoute() === true;
          if (!live()) return null;
          const proof = await devices.issueSignalIdentityProof({ profileId: localProfileId, deviceId: localDeviceId,
            rosterProof: proofs[0], rosters, storage, api, clock: now, signal: operationSignal });
          return live() && proof?.profileId === localProfileId && proof.deviceId === localDeviceId &&
            proof.rosterHead === localRoster.rosterHead ? proof : null;
        } }),
      }),
      ...(alternate && { alternateDeviceIds: Object.freeze(proofs[1].record.devices
        .map(device => device.deviceId).filter(deviceId => deviceId !== peerDeviceId)) }),
      ...(discover && { rosterDiscovery: Object.freeze({
        knownRevision: proofs[1].record.revision, knownHead: peerRoster.rosterHead,
        observe(roster, chain, verifyAnchor) {
          return picked.withCurrent(() => withLocalAuthority(async requireLocal => {
            const checkedAt = readTime();
            if (!requireLocal() || !checkedAt || typeof verifyAnchor !== 'function' || roster?.root !== peer.peerRoot) return false;
            const signedDeviceId = alternate ? roster.record.devices.find(item => item.deviceId !== peerDeviceId)?.deviceId : peerDeviceId;
            const device = readSignedRosterDevice({ pinnedRoot: peer.peerRoot, proof: roster, deviceId: signedDeviceId, nowMs: checkedAt });
            if (!device || (!alternate && device.deviceKey !== peerRoster.deviceKey)) return false;
            const episode = acceptedFriendsEpisode(peer.pair, localProfileId, peerProfileId);
            const archiveScope = episode && { profileId: localProfileId, peerId: peerProfileId, episodeId: episode };
            const currentPairAndAnchor = async tx => {
              if (!requireLocal() || !pairCurrent(await pairs.readPairFromTransaction(tx, localProfileId, peerProfileId)) ||
                  !await verifyAnchor(tx) || !requireLocal()) return false;
              const at = readTime();
              return at !== null && at < device.expiresAtMs && requireLocal();
            };
            if (device.rosterHead === peerRoster.rosterHead) {
              if (lifecycleArchive && archiveScope) await storage.transaction(async tx => {
                if (!await currentPairAndAnchor(tx)) return false;
                return lifecycleArchive.confirmLifecycleRosterArchiveFromTransaction(tx, {
                  scope: archiveScope, currentRosterHead: device.rosterHead, requireCurrent: requireLocal });
              });
              return false;
            }
            const result = await rosters.observeChain({ localProfileId, pinnedRoot: peer.peerRoot, proof: roster, chain, nowMs: checkedAt,
              ...(!alternate && { retainedDevice: { deviceId: peerDeviceId, deviceKey: peerRoster.deviceKey } }),
              withCommit: async persist => {
                // The signed step is archived in SQLCipher before the external
                // CredentialStore checkpoint moves. A crash or failed persist
                // leaves an unconfirmed archive and therefore no freshness.
                const archived = await storage.transaction(async tx => {
                  if (!await currentPairAndAnchor(tx)) return null;
                  const archiveAt = readTime();
                  if (archiveAt === null || archiveAt >= device.expiresAtMs) return null;
                  return lifecycleArchive && archiveScope
                    ? lifecycleArchive.archiveLifecycleRosterChainFromTransaction(tx, {
                      scope: archiveScope, proofs: [...chain, roster], retirementsByHead: {},
                      nowMs: archiveAt, requireCurrent: requireLocal }) : 'legacy';
                });
                if (!['archived', 'unchanged', 'legacy'].includes(archived) || !requireLocal()) return false;
                const prePersist = await storage.transaction(async tx => {
                  if (!await currentPairAndAnchor(tx)) return false;
                  const at = readTime();
                  return at !== null && at < device.expiresAtMs && requireLocal();
                });
                return prePersist === true && requireLocal() ? persist() : false;
              },
            });
            if (lifecycleArchive && archiveScope && ['accepted', 'unchanged'].includes(result.decision) && requireLocal()) {
              // Reconcile after either a fresh persist or a trusted unchanged
              // observation, without reading the checkpoint inside its gate.
              await storage.transaction(async tx => {
                if (!await currentPairAndAnchor(tx)) return false;
                return lifecycleArchive.confirmLifecycleRosterArchiveFromTransaction(tx, {
                  scope: archiveScope, currentRosterHead: device.rosterHead, requireCurrent: requireLocal });
              });
            }
            return result.decision === 'accepted' && requireLocal();
          }));
        },
      }) }),
    };
    // An offline stage receives only the guarded local authority. The
    // authenticated positive Relay observation belongs to its caller.
    if (localOnly) return withCurrent(() => Object.freeze(scoped));
    const policySignal = AbortSignal.any([signal, picked.policySignal, admission.policySignal].filter(Boolean));
    const transferOptions = Object.freeze({ origin: route.origin, signal: policySignal, ...(openTLS && { openTLS }),
      withHandshakeSend: start => withCurrent(() => storage.transaction(async tx => {
        if (pairCurrent(await pairs.readPairFromTransaction(tx, localProfileId, peerProfileId))) start();
      })),
      expected: Object.freeze({ fingerprint: route.tlsFingerprint, relayId: route.relayId, generationId: route.generationId,
        profileId: localProfileId, deviceId: localDeviceId, rosterHead: localRoster.rosterHead, scopes: directScopes }),
      async signChallenge(challenge) {
        // The signer already holds the device credential gate. The begin
        // and finish writes take the outer selection and peer gates.
        const proof = await devices.signRelayChallenge({ ...challenge, clock: now,
          withCurrent: work => withLocalAuthority(currentLocal => currentLocal() ? work() : null) });
        if (!proof || !current()) throw new Error('Friends Relay authority expired before challenge');
        return proof;
      },
    });
    let pool = sessionPools.get(signal);
    if (!pool) {
      pool = new Map();
      sessionPools.set(signal, pool);
    }
    const key = JSON.stringify([route.origin, route.tlsFingerprint, route.relayId, route.generationId,
      localProfileId, localDeviceId, localRoster.rosterHead, grant.grantId, admission.admission.revision]);
    while (current()) {
      const existing = pool.get(key);
      if (existing) {
        const mailbox = await existing.catch(() => null);
        if (!current()) return null;
        if (mailbox && mailboxMatches(mailbox, local, route)) {
          return Object.freeze({ ...scoped, mailbox, transferOptions });
        }
        if (pool.get(key) === existing) {
          pool.delete(key);
          mailbox?.close();
        }
        continue;
      }

      // Share the authenticated local-device connection, including its
      // handshake. The initiating and waiting peers keep their own guards.
      const opening = Promise.resolve().then(async () => {
        if (!current()) return null;
        const mailbox = await openRelayMailbox(transferOptions);
        if (current() && mailboxMatches(mailbox, local, route)) return mailbox;
        mailbox.close();
        return null;
      });
      pool.set(key, opening);
      let mailbox;
      try {
        mailbox = await opening;
        return mailbox && current() ? Object.freeze({ ...scoped, mailbox, transferOptions }) : null;
      } finally {
        if (!mailbox && pool.get(key) === opening) pool.delete(key);
      }
    }
    return null;
  }

  async function revoke({ context, storage, signal, requireCurrent }) {
    const { localProfileId, localDeviceId, digest, requestId, route } = context;
    const lease = await acquireNativeFriendsRequestRoute({ identity: friendsIdentity, devices, rosters, storage,
      route, profileId: localProfileId, localDeviceId, receive: true, requireCurrent, signal, clock: now });
    if (!lease) return false;
    let mailbox;
    try {
      const exact = { localProfileId, digest, requestId };
      const withSend = start => lease.withCurrent(current => storage.transaction(async tx => {
        const nowMs = lease.readTime();
        if (nowMs === null || !current()) return;
        const queued = await readFriendsConsentRevocationFromTransaction(tx, { ...exact, nowMs });
        const at = lease.readTime();
        if (queued?.requestId === requestId && queued.localDeviceId === localDeviceId &&
            sameRoute(queued.route, route) && at !== null && at < queued.routeExpiresAtMs && current()) start();
      }));
      mailbox = await openRelayMailbox({ origin: route.origin, signal: lease.policySignal ? AbortSignal.any([signal, lease.policySignal].filter(Boolean)) : signal,
        ...(openTLS && { openTLS }),
        expected: { fingerprint: route.tlsFingerprint, relayId: route.relayId, generationId: route.generationId,
          profileId: localProfileId, deviceId: localDeviceId, rosterHead: lease.rosterHead, scopes: directScopes },
        signChallenge: lease.signChallenge, withHandshakeSend: withSend,
      });
      if (!lease.requireCurrent() || !mailboxMatches(mailbox, { profileId: localProfileId, deviceId: localDeviceId }, route)) return false;
      await mailbox.invalidateDirectConsent({ digest, requestId }, { signal, withSend });
      // Successful invalidation is historical, even if the admission expired
      // while the reply was in flight. Only the same queued operation settles.
      return storage.transaction(tx => settleFriendsConsentRevocationFromTransaction(tx, { ...exact, nowMs: now() }));
    } finally {
      try { mailbox?.close(); } finally { lease.release(); }
    }
  }

  async function openCandidateMailbox({ storage, profileId, deviceId, route, signal, beforeSend, withSend }) {
    function current() {
      if (signal.aborted) return false;
      try { beforeSend(); return true; } catch { return false; }
    }
    const lease = await acquireNativeFriendsRequestRoute({ identity: friendsIdentity, devices, rosters, storage,
      route, profileId, localDeviceId: deviceId, receive: true, requireCurrent: current, signal, clock: now });
    if (!lease) return null;
    try {
      return await openRelayMailbox({ origin: route.origin,
        signal: lease.policySignal ? AbortSignal.any([signal, lease.policySignal]) : signal,
        ...(openTLS && { openTLS }), expected: { fingerprint: route.tlsFingerprint, relayId: route.relayId,
          generationId: route.generationId, profileId, deviceId, rosterHead: lease.rosterHead, scopes: directScopes },
        signChallenge: lease.signChallenge, withHandshakeSend: start => withSend(() => { if (lease.requireCurrent()) start(); }),
      });
    } finally { lease.release(); }
  }

  // Independent post-closure control transport. The caller must re-read its
  // exact protected ticket or accepted consent route in verifyStored; no pair
  // or ordinary direct-message permission is inferred from this local gate.
  async function openClosureControlMailbox({ storage, profileId, deviceId, route, signal, requireCurrent, verifyStored }) {
    if (!trackRevocations || typeof verifyStored !== 'function' || typeof requireCurrent !== 'function' ||
        !storage?.transaction || !isId(profileId) || !isId(deviceId) || signal?.aborted || requireCurrent() !== true) return null;
    const lease = await acquireNativeFriendsRequestRoute({ identity: friendsIdentity, devices, rosters, storage,
      route, profileId, localDeviceId: deviceId, receive: true, requireCurrent, signal, clock: now });
    if (!lease) return null;
    const live = () => !signal?.aborted && requireCurrent() === true && lease.requireCurrent() === true;
    const withStored = start => lease.withCurrent(current => storage.transaction(async tx => {
      if (current() && live() && await verifyStored(tx) && current() && live()) start();
    }));
    let mailbox;
    let handedOff = false;
    try {
      mailbox = await openRelayMailbox({ origin: route.origin, signal: lease.policySignal ?
        AbortSignal.any([signal, lease.policySignal].filter(Boolean)) : signal,
      ...(openTLS && { openTLS }), expected: { fingerprint: route.tlsFingerprint, relayId: route.relayId,
        generationId: route.generationId, profileId, deviceId, rosterHead: lease.rosterHead, scopes: directScopes },
      signChallenge: lease.signChallenge, withHandshakeSend: withStored });
      if (!live() || mailbox.supportsClosureControl !== true ||
          !sameRoute(readAuthenticatedDirectMailboxRoute(mailbox, profileId, deviceId, 'send'), route) ||
          !sameRoute(readAuthenticatedDirectMailboxRoute(mailbox, profileId, deviceId, 'receive'), route)) return null;
      handedOff = true;
      return Object.freeze({ mailbox, rosterHead: lease.rosterHead, requireCurrent: live, withStored,
        withCurrent: work => lease.withCurrent(current => current() && live() ? work(current) : null),
        release() { try { mailbox.close(); } finally { lease.release(); } } });
    } finally { if (!handedOff) { mailbox?.close(); lease.release(); } }
  }

  async function acquireStandbyIdentity({ profileId, deviceId, peerId, peerDeviceId, peerRoot, anchor, requireCurrent }) {
    const root = await friendsIdentity.get();
    const local = await devices.get(profileId);
    const { senderProfileId } = anchor.proof.address;
    if (!requireCurrent() || root?.profileId !== profileId || local?.profileId !== profileId || local.deviceId !== deviceId ||
        anchor.proof.root !== (senderProfileId === profileId ? root.profileKey : peerRoot)) return null;
    const scopes = [{ localProfileId: profileId, pinnedRoot: root.profileKey, deviceId },
      { localProfileId: profileId, pinnedRoot: peerRoot, deviceId: peerDeviceId }];
    const at = now();
    const proofs = await Promise.all(scopes.map(scope => rosters.readStoredProof({ ...scope, nowMs: at })));
    if (!requireCurrent() || proofs.some(proof => !proof)) return null;
    const inputs = scopes.map((scope, index) => ({ ...scope, proof: proofs[index] }));
    const [left, right] = await Promise.all(inputs.map(scope => rosters.readCurrentDevice({ ...scope, nowMs: at })));
    if (!requireCurrent() || left?.rosterHead !== anchor.localRosterHead || right?.rosterHead !== anchor.peerRosterHead ||
        left.deviceKey !== local.deviceKey) return null;
    const expiresAtMs = Math.min(left.expiresAtMs, right.expiresAtMs);
    function withCurrent(work) {
      const observedAt = now();
      const live = () => requireCurrent() && now() >= observedAt && now() < expiresAtMs;
      if (!live()) return null;
      return rosters.useCurrentDevice({ ...inputs[0], nowMs: observedAt }, currentLocal => {
        if (currentLocal.rosterHead !== left.rosterHead || currentLocal.deviceKey !== left.deviceKey || !live()) return null;
        return rosters.useCurrentDevice({ ...inputs[1], nowMs: observedAt }, currentPeer => {
          if (currentPeer.rosterHead !== right.rosterHead || currentPeer.deviceKey !== right.deviceKey || !live()) return null;
          return work();
        });
      });
    }
    const peerDevice = Object.freeze({ peerProfileId: peerId, deviceId: peerDeviceId, deviceKey: right.deviceKey,
      rosterHead: right.rosterHead, expiresAtMs: right.expiresAtMs });
    return Object.freeze({ expiresAtMs, peerDevice, peerDeviceCount: proofs[1].record.devices.length, withCurrent });
  }

  function authorizeRefresh(input) {
    if (!input.previousAuthority) return null;
    return authorize(input, input.previousAuthority);
  }

  function authorizeRosterDiscovery(input) {
    if (!input.previousAuthority) return null;
    return authorize(input, input.previousAuthority, true);
  }

  function authorizeAlternate(input, discover = false) {
    if (!input.previousAuthority) return null;
    return authorize(input, input.previousAuthority, discover, true);
  }

  function subscribeChanges({ profileId, signal, requireCurrent, wake }) {
    const unsubscribe = checkpoints.subscribeChanges(profileId, () => {
      if (!signal.aborted && requireCurrent()) {
        refreshRevisions.set(profileId, (refreshRevisions.get(profileId) ?? 0) + 1);
        wake();
      }
    });
    return unsubscribe;
  }

  return Object.freeze({ authorize, authorizeRefresh, authorizeRosterDiscovery, authorizeAlternate, resolveTextRoster, withTextRoster, subscribeChanges,
    openCandidateMailbox, openClosureControlMailbox, acquireStandbyIdentity,
    refreshRevision: profileId => refreshRevisions.get(profileId), ...(trackRevocations && { revoke, trackRevocations: true }) });
}

module.exports = { createFriendsNativeConsentProvider };
