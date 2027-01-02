'use strict';

const { parseCommonCommunityHostBundle, readCommonCommunityHostPin } =
  require('./friends-common-community-host-pin.cjs');
const { readFriendsRelaySelectionFromTransaction } = require('./friends-relay-selections.cjs');
const { readCurrentFriendsRelayAdmissionFromTransaction } = require('./friends-relay-admissions.cjs');
const { readCurrentSharedCommunityFriendship } = require('./friends-common-community-friendship.cjs');
const { readSharedCommunityConsent, stageSharedCommunityConsent } =
  require('./friends-common-community-consent.cjs');
const { prepareLocalSharedCommunityAction, readPreparedLocalSharedCommunityAction,
  readAcceptedLocalSharedCommunityAction } = require('./friends-common-community-local-action.cjs');
const { readOwnSharedCommunityIndex, saveOwnSharedCommunityIndex } =
  require('./friends-common-community-own-index.cjs');
const { recordOwnSharedCommunityConsent } = require('./friends-common-community-record.cjs');
const { proveCurrentSharedCommunity } = require('./friends-common-community-prove.cjs');
const { reconcileSharedCommunityConsent } = require('./friends-common-community-read.cjs');

const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const unavailable = Object.freeze({ status: 'unavailable' });
const sameRoute = (left, right) => Boolean(left && right &&
  ['origin', 'relayId', 'generationId', 'tlsFingerprint'].every(key => left[key] === right[key]));

function registerFriendsCommonCommunityUnavailableIPC({ ipcMain, authorized }) {
  if (typeof ipcMain?.handle !== 'function' || typeof authorized !== 'function') {
    throw new TypeError('Trusted shared Community availability required');
  }
  ipcMain.handle('friends-common-community-availability', event => {
    authorized(event);
    return unavailable;
  });
}

// This IPC is an opt-in native qualification lane. The packaged stock profile
// exposes only the unavailable status until the installed two-client and
// independent review gates pass. No renderer-supplied identity, grant or
// Community membership is treated as authority.
function registerFriendsCommonCommunityStockIPC({ ipcMain, authorized, captureForeground,
  captureDocument, withSelectionAccess, identity, devices, rosters, membership,
  direct, confirm, clock = Date.now }) {
  if (typeof ipcMain?.handle !== 'function' || typeof authorized !== 'function' ||
      typeof captureForeground !== 'function' || typeof captureDocument !== 'function' ||
      typeof withSelectionAccess !== 'function' || typeof identity?.get !== 'function' ||
      typeof devices?.signSharedCommunityConsent !== 'function' ||
      typeof membership?.findFriendsRelayCommunity !== 'function' ||
      typeof membership?.openFriendsRelayCommunity !== 'function' ||
      typeof membership?.signSharedCommunityConsent !== 'function' ||
      typeof direct?.sharedCommunityRoutes?.withRecipients !== 'function' ||
      typeof direct?.sharedCommunityRoutes?.acquire !== 'function' ||
      typeof direct?.stageSharedCommunity !== 'function' ||
      typeof direct?.submitSharedCommunity !== 'function' ||
      typeof confirm !== 'function' || typeof clock !== 'function') {
    throw new TypeError('Trusted shared Community flow required');
  }

  // The renderer only offers disclosure actions when this exact trusted lane
  // was installed. An ordinary packaged Client registers the unavailable handler.
  ipcMain.handle('friends-common-community-availability', (event, ...extra) => {
    authorized(event);
    return extra.length ? unavailable : Object.freeze({ status: 'ready' });
  });

  async function withContext(event, peerId, bundleText, work) {
    authorized(event);
    if (!id(peerId) || typeof bundleText !== 'string') return unavailable;
    try {
      const foreground = captureForeground();
      const document = captureDocument(event);
      const bundle = parseCommonCommunityHostBundle(bundleText);
      const result = await withSelectionAccess(async selection => {
        const { storage, profileId, localDeviceId, signal } = selection;
        if (peerId === profileId || !selection.requireCurrent() || signal?.aborted) return unavailable;
        const root = await identity.get();
        if (root?.profileId !== profileId || root.recoveryRequired || !id(localDeviceId)) return unavailable;
        const route = (await storage.transaction(tx => readFriendsRelaySelectionFromTransaction(tx,
          { localProfileId: profileId, localDeviceId, peerProfileId: peerId })))?.route;
        const hostScope = bundle.scope;
        if (!route || route.relayId !== hostScope.relayId ||
            route.generationId !== hostScope.generationId) return unavailable;
        const community = await membership.findFriendsRelayCommunity(route);
        if (!community || community.serverId !== hostScope.serverId ||
            community.trust.cutoverDigest !== hostScope.cutoverDigest ||
            (community.trust.project && community.trust.project !== hostScope.project)) return unavailable;
        const live = () => {
          try { foreground(); document(); } catch { return false; }
          return selection.requireCurrent() && !signal?.aborted;
        };
        if (!live()) return unavailable;
        const friendship = await storage.transaction(tx => readCurrentSharedCommunityFriendship(tx,
          { storage, localProfileId: profileId, peerProfileId: peerId,
            localRoot: root.profileKey, nowMs: clock() }));
        if (!friendship || !live()) return unavailable;
        const currentEpisode = async (tx, consent) => {
          if (consent.localProfileId !== profileId || consent.peerProfileId !== peerId || !live()) return null;
          const current = await readCurrentSharedCommunityFriendship(tx,
            { storage, localProfileId: profileId, peerProfileId: peerId,
              localRoot: root.profileKey, nowMs: clock() });
          return current?.episodeId === friendship.episodeId &&
            current.pairRevision === friendship.pairRevision &&
            current.peerRoot === friendship.peerRoot ? current.episodeId : null;
        };
        // The roster checkpoint lease and exact route acquisition use the
        // same checkpoint gate. Finish the first observation before acquiring
        // the route, then compare the independently rechecked route binding.
        const cohort = await direct.sharedCommunityRoutes.withRecipients({ storage, profileId, peerId,
          expectedPairRevision: friendship.pairRevision, friendSinceMs: friendship.friendSinceMs,
          signal, requireCurrent: live }, async roster => {
          if (!sameRoute(route, roster.route) || roster.localDeviceId !== localDeviceId ||
              !id(roster.localRosterHead) || !roster.requireCurrent() ||
              !await storage.transaction(tx => roster.verifyTargets(tx))) return unavailable;
          const target = roster.targets[0];
          if (!id(target?.peerDeviceId)) return unavailable;
          return { localRosterHead: roster.localRosterHead, targets: roster.targets,
            target: { peerDeviceId: target.peerDeviceId, routeBinding: target.routeBinding } };
        }) ?? unavailable;
        if (!cohort?.target || !live()) return unavailable;
        const lease = await direct.sharedCommunityRoutes.acquire({ storage, profileId,
          peerId, peerDeviceId: cohort.target.peerDeviceId, route, signal,
          requireCurrent: live });
        if (!lease || lease.context?.localDeviceId !== localDeviceId ||
            lease.context?.peerDeviceId !== cohort.target.peerDeviceId ||
            lease.context?.pairRevision !== friendship.pairRevision ||
            lease.context?.friendSinceMs !== friendship.friendSinceMs ||
            lease.localRosterHead !== cohort.localRosterHead ||
            lease.routeBinding?.digest !== cohort.target.routeBinding.digest ||
            lease.routeBinding?.sendRevision !== cohort.target.routeBinding.sendRevision ||
            lease.routeBinding?.receiveRevision !== cohort.target.routeBinding.receiveRevision ||
            !lease.requireCurrent()) return unavailable;
        const current = () => live() && lease.requireCurrent();
        const withCurrent = callback => lease.withCurrent(() =>
          membership.withCurrentFriendsRelayCommunity({ route,
            serverId: community.serverId, cutoverDigest: community.trust.cutoverDigest,
            anchorDigest: community.trust.anchorDigest }, () => current() ? callback() : null));
        const connection = await membership.openFriendsRelayCommunity({ route,
          serverId: community.serverId, requireCurrent: current, withSend: withCurrent,
          signal, clock });
        if (!connection || connection.serverId !== hostScope.serverId ||
            connection.cutoverDigest !== hostScope.cutoverDigest ||
            !id(connection.profileId) || !id(connection.deviceId) || !current()) return unavailable;
        const consent = { localProfileId: profileId, localRoot: root.profileKey,
          peerProfileId: peerId, peerRoot: friendship.peerRoot,
          serverId: hostScope.serverId, cutoverDigest: hostScope.cutoverDigest,
          communityProfileId: connection.profileId };
        const pin = await storage.transaction(tx => readCommonCommunityHostPin(tx, profileId, hostScope));
        if (pin?.issuerKeyId !== bundle.issuerKeyId || pin.publicKey !== bundle.publicKey || !current()) return unavailable;
        return work({ storage, profileId, peerId, localDeviceId, signal,
          route, hostScope, community, connection, consent, roster: cohort, lease,
          friendship, currentEpisode, withCurrent, current, root, pin });
      });
      authorized(event);
      return result ?? unavailable;
    } catch { authorized(event); return unavailable; }
  }

  ipcMain.handle('friends-common-community-activate', async (event, peerId, bundleText, ...extra) => {
    if (extra.length) return unavailable;
    authorized(event);
    let confirmedBundle;
    try { confirmedBundle = parseCommonCommunityHostBundle(bundleText); }
    catch { return unavailable; }
    if (!id(peerId)) return unavailable;
    // The native confirmation is explicit and precedes any protected write.
    if (!await confirm({ peerId, scope: confirmedBundle.scope, state: 'active' })) return unavailable;
    const recorded = await withContext(event, peerId, bundleText, async context => {
      const { storage, profileId, localDeviceId, peerId: peer, route, hostScope,
        connection, consent, roster, friendship, currentEpisode, withCurrent,
        current, signal } = context;
      const admission = await storage.transaction(tx => readCurrentFriendsRelayAdmissionFromTransaction(tx,
        { profileId, deviceId: localDeviceId, route, nowMs: clock() }));
      if (!admission?.grantId || !current()) return unavailable;
      const previous = await storage.transaction(tx => readSharedCommunityConsent(tx, consent));
      // A local revoke cannot be reversed until its exact Host-ledger outcome
      // has been reconciled. Re-signing a later revision here would turn an
      // ambiguous offline revoke back into a positive local intent.
      if (previous?.state === 'revoked') return unavailable;
      if (previous?.state === 'active' && previous.episodeId === friendship.episodeId) {
        const actionScope = { consent, relayId: route.relayId,
          generationId: route.generationId, friendsDeviceId: localDeviceId, currentEpisode };
        const accepted = await storage.transaction(tx => readAcceptedLocalSharedCommunityAction(tx, actionScope));
        if (accepted?.episodeId === friendship.episodeId) return {
          status: 'recorded', action: accepted.action, consent,
          episodeId: friendship.episodeId, pairRevision: friendship.pairRevision,
          friendSinceMs: friendship.friendSinceMs };
        const pending = await storage.transaction(tx => readPreparedLocalSharedCommunityAction(tx, actionScope));
        if (!pending || pending.episodeId !== friendship.episodeId) return unavailable;
        let retry;
        try { retry = await recordOwnSharedCommunityConsent({ storage, mailbox: context.lease.mailbox,
          consent, action: pending.action, episodeId: friendship.episodeId,
          currentEpisode, withCurrent, requireCurrent: current, signal, clock }); }
        catch {
          retry = await reconcileSharedCommunityConsent({ storage, mailbox: context.lease.mailbox,
            consent, scope: hostScope, localDeviceId, peerProfileId: peer,
            localProfileId: profileId, localRosterHead: roster.localRosterHead,
            pinnedHostKey: Buffer.from(context.pin.publicKey, 'base64url'),
            currentEpisode, withCurrent, requireCurrent: current, signal, clock,
            renewAction: async old => {
              const freshAdmission = await storage.transaction(tx =>
                readCurrentFriendsRelayAdmissionFromTransaction(tx,
                  { profileId, deviceId: localDeviceId, route, nowMs: clock() }));
              if (old.state !== 'active' || freshAdmission?.grantId !== old.grantId || !current())
                throw new Error('Community admission changed');
              const issuedAtMs = clock();
              const base = { ...old, issuedAtMs, expiresAtMs: issuedAtMs + 60_000,
                friendsSignature: '', communitySignature: '' };
              const friendsSignature = await devices.signSharedCommunityConsent({ action: base,
                rosters, requireCurrent: current, clock, signal });
              const communitySignature = friendsSignature && await membership.signSharedCommunityConsent({
                connection, action: base, requireCurrent: current, clock, signal });
              if (!friendsSignature || !communitySignature || !current()) throw new Error('Community signer changed');
              return { ...base, friendsSignature, communitySignature };
            } });
          if (retry.status === 'renewed') {
            const renewedAction = retry.action;
            retry = await recordOwnSharedCommunityConsent({ storage,
              mailbox: context.lease.mailbox, consent, action: renewedAction,
              episodeId: friendship.episodeId, currentEpisode, withCurrent,
              requireCurrent: current, signal, clock });
            if (retry.status === 'recorded') retry = { ...retry, action: renewedAction };
          }
        }
        return ['recorded', 'active'].includes(retry.status) ? { status: 'recorded',
          action: retry.action ?? pending.action, consent,
          episodeId: friendship.episodeId, pairRevision: friendship.pairRevision,
          friendSinceMs: friendship.friendSinceMs } : unavailable;
      }
      const issuedAtMs = clock();
      const base = { version: 1, serverId: hostScope.serverId,
        cutoverDigest: hostScope.cutoverDigest, relayId: route.relayId,
        generationId: route.generationId, ownerFriendsProfileId: profileId,
        peerFriendsProfileId: peer, friendsDeviceId: localDeviceId,
        friendsRosterHead: roster.localRosterHead,
        communityProfileId: connection.profileId, communityDeviceId: connection.deviceId,
        grantId: admission.grantId, purpose: 'shared-community-card-v1',
        state: 'active', revision: (previous?.revision ?? 0) + 1, issuedAtMs,
        expiresAtMs: issuedAtMs + 60_000, friendsSignature: '', communitySignature: '' };
      const friendsSignature = await devices.signSharedCommunityConsent({ action: base,
        rosters, requireCurrent: current, clock, signal });
      const communitySignature = friendsSignature && await membership.signSharedCommunityConsent({
        connection, action: base, requireCurrent: current, clock, signal });
      if (!friendsSignature || !communitySignature || !current()) return unavailable;
      const action = { ...base, friendsSignature, communitySignature };
      await storage.transaction(async tx => {
        const staged = await stageSharedCommunityConsent(tx, consent,
          { state: 'active', episodeId: friendship.episodeId,
            expectedRevision: previous?.revision ?? 0, nowMs: clock(), currentEpisode });
        if (staged?.revision !== action.revision || !current()) throw new Error('Community consent changed');
        await prepareLocalSharedCommunityAction(tx,
          { consent, action, episodeId: friendship.episodeId, currentEpisode });
        await saveOwnSharedCommunityIndex(tx,
          { localProfileId: profileId, localDeviceId, peerProfileId: peer, hostScope },
          { consent, episodeId: friendship.episodeId });
      });
      const saved = await recordOwnSharedCommunityConsent({ storage, mailbox: context.lease.mailbox,
        consent, action, episodeId: friendship.episodeId,
        currentEpisode, withCurrent, requireCurrent: current, signal, clock });
      return saved.status === 'recorded' ? { status: 'recorded', action, consent,
        episodeId: friendship.episodeId, pairRevision: friendship.pairRevision,
        friendSinceMs: friendship.friendSinceMs } : unavailable;
    });
    if (recorded?.status !== 'recorded') return unavailable;
    // Reopen the current complete roster outside the previous roster lease.
    // A changed device set or route leaves the already recorded consent safe
    // but defers the exact E2EE descriptor fanout.
    const fanout = await withSelectionAccess(async selection => {
      if (selection.profileId !== recorded.action.ownerFriendsProfileId) return unavailable;
      const currentEpisode = async (tx, consent) => {
        const snapshot = await readCurrentSharedCommunityFriendship(tx, { storage: selection.storage,
          localProfileId: selection.profileId, peerProfileId: peerId,
          localRoot: consent.localRoot, nowMs: clock() });
        return snapshot?.episodeId ?? null;
      };
      const input = { store: selection.storage, profileId: selection.profileId, peerId,
        action: recorded.action, consent: recorded.consent, episodeId: recorded.episodeId,
        expectedPairRevision: recorded.pairRevision, friendSinceMs: recorded.friendSinceMs,
        currentEpisode, requireCurrent: selection.requireCurrent, signal: selection.signal };
      const staged = await direct.stageSharedCommunity(input);
      if (!['staged', 'already-staged'].includes(staged?.status)) return { status: 'waiting' };
      const sent = await direct.submitSharedCommunity(input);
      return sent?.status === 'submitted' ? { status: 'waiting-peer' } : { status: 'waiting' };
    });
    return fanout ?? { status: 'waiting' };
  });

  ipcMain.handle('friends-common-community-revoke', async (event, peerId, bundleText, ...extra) => {
    if (extra.length) return unavailable;
    authorized(event);
    let confirmedBundle;
    try { confirmedBundle = parseCommonCommunityHostBundle(bundleText); }
    catch { return unavailable; }
    if (!id(peerId) || !await confirm({ peerId, scope: confirmedBundle.scope,
      state: 'revoked' })) return unavailable;
    // Close the local disclosure first, even if Community membership, the
    // friendship route or Host service is already unavailable. The index is
    // only a protected selector for the exact prior consent scope.
    let localClosed;
    try {
      localClosed = await withSelectionAccess(async selection => {
        const root = await identity.get();
        if (root?.profileId !== selection.profileId || root.recoveryRequired ||
            selection.signal?.aborted || !selection.requireCurrent()) return null;
        return selection.storage.transaction(async tx => {
          const indexed = await readOwnSharedCommunityIndex(tx,
            { localProfileId: selection.profileId, localDeviceId: selection.localDeviceId,
              peerProfileId: peerId, hostScope: confirmedBundle.scope });
          if (!indexed || indexed.consent.localRoot !== root.profileKey) return null;
          const previous = await readSharedCommunityConsent(tx, indexed.consent);
          if (!previous || previous.episodeId !== indexed.episodeId) return null;
          if (previous.state === 'active') await stageSharedCommunityConsent(tx, indexed.consent,
            { state: 'revoked', episodeId: indexed.episodeId,
              expectedRevision: previous.revision, nowMs: clock(), currentEpisode: async () => null });
          if (!selection.requireCurrent()) throw new Error('Shared Community close changed');
          return { consent: indexed.consent, episodeId: indexed.episodeId };
        });
      });
    } catch { return unavailable; }
    if (!localClosed) return unavailable;
    const remote = await withContext(event, peerId, bundleText, async context => {
      const { storage, profileId, localDeviceId, peerId: peer, route, hostScope,
        consent, roster, friendship, currentEpisode, withCurrent, current, signal } = context;
      if (JSON.stringify(consent) !== JSON.stringify(localClosed.consent) ||
          friendship.episodeId !== localClosed.episodeId) return unavailable;
      const previous = await storage.transaction(tx => readSharedCommunityConsent(tx, consent));
      if (!previous || previous.episodeId !== friendship.episodeId || previous.state !== 'revoked') return unavailable;
      const actionScope = { consent, relayId: route.relayId,
        generationId: route.generationId, friendsDeviceId: localDeviceId, currentEpisode };
      const pending = await storage.transaction(tx => readPreparedLocalSharedCommunityAction(tx, actionScope));
      if (pending?.action.state === 'revoked') {
        try {
          const retried = await recordOwnSharedCommunityConsent({ storage,
            mailbox: context.lease.mailbox, consent, action: pending.action,
            episodeId: friendship.episodeId, currentEpisode, withCurrent,
            requireCurrent: current, signal, clock });
          return retried.status === 'recorded' ? { status: 'revoked' } : { status: 'local-revoked' };
        } catch {
          const reconciled = await reconcileSharedCommunityConsent({ storage,
            mailbox: context.lease.mailbox, consent, scope: hostScope,
            localDeviceId, peerProfileId: peer, localProfileId: profileId,
            localRosterHead: roster.localRosterHead,
            pinnedHostKey: Buffer.from(context.pin.publicKey, 'base64url'),
            currentEpisode, withCurrent, requireCurrent: current, signal, clock,
            renewAction: async old => {
              if (old.state !== 'revoked' || !current()) throw new Error('Community revoke changed');
              const issuedAtMs = clock();
              const base = { ...old, issuedAtMs, expiresAtMs: issuedAtMs + 60_000,
                friendsSignature: '', communitySignature: '' };
              const friendsSignature = await devices.signSharedCommunityConsent({ action: base,
                rosters, requireCurrent: current, clock, signal });
              if (!friendsSignature || !current()) throw new Error('Community signer changed');
              return { ...base, friendsSignature };
            } });
          if (reconciled.status === 'renewed') {
            const saved = await recordOwnSharedCommunityConsent({ storage,
              mailbox: context.lease.mailbox, consent, action: reconciled.action,
              episodeId: friendship.episodeId, currentEpisode, withCurrent,
              requireCurrent: current, signal, clock });
            return { status: saved.status === 'recorded' ? 'revoked' : 'local-revoked' };
          }
          return { status: reconciled.status === 'revoked' ? 'revoked' : 'local-revoked' };
        }
      }
      // If an earlier attempt closed locally before the device could sign,
      // sign this exact unsubmitted revision once. A persisted, expired
      // action is never replaced because its Relay outcome may be ambiguous.
      if (pending) return { status: 'local-revoked' };
      const issuedAtMs = clock();
      const base = { version: 1, serverId: hostScope.serverId,
        cutoverDigest: hostScope.cutoverDigest, relayId: route.relayId,
        generationId: route.generationId, ownerFriendsProfileId: profileId,
        peerFriendsProfileId: peer, friendsDeviceId: localDeviceId,
        friendsRosterHead: roster.localRosterHead,
        communityProfileId: consent.communityProfileId, communityDeviceId: '',
        grantId: '', purpose: 'shared-community-card-v1',
        state: 'revoked', revision: previous.revision, issuedAtMs,
        expiresAtMs: issuedAtMs + 60_000, friendsSignature: '', communitySignature: '' };
      const friendsSignature = await devices.signSharedCommunityConsent({ action: base,
        rosters, requireCurrent: current, clock, signal });
      if (!friendsSignature || !current()) return unavailable;
      const action = { ...base, friendsSignature };
      await storage.transaction(async tx => {
        const now = await readSharedCommunityConsent(tx, consent);
        if (now?.state !== 'revoked' || now.revision !== action.revision ||
            now.episodeId !== friendship.episodeId || !current()) throw new Error('Community revoke changed');
        await prepareLocalSharedCommunityAction(tx,
          { consent, action, episodeId: friendship.episodeId, currentEpisode });
      });
      try {
        const saved = await recordOwnSharedCommunityConsent({ storage,
          mailbox: context.lease.mailbox, consent, action,
          episodeId: friendship.episodeId, currentEpisode, withCurrent,
          requireCurrent: current, signal, clock });
        return saved.status === 'recorded' ? { status: 'revoked' } : { status: 'local-revoked' };
      } catch { return { status: 'local-revoked' }; }
    });
    return remote?.status === 'revoked' ? remote : { status: 'local-revoked' };
  });

  ipcMain.handle('friends-common-community-card', (event, peerId, bundleText, ...extra) =>
    extra.length ? unavailable : withContext(event, peerId, bundleText, async context => {
      const { storage, profileId, peerId: peer, localDeviceId, hostScope,
        consent, roster, lease, friendship, currentEpisode, withCurrent,
        current, signal, root, connection } = context;
      const policy = await membership.readProtectedPolicyAttestation(connection);
      if (!policy || !current()) return unavailable;
      const target = roster.targets[0];
      return proveCurrentSharedCommunity({ storage, mailbox: lease.mailbox, consent,
        scope: hostScope, localDeviceId, peerDeviceId: target.peerDeviceId,
        localProfileId: profileId, peerProfileId: peer, localRoot: root.profileKey,
        currentEpisode, readPolicyHead: () => ({ revision: policy.revision, digest: policy.digest }),
        withCurrent, requireCurrent: current, signal, clock });
    }));
}

module.exports = { registerFriendsCommonCommunityStockIPC,
  registerFriendsCommonCommunityUnavailableIPC };
