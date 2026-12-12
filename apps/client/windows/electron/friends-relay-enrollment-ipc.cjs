'use strict';

const { randomBytes } = require('node:crypto');
const { FriendsRelaySelections } = require('./friends-relay-selections.cjs');
const { FriendsRelayAdmissions } = require('./friends-relay-admissions.cjs');
const { createLocalRelayEnrollmentAdmissions } = require('./friends-local-relay-admissions.cjs');
const { sameExplicitLANCommunity } = require('./friends-local-relay-policy.cjs');
const { probeTemporaryRoomEnrollment, readTemporaryRoomEnrollmentProof } = require('./friends-relay-capabilities.cjs');
const { createTemporaryRelayDial } = require('./friends-local-relay-transport.cjs');
const { captureFriendsRelayPolicy, friendsRelayDeniedFromTransaction } = require('./friends-relay-policy.cjs');
const { enrollCurrentFriendsDevice } = require('./friends-native-enrollment.cjs');
const { publishCurrentFriendsRoster } = require('./friends-native-roster-publication.cjs');
const { refreshCurrentFriendsOwnRoster } = require('./friends-native-own-roster-read.cjs');

const unavailable = () => ({ status: 'unavailable' });
const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);

function sameSnapshot(left, right) {
  return right && left.profileId === right.profileId && left.deviceId === right.deviceId && left.isWriter === right.isWriter &&
    left.selection.revision === right.selection.revision && left.rosterHead === right.rosterHead &&
    left.serverId === right.serverId && left.cutoverDigest === right.cutoverDigest && left.anchorDigest === right.anchorDigest &&
    ['origin', 'relayId', 'generationId', 'tlsFingerprint'].every(field => left.selection.route[field] === right.selection.route[field]);
}

function registerFriendsRelayEnrollmentIPC({ ipcMain, authorized, captureForeground, captureDocument, withSelectionAccess,
  identity, devices, rosters, membership, confirmEnrollment, confirmTemporaryEnrollment, onChanged, clock = Date.now,
  enroll = enrollCurrentFriendsDevice, publish = publishCurrentFriendsRoster, readOwnRoster = refreshCurrentFriendsOwnRoster,
  probeTemporaryRoom = probeTemporaryRoomEnrollment, openTemporaryRelayTLS, enableTemporaryFirstContact }) {
  let pending;
  let revision = 0;
  let applying = false;

  async function inspect(scope, peerProfileId) {
    const { storage, profileId, localDeviceId: deviceId, requireCurrent } = scope;
    if (profileId === peerProfileId || !requireCurrent()) return null;
    const selections = new FriendsRelaySelections({ storage, localProfileId: profileId });
    const selection = await selections.read({ localDeviceId: deviceId, peerProfileId });
    if (!selection.route || !requireCurrent()) return null;
    const routeLease = await selections.acquire({ localDeviceId: deviceId, peerProfileId, route: selection.route, requireCurrent });
    if (!routeLease || routeLease.selection.revision !== selection.revision) return null;
    const community = await membership.findFriendsRelayCommunity(selection.route);
    const root = await identity.get();
    if (!community || root?.profileId !== profileId || !requireCurrent()) return null;
    const proofScope = { localProfileId: profileId, pinnedRoot: root.profileKey, deviceId };
    const nowMs = clock();
    const proof = await rosters.readStoredProof({ ...proofScope, nowMs });
    if (!proof || !requireCurrent()) return null;
    const current = await rosters.readCurrentDevice({ ...proofScope, proof, nowMs });
    if (!current || !routeLease.policyCurrent()) return null;
    return { routeLease, selection, profileId, deviceId, isWriter: proof.approval.writerDevice === deviceId,
      serverId: community.serverId, rosterHead: current.rosterHead,
      cutoverDigest: community.trust.cutoverDigest, anchorDigest: community.trust.anchorDigest };
  }

  ipcMain.handle('friends-relay-enrollment-preview', async (event, peerProfileId, ...extra) => {
    authorized(event);
    if (applying || extra.length || !isId(peerProfileId)) return unavailable();
    pending = undefined;
    const turn = ++revision;
    try {
      const foreground = captureForeground();
      const document = captureDocument(event);
      const snapshot = await withSelectionAccess(scope => inspect(scope, peerProfileId));
      foreground();
      document();
      authorized(event);
      if (applying || turn !== revision || !snapshot) return unavailable();
      const token = randomBytes(16).toString('hex');
      const { routeLease, ...details } = snapshot;
      pending = { token, peerProfileId, snapshot: details, foreground, document, policySignal: routeLease.policySignal };
      return { status: 'ready', token, route: snapshot.selection.route };
    } catch {
      authorized(event);
      return unavailable();
    }
  });

  ipcMain.handle('friends-relay-enrollment-apply', async (event, token, ...extra) => {
    authorized(event);
    if (applying || extra.length || typeof token !== 'string' || !pending || pending.temporary || pending.token !== token) return unavailable();
    const { peerProfileId, snapshot, foreground, document, policySignal } = pending;
    pending = undefined;
    applying = true;
    try {
      foreground();
      document();
      const confirmDocument = captureDocument(event);
      const { profileId, serverId, rosterHead, selection: { route } } = snapshot;
      const rechecked = await withSelectionAccess(scope => inspect(scope, peerProfileId));
      foreground();
      confirmDocument();
      if (policySignal.aborted || !sameSnapshot(snapshot, rechecked)) return unavailable();
      const approved = await confirmEnrollment({ profileId, serverId, route });
      authorized(event);
      document();
      confirmDocument();
      if (approved !== true) return { status: 'cancelled' };
      const result = await withSelectionAccess(async scope => {
        const current = await inspect(scope, peerProfileId);
        if (policySignal.aborted || !sameSnapshot(snapshot, current)) return unavailable();
        const requireCurrent = () => {
          try { document(); confirmDocument(); } catch { return false; }
          return !policySignal.aborted && scope.requireCurrent() && current.routeLease.policyCurrent();
        };
        const withCurrentRoute = work => current.routeLease.withCurrent(snapshot => requireCurrent() ? work(snapshot) : null);
        const withCurrentCommunity = work => membership.withCurrentFriendsRelayCommunity({
          route, serverId, cutoverDigest: snapshot.cutoverDigest, anchorDigest: snapshot.anchorDigest,
        }, () => requireCurrent() ? work() : null);
        const withSend = work => withCurrentRoute(() => withCurrentCommunity(work));
        const { storage } = scope;
        const signal = AbortSignal.any([policySignal, current.routeLease.policySignal, ...(scope.signal ? [scope.signal] : [])]);
        if (!requireCurrent()) return unavailable();
        const connection = await membership.openFriendsRelayCommunity({ route, serverId, requireCurrent, withSend, signal, clock });
        if (!connection || connection.cutoverDigest !== snapshot.cutoverDigest ||
            connection.policyTrust?.anchorDigest !== snapshot.anchorDigest || !requireCurrent()) return unavailable();
        const policy = await membership.readFriendsRelayEnrollmentPolicy({
          connection, route, requireCurrent, withSend, signal, clock,
        });
        if (!policy || !requireCurrent()) return unavailable();
        const admissions = new FriendsRelayAdmissions({ storage, profileId, clock });
        const common = { identity, devices, rosters, admissions, profileId, route, expectedRosterHead: rosterHead,
          requireCurrent, withCurrentRoute, withCurrentCommunity, signal, clock };
        const grant = await enroll({ ...common, ...policy, membership, connection });
        if (!grant) return unavailable();
        try {
          if (!current.isWriter) {
            const roster = await readOwnRoster({ ...common, localDeviceId: current.deviceId,
              confirmation: { grantId: grant.grantId, rosterHead } });
            if (roster?.status !== 'unchanged' || roster.rosterHead !== rosterHead || !requireCurrent()) {
              return { status: 'roster-pending' };
            }
            return { status: grant.reused ? 'already-admitted' : 'admitted' };
          }
          const publication = await publish(common);
          if (publication?.rosterHead !== rosterHead ||
              !['accepted', 'unchanged'].includes(publication.decision)) return { status: 'roster-pending' };
          return { status: grant.reused && publication.decision === 'unchanged' ? 'already-admitted' : 'admitted' };
        } catch {
          return { status: 'roster-pending' };
        }
      }).catch(unavailable);
      authorized(event);
      document();
      confirmDocument();
      const outcome = result ?? unavailable();
      try { onChanged?.(outcome.status); } catch { /* A failed notice cannot change the outcome. */ }
      return outcome;
    } catch {
      authorized(event);
      return unavailable();
    } finally {
      applying = false;
    }
  });

  if (typeof confirmTemporaryEnrollment !== 'function') return;

  async function inspectLocal(scope, serverId) {
    const { profileId, localDeviceId: deviceId, requireCurrent } = scope;
    if (!requireCurrent()) return null;
    const community = await membership.findJoinedFriendsLocalRelayCommunity(serverId);
    const root = await identity.get();
    if (!community || root?.profileId !== profileId || !requireCurrent()) return null;
    const proofScope = { localProfileId: profileId, pinnedRoot: root.profileKey, deviceId };
    const nowMs = clock();
    const proof = await rosters.readStoredProof({ ...proofScope, nowMs });
    if (!proof || !requireCurrent()) return null;
    const current = await rosters.readCurrentDevice({ ...proofScope, proof, nowMs });
    return current && requireCurrent() ? { profileId, deviceId, rosterHead: current.rosterHead, community,
      isWriter: proof.approval.writerDevice === deviceId } : null;
  }

  function sameLocalEnrollment(left, right) {
    return right && left.profileId === right.profileId && left.deviceId === right.deviceId && left.isWriter === right.isWriter &&
      left.rosterHead === right.rosterHead && sameExplicitLANCommunity(left.community, right.community);
  }

  ipcMain.handle('friends-relay-local-enrollment-preview', async (event, serverId, ...extra) => {
    authorized(event);
    if (applying || extra.length || typeof serverId !== 'string' || serverId.length !== 32 || !/^[a-f0-9]{32}$/.test(serverId)) return unavailable();
    pending = undefined;
    const turn = ++revision;
    try {
      const foreground = captureForeground();
      const document = captureDocument(event);
      const snapshot = await withSelectionAccess(scope => inspectLocal(scope, serverId));
      foreground();
      document();
      authorized(event);
      if (applying || turn !== revision || !snapshot) return unavailable();
      const token = randomBytes(16).toString('hex');
      pending = { temporary: true, token, snapshot, foreground, document };
      return { status: 'ready', token };
    } catch {
      authorized(event);
      return unavailable();
    }
  });

  ipcMain.handle('friends-relay-local-enrollment-apply', async (event, token, ...extra) => {
    authorized(event);
    if (applying || extra.length || typeof token !== 'string' || !pending?.temporary || pending.token !== token) return unavailable();
    const { snapshot, foreground, document } = pending;
    pending = undefined;
    applying = true;
    try {
      foreground();
      document();
      const confirmDocument = captureDocument(event);
      const { community, profileId, deviceId, rosterHead } = snapshot;
      const { serverId, origin, tlsFingerprint } = community;
      const preflight = await withSelectionAccess(scope => inspectLocal(scope, serverId));
      foreground();
      confirmDocument();
      if (!sameLocalEnrollment(snapshot, preflight)) return unavailable();
      const approved = await confirmTemporaryEnrollment({ profileId, serverId, origin, tlsFingerprint });
      authorized(event);
      document();
      confirmDocument();
      if (approved !== true) return { status: 'cancelled' };
      const postConfirmForeground = captureForeground();
      const result = await withSelectionAccess(async scope => {
        if (!sameLocalEnrollment(snapshot, await inspectLocal(scope, serverId))) return unavailable();
        const routePolicy = captureFriendsRelayPolicy(profileId);
        const signal = AbortSignal.any([AbortSignal.timeout(20000), routePolicy.signal, ...(scope.signal ? [scope.signal] : [])]);
        const requireCurrent = () => {
          try { document(); confirmDocument(); postConfirmForeground(); } catch { return false; }
          return !signal.aborted && routePolicy.current() && scope.requireCurrent() === true;
        };
        const withCurrentCommunity = work => membership.withCurrentFriendsLocalRelayCommunity(community,
          () => requireCurrent() ? work() : null);
        if (!requireCurrent()) return unavailable();
        const temporaryRoom = await probeTemporaryRoom({ origin, tlsFingerprint, requireCurrent, withSend: withCurrentCommunity, signal });
        if (!temporaryRoom || !requireCurrent() || await scope.storage.transaction(tx =>
          friendsRelayDeniedFromTransaction(tx, profileId, temporaryRoom.relayId))) return unavailable();
        const connection = await membership.openFriendsLocalRelayCommunity({ community, temporaryRoom, requireCurrent,
          withSend: withCurrentCommunity, signal, clock });
        if (!connection || connection.cutoverDigest !== community.cutoverDigest ||
            connection.policyTrust?.anchorDigest !== community.anchorDigest || !requireCurrent()) return unavailable();
        const policy = await membership.readFriendsRelayEnrollmentPolicy({ connection, route: temporaryRoom,
          requireCurrent, withSend: withCurrentCommunity, signal, clock });
        if (!policy || !requireCurrent()) return unavailable();
        const admissions = createLocalRelayEnrollmentAdmissions({ storage: scope.storage, profileId, deviceId, community,
          route: temporaryRoom, clock, withCurrentCommunity });
        const common = { identity, devices, rosters, admissions, profileId, route: temporaryRoom,
          expectedRosterHead: rosterHead, withCurrentCommunity, signal, clock };
        const grant = await enroll({ ...common, membership, connection, requireCurrent, ...policy });
        if (!grant || !requireCurrent()) return unavailable();
        const pendingRoster = { status: 'roster-pending' };
        const routeCurrent = () => requireCurrent() && readTemporaryRoomEnrollmentProof(temporaryRoom, origin, tlsFingerprint) === temporaryRoom;
        if (!routeCurrent()) return pendingRoster;
        const openTLS = createTemporaryRelayDial({ route: temporaryRoom, requireCurrent: routeCurrent,
          withCurrent: withCurrentCommunity, openTLS: openTemporaryRelayTLS });
        try {
          const rosterScope = { ...common, requireCurrent: routeCurrent, openTLS };
          const result = snapshot.isWriter ? await publish(rosterScope) : await readOwnRoster({ ...rosterScope,
            localDeviceId: deviceId, confirmation: { grantId: grant.grantId, rosterHead } });
          const decision = snapshot.isWriter ? result?.decision : result?.status;
          if ((decision !== 'unchanged' && !(snapshot.isWriter && decision === 'accepted')) ||
              result.rosterHead !== rosterHead || !routeCurrent()) return pendingRoster;
          if (!sameLocalEnrollment(snapshot, await inspectLocal(scope, serverId))) return unavailable();
          const { relayId, generationId } = temporaryRoom;
          const grantScope = { origin, relayId, generationId, fingerprint: tlsFingerprint, grantId: grant.grantId, profileId, deviceId };
          const lease = await admissions.acquire({ scope: grantScope, requireCurrent: routeCurrent, signal });
          const stillAdmitted = await lease?.withCurrentGrant(grantScope, current => withCurrentCommunity(() => current()));
          if (stillAdmitted !== true) return pendingRoster;
          return { status: grant.reused && decision === 'unchanged' ? 'already-admitted' : 'admitted',
            ...(enableTemporaryFirstContact === true && { canStartFirstContact: true }) };
        } catch {
          return requireCurrent() ? pendingRoster : unavailable();
        }
      });
      authorized(event);
      document();
      confirmDocument();
      postConfirmForeground();
      return result ?? unavailable();
    } catch {
      authorized(event);
      return unavailable();
    } finally {
      applying = false;
    }
  });
}

module.exports = { registerFriendsRelayEnrollmentIPC };
