'use strict';

const { readOwnDeviceRelayRoster, readOwnDeviceRelayChoice, retainOwnDeviceRelayChoice } = require('./friends-own-device-relay-choice.cjs');
const { acquireTemporaryOwnDeviceApproval, readTemporaryOwnDeviceSelection } = require('./friends-temporary-own-device-choice.cjs');
const { acquireNativeTemporaryOwnDeviceRelay } = require('./friends-native-temporary-own-device-relay.cjs');
const { listCurrentStagedFriendsRelationships, installVerifiedTemporarySiblingRelationship } = require('./friends-relationship-proof.cjs');

const isId = (value, size) => typeof value === 'string' && value.length === size && !/[^0-9a-f]/.test(value);
const unavailable = Object.freeze({ status: 'unavailable' });
const sameEvidence = (a, b) => JSON.stringify(a) === JSON.stringify(b);

function registerTemporaryFriendsRelationshipIPC({ ipcMain, authorized, captureDocument, captureForeground, withAccess,
  identity, devices, rosters, membership, api, sibling, confirm, onInstalled, clock = Date.now,
  acquireRelay = acquireNativeTemporaryOwnDeviceRelay }) {
  let busy = false;

  function withForeground(document, work) {
    const foreground = captureForeground();
    return withAccess(scope => {
      const requireCurrent = () => {
        try { document(); foreground(); return scope.requireCurrent() === true; }
        catch { return false; }
      };
      return requireCurrent() ? work({ ...scope, requireCurrent }) : null;
    });
  }

  async function withRecipient(scope, serverId, sourceDeviceId, work) {
    const { storage, signal, requireCurrent, profileId, localDeviceId } = scope;
    const root = await identity.get();
    if (root?.profileId !== profileId || !requireCurrent()) return null;
    const pair = { ...scope, deviceId: localDeviceId, peerDeviceId: sourceDeviceId };
    const selected = await readTemporaryOwnDeviceSelection(pair);
    if (selected?.temporaryRoom.serverId !== serverId || selected.choice.status !== 'active') return null;
    const publicChoice = await readOwnDeviceRelayChoice(scope, sourceDeviceId);
    if (!publicChoice || publicChoice.route || !requireCurrent()) return null;
    const { temporaryRoom, choice } = selected;
    const approval = await acquireTemporaryOwnDeviceApproval({ ...pair, temporaryRoom }, { expectedRevision: choice.revision, clock });
    if (!approval) return null;
    let relay;
    try {
      const approved = Object.freeze({ ...approval, withCurrent: task =>
        retainOwnDeviceRelayChoice(scope, sourceDeviceId, publicChoice, () => approval.withCurrent(task)) });
      const live = () => requireCurrent() && approval.requireCurrent();
      relay = await acquireRelay({ identity, devices, rosters, membership, storage, clock, serverId, profileId,
        deviceId: localDeviceId, peerDeviceId: sourceDeviceId, expected: temporaryRoom,
        expectedRosterHead: choice.approval.rosterHead, signal: AbortSignal.any([signal, approval.signal]), requireCurrent: live });
      const capability = live() && await relay?.acquireCapability('recipient', { approval: approved, api, signal });
      return capability && live() ? await work({ storage, capability, localRoot: root.profileKey, signal, requireCurrent: live,
        withOwnSelection: approved.withCurrent, clock }, temporaryRoom) : null;
    } finally {
      approval.release();
      relay?.release();
    }
  }

  ipcMain.handle('friends-temporary-relationship-list', async (event, serverId, ...extra) => {
    authorized(event);
    if (busy || extra.length || !isId(serverId, 32)) return unavailable;
    try {
      const document = captureDocument(event);
      const rows = await withForeground(document, async scope => {
        const roster = await readOwnDeviceRelayRoster({ identity, devices, rosters, scope, clock });
        if (!roster || !scope.requireCurrent()) return null;
        const result = [];
        for (const sourceDeviceId of roster.peers) {
          if (!scope.requireCurrent()) return null;
          const candidates = await withRecipient(scope, serverId, sourceDeviceId, listCurrentStagedFriendsRelationships);
          for (const candidate of candidates ?? []) result.push({ peerId: candidate.peerProfileId, sourceDeviceId });
        }
        return scope.requireCurrent() ? result : null;
      });
      document();
      return Array.isArray(rows) ? { status: 'ready', contacts: rows } : unavailable;
    } catch { return unavailable; }
  });

  ipcMain.handle('friends-temporary-relationship-approve', async (event, serverId, sourceDeviceId, peerId, ...extra) => {
    authorized(event);
    if (busy || extra.length || !isId(serverId, 32) || !isId(sourceDeviceId, 64) || !isId(peerId, 64)) return unavailable;
    busy = true;
    try {
      const document = captureDocument(event);
      const readPeer = async access => (await listCurrentStagedFriendsRelationships(access))?.find(row => row.peerProfileId === peerId);
      const before = await withForeground(document, scope => withRecipient(scope, serverId, sourceDeviceId, readPeer));
      if (!before?.evidence) return unavailable;
      document();
      if (await confirm(peerId) !== true) return { status: 'cancelled' };
      document();
      const result = await withForeground(document, scope => withRecipient(scope, serverId, sourceDeviceId, async (access, temporaryRoom) => {
        const exact = await readPeer(access);
        if (!sameEvidence(exact, before) || !access.requireCurrent()) return unavailable;
        const candidate = await sibling.collect({ ...access, temporaryRoom, peerRoot: exact.peerRoot },
          terms => access.requireCurrent() && terms.peerProfileId === peerId && terms.episodeId === exact.evidence.episodeId);
        if (candidate?.status === 'waiting') return { status: 'waiting' };
        if (candidate?.status !== 'active') return unavailable;
        try {
          return await installVerifiedTemporarySiblingRelationship({ ...access, candidate, ownDevice: access.capability,
            lifecycleOrigin: { identity, devices, rosters } }) ?? unavailable;
        } finally { candidate.release(); }
      }));
      document();
      if (result?.status === 'installed') onInstalled?.();
      return result ?? unavailable;
    } catch { return unavailable; }
    finally { busy = false; }
  });
}

module.exports = { registerTemporaryFriendsRelationshipIPC };
