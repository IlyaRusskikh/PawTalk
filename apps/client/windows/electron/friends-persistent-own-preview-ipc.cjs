'use strict';

const { persistentOwnDeviceContentConsentDigest: digest,
  persistentOwnDeviceContentAuthorizedInTransaction: authorizedConsent } =
  require('./friends-persistent-own-device-content-consent.cjs');
const { listPersistentOwnDeviceContentVotesFromTransaction: listVotes } =
  require('./friends-persistent-own-device-content-votes.cjs');
const { enqueuePersistentOwnTransferJobFromTransaction: enqueue } =
  require('./friends-persistent-own-device-transfer-gate.cjs');
const { captureVerifiedOwnPreviewTransfer } = require('./friends-own-preview-transfer.cjs');
const { readCurrentPersistentOwnDeviceContentTransportFromTransaction: readTransport } =
  require('./friends-persistent-own-device-content-transport.cjs');
const { readCurrentPersistentOwnDeviceContentSnapshot: currentSnapshot,
  matchesCurrentPersistentOwnDeviceContentTerms: exactTerms } =
  require('./friends-persistent-own-device-content-ipc.cjs');

const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const unavailable = Object.freeze({ status: 'unavailable' });
const locked = Object.freeze({ status: 'locked' });

async function activeTerms(scope, snapshot, peerId, approvalDigest, nowMs, category = 'thumbnail') {
  return scope.storage.transaction(async tx => {
    const listed = await listVotes(tx, { profileId: scope.profileId,
      localDeviceId: scope.localDeviceId, deviceKeys: snapshot.deviceKeys,
      requireCurrent: () => scope.requireCurrent(), nowMs });
    const terms = listed.find(value => value.category === category && value.peerId === peerId &&
      exactTerms(value, snapshot, scope, peerId, category) &&
      (approvalDigest === null || digest(value) === approvalDigest));
    return terms && await authorizedConsent(tx, { terms, localDeviceId: scope.localDeviceId,
      requireCurrent: () => scope.requireCurrent(), nowMs }) ? terms : null;
  }, scope.requireCurrent);
}

// The renderer may choose a contact and original message, but not create an
// authority. Exact category, episode, route, roster, transport and two votes
// are read from the protected store on both sides of the native confirmation.
function registerPersistentOwnPreviewTransferIPC({ ipcMain, authorized, captureDocument,
  captureForeground, withSelectionAccess, identity, devices, rosters, confirmTransfer,
  onChanged, enabled = false, clock = Date.now }) {
  let applying = false;
  const snapshot = (scope, peerDeviceId, rosterHead, peerId) => currentSnapshot({
    scope, peerDeviceId, rosterHead, peerId, identity, devices, rosters, clock });

  ipcMain.handle('friends-persistent-own-preview-consent', async (event, profileId, peerDeviceId,
    rosterHead, peerId, ...extra) => {
    authorized(event);
    if (!enabled || extra.length || ![profileId, peerDeviceId, rosterHead, peerId].every(id)) return unavailable;
    try {
      const document = captureDocument(event);
      const foreground = captureForeground();
      const result = await withSelectionAccess(async scope => {
        const held = await snapshot(scope, peerDeviceId, rosterHead, peerId);
        if (!held) return null;
        const terms = await activeTerms(scope, held, peerId, null, clock());
        return terms && scope.requireCurrent() ? { status: 'ready', approvalDigest: digest(terms) } : null;
      });
      authorized(event); document(); foreground();
      return result ?? unavailable;
    } catch { return locked; }
  });

  ipcMain.handle('friends-persistent-own-preview-queue', async (event, profileId, peerDeviceId,
    rosterHead, peerId, approvalDigest, role, messageId = null, ...extra) => {
    authorized(event);
    if (!enabled || applying || extra.length || ![profileId, peerDeviceId, rosterHead, peerId,
      approvalDigest].every(id) || !['sender', 'recipient'].includes(role) ||
      (role === 'sender' ? !id(messageId) : messageId !== null) ||
      typeof confirmTransfer !== 'function') return unavailable;
    applying = true;
    try {
      const document = captureDocument(event);
      const foreground = captureForeground();
      const first = await withSelectionAccess(async scope => {
        const held = await snapshot(scope, peerDeviceId, rosterHead, peerId);
        if (!held) return null;
        const terms = await activeTerms(scope, held, peerId, approvalDigest, clock());
        return terms && scope.requireCurrent() ? { terms, revision: held.choice.revision,
          admissionRevision: held.admission.revision } : null;
      });
      authorized(event); document(); foreground();
      if (!first) return unavailable;
      if (await confirmTransfer({ role, peerId, messageId, peerDeviceId,
        episodeId: first.terms.episodeId, approvalDigest }) !== true) return { status: 'cancelled' };
      authorized(event); document();
      const focused = captureForeground();
      const result = await withSelectionAccess(async lease => {
        const current = () => {
          try { document(); focused(); return lease.requireCurrent(); } catch { return false; }
        };
        const scope = { ...lease, requireCurrent: current };
        const held = await snapshot(scope, peerDeviceId, rosterHead, peerId);
        if (!held || held.choice.revision !== first.revision ||
            held.admission.revision !== first.admissionRevision) return null;
        const terms = await activeTerms(scope, held, peerId, approvalDigest, clock());
        if (!terms || JSON.stringify(terms) !== JSON.stringify(first.terms) || !current()) return null;
        return scope.storage.transaction(async tx => {
          const transport = await readTransport(tx, { profileId, deviceId: scope.localDeviceId,
            peerDeviceId, route: held.choice.route, rosterHead, nowMs: clock() });
          if (transport?.approvalDigest !== terms.transportDigest ||
              transport.permissionRevisions.join('.') !== terms.permissionRevisions.join('.')) return null;
          if (!await authorizedConsent(tx, { terms, localDeviceId: scope.localDeviceId,
            requireCurrent: current, nowMs: clock() })) return null;
          if (role === 'sender' && !await captureVerifiedOwnPreviewTransfer(tx, {
            profileId, peerId, episodeId: terms.episodeId, messageId,
            deviceId: scope.localDeviceId, requireCurrent: current })) return null;
          return enqueue(tx, { storage: scope.storage, terms, localDeviceId: scope.localDeviceId,
            requireCurrent: current, nowMs: clock(), role, peerId,
            expectedEpisodeId: terms.episodeId, messageId: role === 'sender' ? messageId : undefined,
            expiresAtMs: terms.expiresAtMs });
        }, current);
      });
      authorized(event); document(); focused();
      if (!result) return unavailable;
      onChanged?.(peerDeviceId);
      return { status: 'queued' };
    } catch { return locked; }
    finally { applying = false; }
  });
}

module.exports = { registerPersistentOwnPreviewTransferIPC,
  readCurrentPersistentOwnContentTerms: activeTerms };
