'use strict';

const { readCurrentPersistentOwnDeviceContentSnapshot: currentSnapshot } =
  require('./friends-persistent-own-device-content-ipc.cjs');
const { readCurrentPersistentOwnContentTerms: activeTerms } =
  require('./friends-persistent-own-preview-ipc.cjs');
const { readCurrentPersistentOwnDeviceContentTransportFromTransaction: readTransport } =
  require('./friends-persistent-own-device-content-transport.cjs');
const { enqueuePersistentOwnTransferJobFromTransaction: enqueue } =
  require('./friends-persistent-own-device-transfer-gate.cjs');
const { capturePersistentOwnTextReview } = require('./friends-persistent-own-text-review.cjs');
const { persistentOwnDeviceContentConsentDigest: digest } =
  require('./friends-persistent-own-device-content-consent.cjs');

const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const unavailable = Object.freeze({ status: 'unavailable' });
const locked = Object.freeze({ status: 'locked' });

function registerPersistentOwnTextTransferIPC({ ipcMain, authorized, captureDocument,
  captureForeground, withSelectionAccess, identity, devices, rosters, confirmTransfer,
  onChanged, enabled = false, clock = Date.now }) {
  let applying = false;
  const snapshot = (scope, peerDeviceId, rosterHead, peerId) => currentSnapshot({
    scope, peerDeviceId, rosterHead, peerId, identity, devices, rosters, clock });
  const termsFor = (scope, held, peerId, approvalDigest) => activeTerms(scope, held,
    peerId, approvalDigest, clock(), 'text-history');

  ipcMain.handle('friends-persistent-own-text-consent', async (event, profileId, peerDeviceId,
    rosterHead, peerId, ...extra) => {
    authorized(event);
    if (!enabled || extra.length || ![profileId, peerDeviceId, rosterHead, peerId].every(id)) return unavailable;
    try {
      const document = captureDocument(event);
      const foreground = captureForeground();
      const result = await withSelectionAccess(async scope => {
        const held = await snapshot(scope, peerDeviceId, rosterHead, peerId);
        if (!held) return null;
        const terms = await termsFor(scope, held, peerId, null);
        return terms && scope.requireCurrent() ? { status: 'ready', approvalDigest: digest(terms) } : null;
      });
      authorized(event); document(); foreground();
      return result ?? unavailable;
    } catch { return locked; }
  });

  ipcMain.handle('friends-persistent-own-text-queue', async (event, profileId, peerDeviceId,
    rosterHead, peerId, approvalDigest, role, ...extra) => {
    authorized(event);
    if (!enabled || applying || extra.length || ![profileId, peerDeviceId, rosterHead, peerId,
      approvalDigest].every(id) || !['sender', 'recipient'].includes(role) ||
      typeof confirmTransfer !== 'function') return unavailable;
    applying = true;
    try {
      const document = captureDocument(event);
      const foreground = captureForeground();
      const first = await withSelectionAccess(async scope => {
        const held = await snapshot(scope, peerDeviceId, rosterHead, peerId);
        if (!held) return null;
        const terms = await termsFor(scope, held, peerId, approvalDigest);
        if (!terms || !scope.requireCurrent()) return null;
        const reviewed = role === 'sender' ? await capturePersistentOwnTextReview({ storage: scope.storage,
          profileId, peerId, approvalDigest, expiresAtMs: terms.expiresAtMs,
          requireCurrent: scope.requireCurrent, clock }) : null;
        if (role === 'sender' && reviewed?.status !== 'ready') return null;
        return { terms, reviewed, revision: held.choice.revision,
          admissionRevision: held.admission.revision };
      });
      authorized(event); document(); foreground();
      if (!first) return unavailable;
      if (await confirmTransfer({ role, peerId, peerDeviceId, episodeId: first.terms.episodeId,
        rowCount: first.reviewed?.review.rowCount ?? null }) !== true) return { status: 'cancelled' };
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
        const terms = await termsFor(scope, held, peerId, approvalDigest);
        if (!terms || JSON.stringify(terms) !== JSON.stringify(first.terms) || !current()) return null;
        const reviewed = role === 'sender' ? await capturePersistentOwnTextReview({ storage: scope.storage,
          profileId, peerId, approvalDigest, expiresAtMs: terms.expiresAtMs,
          selectedKeys: first.reviewed.selectedKeys, requireCurrent: current, clock }) : null;
        if (role === 'sender' && (reviewed?.status !== 'ready' ||
            reviewed.review.snapshotDigest !== first.reviewed.review.snapshotDigest ||
            reviewed.review.rowCount !== first.reviewed.review.rowCount)) return null;
        return scope.storage.transaction(async tx => {
          const transport = await readTransport(tx, { profileId, deviceId: scope.localDeviceId,
            peerDeviceId, route: held.choice.route, rosterHead, nowMs: clock() });
          if (transport?.approvalDigest !== terms.transportDigest ||
              transport.permissionRevisions.join('.') !== terms.permissionRevisions.join('.')) return null;
          return enqueue(tx, { storage: scope.storage, terms, localDeviceId: scope.localDeviceId,
            requireCurrent: current, nowMs: clock(), role, peerId,
            expectedEpisodeId: terms.episodeId,
            ...(reviewed && { reviewedText: { ...reviewed.review, selectedKeys: reviewed.selectedKeys } }),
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

module.exports = { registerPersistentOwnTextTransferIPC };
