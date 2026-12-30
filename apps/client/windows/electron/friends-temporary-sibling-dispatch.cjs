'use strict';

const { listTemporaryConsentsFromTransaction, readCurrentTemporaryConsentFromTransaction } = require('./friends-temporary-consent.cjs');
const { listCurrentTemporarySiblingRoutesFromTransaction, listRetiredTemporarySiblingRoutesFromTransaction,
  listTemporarySiblingRenewalsFromTransaction } =
  require('./friends-temporary-sibling-route-store.cjs');
const { installVerifiedTemporarySiblingRelationship } = require('./friends-relationship-proof.cjs');
const { ensureSiblingLocalLifecycleOrigin } = require('./friends-lifecycle-origin-provider.cjs');

function createTemporarySiblingDispatcher({ identity, devices, rosters, sibling, revokeRetiredRoute, publishReceiverPreKey,
  reconcileReceipt, renewal, clock = Date.now }) {
  return ({ storage, profileId, signal, requireCurrent }) => {
    let after = '';
    let publishedRoom = '';
    let retiredAfter = '';
    let receiptAfter = '';
    let renewalAfter = '';
    const originRetryAfter = new Map();
    const settledReceipts = new Set();
    const live = () => !signal.aborted && requireCurrent() === true;

    async function poll() {
      if (!live()) return false;
      const local = await devices.get(profileId);
      const root = await identity.get();
      if (!live() || local?.profileId !== profileId || root?.profileId !== profileId) return false;
      const current = await storage.transaction(async tx => {
        const nowMs = clock();
        const entries = [];
        const installed = await listCurrentTemporarySiblingRoutesFromTransaction(tx, { storage, localProfileId: profileId,
          localDeviceId: local.deviceId, nowMs });
        const retired = revokeRetiredRoute ? await listRetiredTemporarySiblingRoutesFromTransaction(tx, { storage, localProfileId: profileId,
          localDeviceId: local.deviceId, nowMs }) : [];
        const approved = renewal ? await listTemporarySiblingRenewalsFromTransaction(tx, { storage, localProfileId: profileId,
          localDeviceId: local.deviceId, nowMs }) : [];
        for (const entry of await listTemporaryConsentsFromTransaction(tx, { localProfileId: profileId, nowMs })) {
          if (!live()) return null;
          if (!entry.active || entry.revoked || entry.job.localDeviceId !== local.deviceId) continue;
          const locator = await readCurrentTemporaryConsentFromTransaction(tx, { storage, localProfileId: profileId, entry, nowMs });
          if (locator) entries.push(entry);
        }
        return { entries, installed, retired, approved };
      });
      if (!current || !live()) return false;
      const currentRoutes = new Set(current.installed.map(route => route.digest));
      for (const digest of originRetryAfter.keys()) if (!currentRoutes.has(digest)) originRetryAfter.delete(digest);
      for (const route of current.installed) {
        if (!live()) return false;
        const nowMs = clock();
        if ((originRetryAfter.get(route.digest) ?? 0) > nowMs) continue;
        originRetryAfter.set(route.digest, nowMs + 5000);
        try {
          await ensureSiblingLocalLifecycleOrigin({ storage, identity, devices, rosters,
            profileId, deviceId: local.deviceId, peerId: route.peerProfileId,
            episodeId: route.episodeId, rosterHead: route.rosterHeads.localRosterHead,
            requireCurrent: live, clock });
        } catch {
          if (!live()) return false;
        }
      }
      const retired = [...current.retired].sort((a, b) => a.digest < b.digest ? -1 : 1);
      const nextRevocation = retired.find(route => route.digest > retiredAfter) ?? retired[0];
      if (nextRevocation) {
        retiredAfter = nextRevocation.digest;
        await revokeRetiredRoute({ storage, route: nextRevocation, signal, requireCurrent: live });
      }
      if (current.approved.length && live()) {
        const approved = current.approved.map(({ route }) => route).sort((a, b) => a.digest.localeCompare(b.digest));
        const route = approved.find(item => item.digest > renewalAfter) ?? approved[0];
        renewalAfter = route.digest;
        const recovered = await renewal.resume({ ...route, predecessor: route.digest, storage, signal, requireCurrent: live });
        if (recovered?.status === 'committed') return true;
      }
      if (publishReceiverPreKey) {
        const rooms = [...new Map(current.installed.filter(route => route.siblingRole === 'receiver')
          .map(route => [route.temporaryRoom.generationId, route])).entries()].sort(([a], [b]) => a < b ? -1 : 1);
        const selected = rooms.find(([generationId]) => generationId > publishedRoom) ?? rooms[0];
        if (selected) {
          const [generationId, route] = selected;
          publishedRoom = generationId;
          await publishReceiverPreKey({ storage, profileId, deviceId: local.deviceId, signal, requireCurrent: live,
            temporaryRoom: route.temporaryRoom, rosterHead: route.rosterHeads.localRosterHead });
        }
      }
      let recoveredReceipt = false;
      if (reconcileReceipt && live()) {
        const present = new Set(current.installed.map(route => route.digest));
        for (const digest of settledReceipts) if (!present.has(digest)) settledReceipts.delete(digest);
        const pending = current.installed.filter(route => !settledReceipts.has(route.digest))
          .sort((a, b) => a.digest < b.digest ? -1 : 1);
        const route = pending.find(item => item.digest > receiptAfter) ?? pending[0];
        if (route) {
          receiptAfter = route.digest;
          try {
            const outcome = await reconcileReceipt({ storage, route, signal, requireCurrent: live });
            if (outcome === 'published' || outcome === 'recovered') settledReceipts.add(route.digest);
            recoveredReceipt = outcome === 'recovered';
          } catch {
            if (!live()) return false;
          }
        }
      }
      const targets = new Map();
      for (const { job, binding, rosterHeads } of current.entries) {
        if (!live()) return false;
        const roster = await rosters.readStoredProof({ localProfileId: profileId, pinnedRoot: job.peerRoot, nowMs: clock() });
        const devices = roster?.record?.devices;
        if (!Array.isArray(devices) || devices.length > 10) continue;
        for (const { deviceId } of devices) {
          if (deviceId === job.peerDeviceId || current.entries.some(entry => entry.job.peerProfileId === job.peerProfileId &&
              entry.job.peerDeviceId === deviceId && entry.binding.generationId === binding.generationId) ||
              current.installed.some(route => route.peerProfileId === job.peerProfileId && route.peerDeviceId === deviceId &&
                route.temporaryRoom.generationId === binding.generationId && route.rosterHeads.peerRosterHead === rosterHeads?.peerRosterHead)) continue;
          const key = `${binding.generationId}.${job.peerProfileId}.${deviceId}.${job.peerDeviceId}`;
          targets.set(key, { temporaryRoom: binding, peerProfileId: job.peerProfileId, peerRoot: job.peerRoot,
            anchorPeerDeviceId: job.peerDeviceId, siblingDeviceId: deviceId });
        }
      }
      const sorted = [...targets.keys()].sort();
      const key = sorted.find(key => key > after) ?? sorted[0];
      if (!key || !live()) return recoveredReceipt;
      after = key;
      const candidate = await sibling.request({ ...targets.get(key), storage, localProfileId: profileId, signal, requireCurrent: live });
      if (candidate?.status !== 'active') return recoveredReceipt;
      try {
        const installed = await installVerifiedTemporarySiblingRelationship({ storage, candidate, localRoot: root.profileKey,
          signal, requireCurrent: live, clock, lifecycleOrigin: { identity, devices, rosters } });
        return installed?.status === 'installed' || recoveredReceipt;
      } finally { candidate.release(); }
    }

    return Object.freeze({ poll });
  };
}

module.exports = { createTemporarySiblingDispatcher };
