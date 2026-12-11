'use strict';

const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { readFriendsRelaySelectionFromTransaction } = require('./friends-relay-selections.cjs');
const { listFriendsDirectRoutesFromTransaction, readFriendsDirectRouteFromTransaction } = require('./friends-consent-revocations.cjs');
const { listPendingFriendsTextFromTransaction } = require('./friends-pending-text.cjs');
const { countPendingOutgoingDMTextFromTransaction } = require('./dm-outgoing-text.cjs');
const { readProposedRelayRoute } = require('./dm-relay-route-proposal.cjs');

const routeFields = ['origin', 'relayId', 'generationId', 'tlsFingerprint'];
const maxProbeTimeoutMs = 4000;
const isId = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const sameRoute = (left, right) => left === right || (left && right && routeFields.every(field => left[field] === right[field]));

class DiagnosticScopeLost extends Error {}

// Conversation openings read this one scoped local fact. The manual
// diagnostics action remains the only probe of Relay reachability.
async function isFriendsRelaySelectionMissing(tx, { device, profileId, peerId, requireCurrent }) {
  if (device?.profileId !== profileId || !isId(device.deviceId) || !requireCurrent()) return false;
  const selected = await readFriendsRelaySelectionFromTransaction(tx, {
    localProfileId: profileId, localDeviceId: device.deviceId, peerProfileId: peerId,
  });
  return requireCurrent() && selected.route === null;
}

function createFriendsRelayDiagnostics({ devices, consent, listStandbyTarget, clock = Date.now,
  elapsedTime = () => performance.now(), probeTimeoutMs = maxProbeTimeoutMs }) {
  if (!Number.isSafeInteger(probeTimeoutMs) || probeTimeoutMs < 1 || probeTimeoutMs > maxProbeTimeoutMs) {
    throw new TypeError('Invalid Relay diagnostic timeout');
  }
  return async ({ storage, profileId, peerId, friendSinceMs, pairRevision, expectedRoute, signal, requireCurrent,
    readAmbiguousIntent, onAuthenticatedPrimary }) => {
    const live = () => !signal.aborted && requireCurrent() === true;
    if (!live() || (expectedRoute && typeof consent?.authorize !== 'function')) return null;
    const device = await devices.get(profileId);
    if (device?.profileId !== profileId || !isId(device.deviceId) || !live()) return null;
    const localDeviceId = device.deviceId;
    const pairStore = new FriendsPairStore({ storage, localProfileId: profileId });
    const selectionScope = { localProfileId: profileId, localDeviceId, peerProfileId: peerId };
    const readSelection = tx => readFriendsRelaySelectionFromTransaction(tx, selectionScope);
    const readPair = async tx => {
      const current = (await pairStore.readPairFromTransaction(tx, profileId, peerId))?.pair;
      return live() && !current?.blocked && current?.friendSinceMs === friendSinceMs && current.revision === pairRevision &&
        current.changedAtMs <= clock() ? current : null;
    };
    const snapshot = await storage.transaction(async tx => {
      if (!await readPair(tx)) return null;
      const selected = await readSelection(tx);
      if (expectedRoute && !sameRoute(expectedRoute, selected.route)) return null;
      const nowMs = clock();
      let pendingTexts = 0, preparedPackets = 0, ambiguousIntent = false;
      if (!expectedRoute) {
        const waiting = await listPendingFriendsTextFromTransaction(tx, { localProfileId: profileId, localDeviceId });
        pendingTexts = waiting.filter(item => item.peerProfileId === peerId && item.friendSinceMs === friendSinceMs &&
          item.pairRevision === pairRevision && item.expiresAtMs > nowMs).length;
        preparedPackets = await countPendingOutgoingDMTextFromTransaction(tx, {
          storage, senderProfileId: profileId, senderDeviceId: localDeviceId, recipientProfileId: peerId, nowMs,
        });
        ambiguousIntent = typeof readAmbiguousIntent === 'function' && await readAmbiguousIntent(tx) === true;
      }
      const records = selected.route ? await listFriendsDirectRoutesFromTransaction(tx, { localProfileId: profileId, nowMs }) : [];
      const candidates = records.filter(item => item.active && item.localDeviceId === localDeviceId && item.peerProfileId === peerId &&
        sameRoute(item.route, selected.route) && item.direct.context.selectionRevision === selected.revision &&
        item.direct.context.friendSinceMs === friendSinceMs && item.direct.context.pairRevision === pairRevision);
      return { selected, pendingTexts, preparedPackets, ambiguousIntent, candidates };
    });
    if (!snapshot || !live()) return null;

    const { selected, pendingTexts, preparedPackets, ambiguousIntent, candidates } = snapshot;
    const view = { status: 'ready', currentRoute: selected.route?.origin ?? null, backupRoute: null,
      availability: selected.route ? 'unverified' : 'not-configured', roundTripMs: null, pendingTexts, preparedPackets };
    let probedPeerDeviceId = null;
    let completeAudience = false;
    const readiness = (result, standbyDeviceId) => ({ ...result, newTextReadiness: {
      primary: completeAudience && result.availability === 'reachable' && !result.issue
        ? 'verified' : 'unverified',
      standby: result.backupRoute ? 'locally-authorized' : 'unconfirmed',
      pairMatch: result.backupRoute && completeAudience
        ? probedPeerDeviceId === standbyDeviceId ? 'same-device' : 'different-device' : 'unconfirmed',
      existing: ambiguousIntent ? 'ambiguous' : pendingTexts || preparedPackets ? 'prepared' : 'clear',
    } });
    const selectionCurrent = async tx => {
      if (!await readPair(tx)) return false;
      const latest = await readSelection(tx);
      return live() && selected.revision === latest.revision && sameRoute(selected.route, latest.route);
    };
    const snapshotCurrent = async tx => {
      if (!await selectionCurrent(tx)) return false;
      if (expectedRoute) return true;
      const nowMs = clock();
      const waiting = await listPendingFriendsTextFromTransaction(tx, { localProfileId: profileId, localDeviceId });
      const pending = waiting.filter(item => item.peerProfileId === peerId && item.friendSinceMs === friendSinceMs &&
        item.pairRevision === pairRevision && item.expiresAtMs > nowMs).length;
      const prepared = await countPendingOutgoingDMTextFromTransaction(tx, {
        storage, senderProfileId: profileId, senderDeviceId: localDeviceId, recipientProfileId: peerId, nowMs,
      });
      const ambiguous = typeof readAmbiguousIntent === 'function' && await readAmbiguousIntent(tx) === true;
      return live() && pending === pendingTexts && prepared === preparedPackets && ambiguous === ambiguousIntent;
    };
    async function present(result, verify = snapshotCurrent) {
      if (expectedRoute || typeof listStandbyTarget !== 'function') {
        return await storage.transaction(verify) && live() ? readiness(result) : null;
      }
      if (!live()) return null;
      // The standby provider checks a local, exact text capability. This is
      // neither a network probe nor permission to reuse a primary packet on B.
      let target;
      try {
        target = await listStandbyTarget({ storage, profileId, peerId, friendSinceMs, pairRevision, signal, requireCurrent: live }, verify);
      } catch {
        // A standby read can fail independently of the primary observation.
      }
      if (!live()) return null;
      const standby = readProposedRelayRoute(target?.route);
      if (standby && standby.origin !== selected.route.origin && target.localDeviceId === localDeviceId &&
          isId(target.digest) && isId(target.deviceId) && Number.isSafeInteger(target.expiresAtMs) && clock() < target.expiresAtMs) {
        return readiness({ ...result, backupRoute: standby.origin }, target.deviceId);
      }
      return await storage.transaction(verify) && live() ? readiness(result) : null;
    }
    if (!selected.route) return await storage.transaction(snapshotCurrent) ? readiness(view) : null;
    const record = candidates.length && typeof consent?.withTextRoster === 'function'
      ? await consent.withTextRoster({ storage, profileId, peerId, expectedPairRevision: pairRevision, friendSinceMs, signal, requireCurrent: live },
        ({ authority, deviceIds }) => {
          const chosen = candidates.find(item => deviceIds.includes(item.peerDeviceId) &&
            ['grantId', 'grantRevision', 'localRosterHead', 'peerRosterHead'].every(field => item.direct.authority[field] === authority[field]));
          completeAudience = Boolean(chosen && deviceIds.length === 1 && candidates.length === 1);
          return chosen;
        })
      : candidates[0];
    probedPeerDeviceId = record?.peerDeviceId ?? null;
    if (!record || typeof consent?.authorize !== 'function') {
      return await storage.transaction(selectionCurrent) ? present({ ...view, issue: 'consent-missing' }) : null;
    }

    const probe = new AbortController();
    const probeSignal = AbortSignal.any([signal, probe.signal, AbortSignal.timeout(probeTimeoutMs)]);
    const technicalTimeout = () => live() && probeSignal.aborted && probeSignal.reason?.name === 'TimeoutError';
    const requireProbe = () => live() && !probeSignal.aborted;
    const { context, binding, authority: expectedAuthority } = record.direct;
    const exactRoute = async tx => {
      if (!await snapshotCurrent(tx)) return false;
      const latest = await readFriendsDirectRouteFromTransaction(tx, { localProfileId: profileId, digest: record.digest, nowMs: clock() });
      return live() && latest?.direct.binding === binding && latest.active?.sendRevision === record.active.sendRevision &&
        latest.active.receiveRevision === record.active.receiveRevision;
    };

    let result;
    let sentAt;
    try {
      const authorize = () => consent.authorize({ operation: 'lookup',
        context: { ...context, expiresAtMs: record.active.expiresAtMs },
        binding, expectedAuthority, storage, signal: probeSignal, requireCurrent: requireProbe });
      let authorized = await authorize();
      if (!authorized?.mailbox || authorized.binding !== binding || !authorized.requireCurrent()) {
        result = probeSignal.aborted ? { availability: 'unavailable', issue: 'relay-unavailable' } : { issue: 'consent-missing' };
      } else {
        const lookup = scope => scope.mailbox.lookupDirectConsent({ digest: record.digest }, {
          signal: probeSignal,
          async withSend(start) {
            const handedOff = await scope.withCurrent(() => storage.transaction(async tx => {
              if (!requireProbe() || !scope.requireCurrent() || !await exactRoute(tx) ||
                  !requireProbe() || !scope.requireCurrent()) return false;
              sentAt = elapsedTime();
              start();
              return true;
            }));
            if (handedOff !== true) throw new DiagnosticScopeLost();
          },
        });
        let reply;
        try {
          reply = await lookup(authorized);
        } catch (error) {
          if (error?.code !== 'DM_RELAY_MAILBOX_DENIED' || !requireProbe() ||
              typeof authorized.mailbox.close !== 'function') throw error;
          // A Relay can reject an expired mailbox session while the signed
          // route and direct consent are still valid. Recheck local authority,
          // retire only that session, and perform one fresh signed handshake.
          // This is a read-only lookup; no prepared message is retried.
          if (!await authorized.withCurrent(() => storage.transaction(exactRoute))) throw new DiagnosticScopeLost();
          const previousMailbox = authorized.mailbox;
          previousMailbox.close();
          sentAt = undefined;
          authorized = await authorize();
          if (!authorized?.mailbox || authorized.mailbox === previousMailbox || authorized.binding !== binding ||
              !authorized.requireCurrent()) throw error;
          reply = await lookup(authorized);
        }
        const roundTripMs = Math.round(elapsedTime() - sentAt);
        if (!Number.isSafeInteger(roundTripMs) || roundTripMs < 0 || !requireProbe() || !authorized.requireCurrent()) return null;
        const active = reply.active && reply.sendRevision === record.active.sendRevision &&
          reply.receiveRevision === record.active.receiveRevision;
        result = { availability: 'reachable', roundTripMs, ...(!active && { issue: 'route-inactive' }) };
        if (!await authorized.withCurrent(() => storage.transaction(exactRoute))) return null;
        const shown = await present({ ...view, ...result }, exactRoute);
        if (completeAudience && shown?.availability === 'reachable' && !shown.issue && typeof onAuthenticatedPrimary === 'function') {
          onAuthenticatedPrimary({ route: selected.route, localDeviceId, peerDeviceId: record.peerDeviceId,
            binding, authority: expectedAuthority, recordDigest: record.digest });
        }
        return shown;
      }
    } catch (error) {
      if (error instanceof DiagnosticScopeLost || !live()) return null;
      result = { availability: 'unavailable',
        issue: error?.code === 'DM_RELAY_MAILBOX_DENIED' ? 'relay-denied' : 'relay-unavailable',
        ...(sentAt !== undefined && error?.operationTimedOut === true && technicalTimeout() &&
          { technicalTimeout: true }) };
    } finally {
      probe.abort();
    }
    if (!live()) return null;
    const currentAuthority = await consent.authorize({ operation: 'lookup',
      context: { ...context, expiresAtMs: record.active.expiresAtMs }, binding, expectedAuthority,
      storage, signal, localOnly: true, requireCurrent: live });
    if (currentAuthority?.binding !== binding || !currentAuthority.requireCurrent()) return null;
    return await currentAuthority.withCurrent(() => storage.transaction(exactRoute)) ? present({ ...view, ...result }, exactRoute) : null;
  };
}

module.exports = { createFriendsRelayDiagnostics, isFriendsRelaySelectionMissing };
