'use strict';

const { readRelayOwnRoster } = require('./dm-relay-own-roster.cjs');
const { readSignedRosterDevice } = require('./dm-roster-reader.cjs');
const { archiveBeforeRosterCommit, confirmRosterArchive } = require('./friends-lifecycle-roster-commit.cjs');

// An expired local proof can anchor continuity. A live terminal proof and
// the same protected device key are required before changing the checkpoint.
async function refreshCurrentFriendsOwnRoster({ identity, devices, rosters, admissions, profileId, localDeviceId,
  route, requireCurrent, withCurrentRoute = work => work(), withCurrentCommunity = work => work(), confirmation,
  lifecycleArchive,
  clock = Date.now, signal, openTLS,
  read = readRelayOwnRoster }) {
  if (typeof requireCurrent !== 'function' || typeof withCurrentRoute !== 'function') {
    throw new TypeError('Current Friends Relay admission is required');
  }
  const live = () => !signal?.aborted && requireCurrent() === true;
  if (!live()) return null;
  const { origin, relayId, generationId, tlsFingerprint: fingerprint } = route;
  const root = await identity.get();
  const local = await devices.get(profileId);
  if (root?.profileId !== profileId || !local || local.deviceId !== localDeviceId || !live()) return null;
  const { result } = await admissions.read({ relayId, deviceId: localDeviceId });
  if (!result || (confirmation && result.grantId !== confirmation.grantId) || !live()) return null;
  const grant = Object.freeze({ origin, relayId, generationId, fingerprint, grantId: result.grantId,
    profileId, deviceId: localDeviceId });
  const admission = await admissions.acquire({ scope: grant, requireCurrent: live, signal });
  if (!admission || !live()) return null;
  const relaySignal = admission.policySignal ? (signal ? AbortSignal.any([signal, admission.policySignal]) : admission.policySignal) : signal;

  const scope = { localProfileId: profileId, pinnedRoot: root.profileKey, deviceId: localDeviceId };
  const startedAt = clock();
  const proof = await rosters.readStoredProof({ ...scope, nowMs: startedAt, allowExpired: true });
  const anchor = readSignedRosterDevice({ ...scope, proof, nowMs: startedAt }, true);
  if (!anchor || anchor.deviceKey !== local.deviceKey || (confirmation && anchor.rosterHead !== confirmation.rosterHead) || !live()) return null;
  const expected = Object.freeze({ ...grant, knownHead: anchor.rosterHead, knownRevision: anchor.revision });
  let reply;
  try {
    reply = await read({ origin, expected, signal: relaySignal, openTLS,
      signRead: input => devices.signOwnRosterRead({ ...input, proof, rosters, requireCurrent: live, clock }),
      withSend: send => withCurrentRoute(() => admission.withCurrentGrant(grant, requireGrant => {
        const nowMs = clock();
        if (!requireGrant() || !Number.isSafeInteger(nowMs) || nowMs < startedAt) return null;
        return rosters.useCurrentDevice({ ...scope, proof, nowMs, allowExpired: true }, current => withCurrentCommunity(() => {
          if (current.rosterHead === anchor.rosterHead && current.deviceKey === local.deviceKey && requireGrant()) send();
        }));
      })),
    });
  } catch (error) {
    if (!live() || relaySignal?.aborted || error?.code?.startsWith('DM_RELAY_MAILBOX_')) return null;
    throw error;
  }
  if (!reply || !live()) return null;

  const observed = await withCurrentRoute(() => admission.withCurrentGrant(grant, async requireGrant => {
    const nowMs = clock();
    if (!requireGrant() || !Number.isSafeInteger(nowMs) || nowMs < startedAt) return null;
    const terminal = readSignedRosterDevice({ ...scope, proof: reply.roster, nowMs });
    if (!terminal || terminal.deviceKey !== local.deviceKey || terminal.revision - anchor.revision !== reply.chain.length ||
        (confirmation && (terminal.rosterHead !== confirmation.rosterHead || reply.chain.length !== 0))) return null;
    if (reply.chain.length === 0) {
      if (terminal.rosterHead !== anchor.rosterHead) return null;
      const unchanged = await rosters.useCurrentDevice({ ...scope, proof: reply.roster, nowMs }, current => withCurrentCommunity(() => {
        const confirmedAt = clock();
        if (!Number.isSafeInteger(confirmedAt) || confirmedAt < nowMs || confirmedAt >= current.expiresAtMs ||
            current.rosterHead !== anchor.rosterHead || !requireGrant()) return null;
        return { status: 'unchanged', rosterHead: current.rosterHead };
      }));
      if (unchanged) await confirmRosterArchive({ lifecycleArchive, profileId,
        rosterHead: unchanged.rosterHead, requireCurrent: () => live() && requireGrant() });
      return unchanged;
    }

    // A transport response must be one contiguous path from the exact anchor.
    // Check this before observing so an unrelated valid fork cannot quarantine it.
    let previousHead = anchor.rosterHead;
    for (const [index, historical] of reply.chain.entries()) {
      const device = readSignedRosterDevice({ ...scope, proof: historical, nowMs }, true);
      if (!device || device.deviceKey !== local.deviceKey || device.revision !== anchor.revision + index ||
          (index === 0 ? device.rosterHead !== previousHead : historical.record.predecessor !== previousHead)) return null;
      previousHead = device.rosterHead;
    }
    if (reply.roster.record.predecessor !== previousHead) return null;
    const result = await rosters.observeChain({ ...scope, proof: reply.roster, chain: reply.chain, nowMs,
      retainedDevice: { deviceId: localDeviceId, deviceKey: local.deviceKey },
      withCommit: persist => archiveBeforeRosterCommit({ lifecycleArchive, profileId,
        proofs: [...reply.chain, reply.roster], nowMs,
        requireCurrent: () => {
        const commitAt = clock();
        return requireGrant() && Number.isSafeInteger(commitAt) && commitAt >= nowMs &&
          commitAt < terminal.expiresAtMs;
      }, persist }),
    });
    if (!requireGrant() || !['accepted', 'unchanged'].includes(result.decision)) return null;
    await confirmRosterArchive({ lifecycleArchive, profileId, rosterHead: terminal.rosterHead,
      requireCurrent: () => live() && requireGrant() });
    return { status: result.decision === 'accepted' ? 'updated' : 'unchanged', rosterHead: terminal.rosterHead };
  }));
  return live() ? observed : null;
}

module.exports = { refreshCurrentFriendsOwnRoster };
