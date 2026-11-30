'use strict';

const { openRelayMailbox, readAuthenticatedFriendRequestRoute } = require('./dm-relay-mailbox.cjs');

const requestReceiveScope = 2;
const hexId = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);

// The trusted caller allocates an issue ID before calling this operation.
// Relay issuance does not return a bearer on retry, so keep the same ID
// available for explicit revocation when the outcome of issuance is unknown.
async function changeCurrentFriendsCode({ identity, devices, rosters, admissions, profileId, route,
  codeId, operation, requireCurrent, clock = Date.now, signal, openTLS, finalizeIssue }) {
  if (!hexId(codeId)) throw new TypeError('Invalid Friends code issue ID');
  if (!['issue', 'revoke'].includes(operation) || typeof requireCurrent !== 'function') {
    throw new TypeError('Invalid Friends code operation');
  }
  const unavailable = { status: 'unavailable', codeId };
  if (!hexId(profileId) || !route) return unavailable;
  const { origin, relayId, generationId, tlsFingerprint: fingerprint } = route;
  if (![relayId, generationId, fingerprint].every(hexId)) return unavailable;

  let mailbox;
  let relaySignal = signal;
  let handedOff = false;
  let lastTime = 0;
  function currentTime() {
    if (relaySignal?.aborted || requireCurrent() !== true) return null;
    const time = clock();
    if (!Number.isSafeInteger(time) || time <= 0 || time < lastTime) return null;
    lastTime = time;
    return time;
  }

  try {
    if (currentTime() === null) return unavailable;
    const root = await identity.get();
    if (root?.profileId !== profileId || currentTime() === null) return unavailable;
    const local = await devices.get(profileId);
    if (local?.profileId !== profileId || !hexId(local.deviceId) || currentTime() === null) return unavailable;
    const admissionRecord = await admissions.read({ relayId, deviceId: local.deviceId });
    if (!admissionRecord?.result) return unavailable;
    const grant = Object.freeze({ origin, relayId, generationId, fingerprint, grantId: admissionRecord.result.grantId,
      profileId, deviceId: local.deviceId });
    const admission = await admissions.acquire({ scope: grant, requireCurrent: () => currentTime() !== null, signal });
    if (!admission) return unavailable;
    if (admission.policySignal) relaySignal = signal ? AbortSignal.any([signal, admission.policySignal]) : admission.policySignal;
    const at = currentTime();
    if (at === null) return unavailable;
    const device = { localProfileId: profileId, pinnedRoot: root.profileKey, deviceId: local.deviceId };
    const proof = await rosters.readStoredProof({ ...device, nowMs: at });
    if (!proof) return unavailable;
    const deviceProof = { ...device, proof };
    const signed = await rosters.readCurrentDevice({ ...deviceProof, nowMs: at });
    const beforeOpen = currentTime();
    if (!signed || signed.deviceKey !== local.deviceKey || beforeOpen === null || beforeOpen >= signed.expiresAtMs) {
      return unavailable;
    }

    function withCurrent(effect) {
      return admission.withCurrentGrant(grant, requireGrant => {
        const nowMs = currentTime();
        if (nowMs === null || !requireGrant()) return null;
        return rosters.useCurrentDevice({ ...deviceProof, nowMs }, current => {
          const observed = currentTime();
          if (observed === null || observed >= current.expiresAtMs || current.rosterHead !== signed.rosterHead ||
              current.deviceKey !== local.deviceKey || !requireGrant()) return null;
          return effect(observed, current.expiresAtMs, requireGrant);
        });
      });
    }

    mailbox = await openRelayMailbox({ origin, signal: relaySignal, ...(openTLS && { openTLS }),
      expected: { profileId, deviceId: local.deviceId, rosterHead: signed.rosterHead,
        relayId, generationId, fingerprint, scopes: requestReceiveScope },
      async signChallenge(challenge) {
        const signature = await devices.signRelayChallenge({ ...challenge, clock, withCurrent });
        if (!signature) throw new Error('Friends code authority changed before challenge');
        return signature;
      },
      withHandshakeSend: start => withCurrent(() => { start(); }),
    });
    const authenticated = readAuthenticatedFriendRequestRoute(mailbox, { profileId, deviceId: local.deviceId });
    if (authenticated?.origin !== origin || authenticated?.relayId !== relayId ||
        authenticated?.generationId !== generationId || authenticated?.tlsFingerprint !== fingerprint) return unavailable;

    const send = { signal: relaySignal, withSend: start => withCurrent(() => {
      if (handedOff) throw new Error('Friends code operation already started');
      start();
      handedOff = true;
    }) };
    if (operation === 'revoke') {
      await mailbox.revokeFriendCode(codeId, send);
      return await withCurrent(() => ({ status: 'revoked', codeId })) ?? { status: 'indeterminate', codeId };
    }

    const issued = await mailbox.issueFriendCode(codeId, send);
    return await withCurrent(async (nowMs, rosterExpiry, requireGrant) => {
      if (issued.expiresAtMs <= nowMs) return null;
      const result = { status: 'issued', codeId, friendCode: issued.friendCode, expiresAtMs: issued.expiresAtMs };
      if (!finalizeIssue) return result;
      const validUntilMs = Math.min(issued.expiresAtMs, rosterExpiry, admission.admission.result.expiresAtMs);
      const live = () => {
        const observed = currentTime();
        return observed !== null && observed < validUntilMs && requireGrant();
      };
      if (!live()) return null;
      const finalized = await finalizeIssue(result, { validUntilMs, requireCurrent: live });
      return live() ? finalized : null;
    }) ?? { status: 'indeterminate', codeId };
  } catch {
    return handedOff ? { status: 'indeterminate', codeId } : unavailable;
  } finally {
    mailbox?.close();
  }
}

module.exports = { changeCurrentFriendsCode };
