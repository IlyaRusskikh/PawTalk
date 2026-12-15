'use strict';

const { openRelayMailbox, readAuthenticatedFriendRequestRoute } = require('./dm-relay-mailbox.cjs');

const requestReceiveScope = 2;
const hexId = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);

// The trusted caller allocates an issue ID before calling this operation.
// Relay issuance does not return a bearer on retry, so keep the same ID
// available for explicit revocation when the outcome of issuance is unknown.
async function changeCurrentFriendsCode({ identity, devices, rosters, admissions, profileId, route,
  codeId, operation, requireCurrent, clock = Date.now, signal, openTLS, finalizeIssue, temporaryLease, diagnose }) {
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
  let stage = 'authority';
  let outcome = 'unavailable';
  let failureCode = 'none';
  function currentTime() {
    if (relaySignal?.aborted || requireCurrent() !== true) return null;
    const time = clock();
    if (!Number.isSafeInteger(time) || time <= 0 || time < lastTime) return null;
    lastTime = time;
    return time;
  }

  async function sendWithAuthority({ deviceId, rosterHead, openTLS, signChallenge, withCurrent }) {
    stage = 'mailbox-open';
    mailbox = await openRelayMailbox({ origin, signal: relaySignal, ...(openTLS && { openTLS }),
      expected: { profileId, deviceId, rosterHead, relayId, generationId, fingerprint, scopes: requestReceiveScope },
      signChallenge, withHandshakeSend: start => withCurrent(() => { start(); }),
    });
    stage = 'mailbox-authenticated';
    const authenticated = readAuthenticatedFriendRequestRoute(mailbox, { profileId, deviceId });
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

    stage = 'code-issue';
    const issued = await mailbox.issueFriendCode(codeId, send);
    stage = 'code-finalize';
    return await withCurrent(async (nowMs, authorityExpiry, requireGrant) => {
      if (issued.expiresAtMs <= nowMs) return null;
      const result = { status: 'issued', codeId, friendCode: issued.friendCode, expiresAtMs: issued.expiresAtMs };
      if (!finalizeIssue) return result;
      const validUntilMs = Math.min(issued.expiresAtMs, authorityExpiry);
      const live = () => {
        const observed = currentTime();
        return observed !== null && observed < validUntilMs && requireGrant();
      };
      if (!live()) return null;
      const finalized = await finalizeIssue(result, { validUntilMs, requireCurrent: live });
      return live() ? finalized : null;
    }) ?? { status: 'indeterminate', codeId };
  }

  try {
    if (currentTime() === null) return unavailable;
    if (temporaryLease !== undefined) {
      const { scope, signal: leaseSignal, expiresAtMs, rosterHead } = temporaryLease ?? {};
      if (!scope || scope.profileId !== profileId || !hexId(scope.deviceId) || !hexId(rosterHead) ||
          scope.origin !== origin || scope.relayId !== relayId || scope.generationId !== generationId ||
          scope.fingerprint !== fingerprint || !(leaseSignal instanceof AbortSignal) ||
          typeof temporaryLease.withAuthority !== 'function' || typeof temporaryLease.openTLS !== 'function' ||
          typeof temporaryLease.signChallenge !== 'function') return unavailable;
      relaySignal = signal ? AbortSignal.any([signal, leaseSignal]) : leaseSignal;
      const result = await sendWithAuthority({ deviceId: scope.deviceId, rosterHead, openTLS: temporaryLease.openTLS,
        signChallenge: temporaryLease.signChallenge, withCurrent: effect => temporaryLease.withAuthority(requireGrant => {
          const observed = currentTime();
          return observed !== null && observed < expiresAtMs && requireGrant() ? effect(observed, expiresAtMs, requireGrant) : null;
        }) });
      outcome = result.status;
      return result;
    }
    stage = 'identity';
    const root = await identity.get();
    if (root?.profileId !== profileId || currentTime() === null) return unavailable;
    stage = 'device';
    const local = await devices.get(profileId);
    if (local?.profileId !== profileId || !hexId(local.deviceId) || currentTime() === null) return unavailable;
    stage = 'admission-read';
    const admissionRecord = await admissions.read({ relayId, deviceId: local.deviceId });
    if (!admissionRecord?.result) return unavailable;
    const grant = Object.freeze({ origin, relayId, generationId, fingerprint, grantId: admissionRecord.result.grantId,
      profileId, deviceId: local.deviceId });
    stage = 'admission-acquire';
    const admission = await admissions.acquire({ scope: grant, requireCurrent: () => currentTime() !== null, signal });
    if (!admission) return unavailable;
    if (admission.policySignal) relaySignal = signal ? AbortSignal.any([signal, admission.policySignal]) : admission.policySignal;
    const at = currentTime();
    if (at === null) return unavailable;
    const device = { localProfileId: profileId, pinnedRoot: root.profileKey, deviceId: local.deviceId };
    stage = 'roster-proof';
    const proof = await rosters.readStoredProof({ ...device, nowMs: at });
    if (!proof) return unavailable;
    const deviceProof = { ...device, proof };
    stage = 'roster-device';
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
          return effect(observed, Math.min(current.expiresAtMs, admission.admission.result.expiresAtMs), requireGrant);
        });
      });
    }

    const result = await sendWithAuthority({ deviceId: local.deviceId, rosterHead: signed.rosterHead, openTLS, withCurrent,
      async signChallenge(challenge) {
        const signature = await devices.signRelayChallenge({ ...challenge, clock, withCurrent });
        if (!signature) throw new Error('Friends code authority changed before challenge');
        return signature;
      },
    });
    outcome = result.status;
    return result;
  } catch (error) {
    failureCode = typeof error?.code === 'string' ? error.code : error?.name ?? 'error';
    if (handedOff) outcome = 'indeterminate';
    return handedOff ? { status: 'indeterminate', codeId } : unavailable;
  } finally {
    if (outcome === 'unavailable' && typeof diagnose === 'function') {
      try { diagnose(stage, failureCode); } catch { /* QA observation cannot affect the operation. */ }
    }
    mailbox?.close();
  }
}

module.exports = { changeCurrentFriendsCode };
