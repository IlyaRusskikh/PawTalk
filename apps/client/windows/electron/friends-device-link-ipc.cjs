'use strict';

const { decodeFriendsDeviceLinkCard, encodeFriendsDeviceLinkCard, readFriendsDeviceLinkInvitation,
  readFriendsDeviceLinkPair, readFriendsDeviceLinkResult } = require('./friends-device-link-proof.cjs');

const lengths = { issue: 1, respond: 1, approve: 3, adopt: 1, cancel: 0 };
const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const unavailable = Object.freeze({ status: 'unavailable' });
const locked = Object.freeze({ status: 'locked' });

function registerFriendsDeviceLinkIPC({ ipcMain, authorized, captureDocument, captureForeground,
  identity, devices, rosters, lifecycleArchive, confirmPair, onLinked, clock = Date.now }) {
  let busy = false;

  ipcMain.handle('friends-device-link', async (event, action, ...input) => {
    authorized(event);
    if (busy || typeof action !== 'string' || !Object.hasOwn(lengths, action) || input.length !== lengths[action]) return unavailable;
    let document;
    let foreground;
    try {
      document = captureDocument(event);
      foreground = captureForeground();
    } catch { return locked; }
    function current() {
      try { document(); foreground(); return true; } catch { return false; }
    }
    async function confirm(role, pairing) {
      if (!current()) return locked;
      const approved = await confirmPair({ role, profileId: pairing.profileId, fingerprint: pairing.pairingFingerprint });
      authorized(event);
      try { document(); } catch { return locked; }
      if (approved !== true) return { status: 'cancelled' };
      // A native confirmation can blur the renderer. Reacquire the foreground
      // without accepting a replacement document or another pairing.
      try { foreground = captureForeground(); } catch { return locked; }
      return current() ? null : locked;
    }
    function card(kind, value, status, details) {
      if (!current()) return locked;
      const code = value && encodeFriendsDeviceLinkCard(kind, value);
      return code ? { status, code, ...details } : unavailable;
    }

    busy = true;
    try {
      if (action === 'issue') {
        const [profileId] = input;
        if (!isId(profileId)) return unavailable;
        const invitation = await devices.issueDeviceLinkInvitation({ profileId, rosters, requireCurrent: current, clock });
        return card('invitation', invitation, 'invitation', { expiresAtMs: invitation?.expiresAtMs });
      }
      if (action === 'respond') {
        const invite = decodeFriendsDeviceLinkCard('invitation', input[0]);
        if (!readFriendsDeviceLinkInvitation({ invite, nowMs: clock() })) return unavailable;
        const staged = await identity.prepareDeviceLink({ requireCurrent: current });
        if (staged?.status !== 'ready') return current() ? unavailable : locked;
        const response = await identity.signDeviceLinkResponse({ invite, requireCurrent: current, clock });
        if (!current()) return locked;
        const pair = readFriendsDeviceLinkPair({ invite, response: response?.response, nowMs: clock() });
        if (!pair) return unavailable;
        return card('response', pair.response, 'response', { fingerprint: pair.pairingFingerprint,
          expiresAtMs: pair.invitation.expiresAtMs });
      }
      if (action === 'approve') {
        const [profileId, invitationCode, responseCode] = input;
        if (!isId(profileId)) return unavailable;
        const pair = readFriendsDeviceLinkPair({ invite: decodeFriendsDeviceLinkCard('invitation', invitationCode),
          response: decodeFriendsDeviceLinkCard('response', responseCode), nowMs: clock() });
        if (!pair || pair.profileId !== profileId || (await identity.get())?.profileId !== profileId) return unavailable;
        const denial = await confirm('writer', pair);
        if (denial) return denial;
        const result = await devices.confirmDeviceLink({ profileId, invitation: pair.invitation, response: pair.response,
          confirmedFingerprint: pair.pairingFingerprint, rosters, lifecycleArchive, clock,
          requireCurrent: fingerprint => fingerprint === pair.pairingFingerprint && current() });
        return card('result', result, 'approved', { expiresAtMs: pair.invitation.expiresAtMs });
      }
      if (action === 'adopt') {
        const result = decodeFriendsDeviceLinkCard('result', input[0]);
        const pairing = readFriendsDeviceLinkResult({ result, nowMs: clock() });
        if (!pairing) return unavailable;
        const denial = await confirm('joining', pairing);
        if (denial) return denial;
        const linked = await identity.adoptDeviceLink({ result, confirmedFingerprint: pairing.pairingFingerprint, rosters, clock,
          requireCurrent: fingerprint => fingerprint === pairing.pairingFingerprint && current() });
        if (!current()) return locked;
        if (linked?.status !== 'linked' || linked.profileId !== pairing.profileId) return unavailable;
        const verifyTransition = await onLinked?.(event, linked.profileId);
        if (typeof verifyTransition !== 'function') return locked;
        if ((await identity.get())?.profileId !== linked.profileId) return locked;
        try { verifyTransition(); } catch { return locked; }
        return { status: 'linked', profileId: linked.profileId };
      }
      const result = await identity.cancelPreparedDeviceLink({ requireCurrent: current });
      if (!current()) return locked;
      return result?.status === 'cancelled' ? { status: 'cancelled' } : unavailable;
    } catch {
      authorized(event);
      return current() ? unavailable : locked;
    } finally {
      busy = false;
    }
  });
}

module.exports = { registerFriendsDeviceLinkIPC };
