'use strict';

const { randomBytes } = require('node:crypto');
const { FriendsRelayAdmissions } = require('./friends-relay-admissions.cjs');
const { captureFriendsRelayPolicy, friendsRelayDeniedFromTransaction } = require('./friends-relay-policy.cjs');
const { rosterPublicationWire } = require('./dm-roster-reader.cjs');
const { decodeRelayInvitation, positiveTime } = require('./relay-admission-invitation-wire.cjs');
const { redeemRelayInvitation } = require('./friends-relay-invitation-transport.cjs');
const { publishCurrentFriendsRoster } = require('./friends-native-roster-publication.cjs');
const { refreshCurrentFriendsOwnRoster } = require('./friends-native-own-roster-read.cjs');

const unavailable = () => ({ status: 'unavailable' });
const previewLifetimeMs = 45_000;

function registerFriendsRelayInvitationIPC({ ipcMain, authorized, captureForeground, captureDocument, withSelectionAccess,
  identity, devices, rosters, confirmInvitation, onChanged, clock = Date.now, redeem = redeemRelayInvitation,
  publish = publishCurrentFriendsRoster, refresh = refreshCurrentFriendsOwnRoster, diagnose }) {
  const note = (stage, error) => {
    const code = typeof error?.code === 'string' && /^DM_RELAY_[A-Z_]{1,48}$/u.test(error.code)
      ? error.code : 'STATE';
    try { diagnose?.(stage, code); } catch { /* Diagnostics cannot affect admission. */ }
  };
  let pending;
  let revision = 0;
  let applying = false;
  let expiryTimer;
  function clear() {
    pending = undefined;
    revision++;
    clearTimeout(expiryTimer);
  }

  async function inspect(scope, carrier, requireCurrent) {
    const { storage, profileId, localDeviceId: deviceId } = scope;
    const started = clock();
    if (carrier.profileId !== profileId || !scope.requireCurrent() || !requireCurrent() ||
        !positiveTime(started) || started >= carrier.expiresAtMs) return null;
    const policy = captureFriendsRelayPolicy(profileId);
    const live = () => {
      const now = clock();
      return positiveTime(now) && now >= started && now < carrier.expiresAtMs &&
        requireCurrent() && scope.requireCurrent() && !scope.signal?.aborted && policy.current();
    };
    if (!live() || await storage.transaction(tx => friendsRelayDeniedFromTransaction(tx, profileId, carrier.relayId))) return null;
    const [root, local] = await Promise.all([identity.get(), devices.get(profileId)]);
    if (root?.profileId !== profileId || local?.profileId !== profileId || local.deviceId !== deviceId || !live()) return null;
    const proofScope = { localProfileId: profileId, pinnedRoot: root.profileKey, deviceId };
    const nowMs = clock();
    const proof = rosterPublicationWire(await rosters.readStoredProof({ ...proofScope, nowMs }));
    const signed = proof && await rosters.readCurrentDevice({ ...proofScope, proof, nowMs });
    if (!signed || signed.deviceKey !== local.deviceKey || signed.expiresAtMs <= clock() || !live()) return null;
    return { profileId, deviceId, proof, proofScope, signed, live, policy };
  }

  function sameOwner(current, reviewed) {
    return current && current.profileId === reviewed.profileId && current.deviceId === reviewed.deviceId &&
      current.signed.rosterHead === reviewed.rosterHead && current.proofScope.pinnedRoot === reviewed.pinnedRoot;
  }

  ipcMain.handle('friends-relay-invitation-preview', async (event, text, ...extra) => {
    authorized(event);
    if (applying || extra.length) return unavailable();
    clear();
    const carrier = decodeRelayInvitation(typeof text === 'string' && text.length <= 1510 ? text.trim() : null);
    if (!carrier) return unavailable();
    const turn = revision;
    try {
      const foreground = captureForeground();
      const document = captureDocument(event);
      const current = await withSelectionAccess(scope => inspect(scope, carrier, () => true));
      foreground();
      document();
      if (applying || turn !== revision || !current?.live()) return unavailable();
      const { origin, relayId, generationId, tlsFingerprint, expiresAtMs } = carrier;
      const route = Object.freeze({ origin, relayId, generationId, tlsFingerprint });
      const token = randomBytes(16).toString('hex');
      const validUntilMs = Math.min(clock() + previewLifetimeMs, expiresAtMs);
      const owner = { profileId: current.profileId, deviceId: current.deviceId, rosterHead: current.signed.rosterHead,
        pinnedRoot: current.proofScope.pinnedRoot };
      pending = { token, carrier, route, owner, foreground, document, validUntilMs, policy: current.policy };
      expiryTimer = setTimeout(clear, Math.max(0, validUntilMs - clock()));
      expiryTimer.unref?.();
      return { status: 'ready', token, route, expiresAtMs };
    } catch {
      authorized(event);
      return unavailable();
    }
  });

  ipcMain.handle('friends-relay-invitation-apply', async (event, token, ...extra) => {
    authorized(event);
    if (applying || extra.length || typeof token !== 'string' || pending?.token !== token) return unavailable();
    const review = pending;
    clear();
    applying = true;
    try {
      review.foreground();
      review.document();
      if (!review.policy.current() || clock() >= review.validUntilMs) {
        note('policy'); return unavailable();
      }
      const approved = await confirmInvitation({ route: review.route, expiresAtMs: review.carrier.expiresAtMs, profileId: review.owner.profileId });
      review.document();
      if (approved !== true) return { status: 'cancelled' };
      const currentDocument = () => {
        try { review.document(); } catch { return false; }
        return review.policy.current();
      };
      const result = await withSelectionAccess(async scope => {
        if (clock() >= review.validUntilMs) { note('expired'); return unavailable(); }
        const current = await inspect(scope, review.carrier, currentDocument);
        if (!sameOwner(current, review.owner) || !current.live()) { note('inspect'); return unavailable(); }
        const { profileId, deviceId, proof, proofScope, signed, live } = current;
        const { storage } = scope;
        const { route, carrier } = review;
        const signal = AbortSignal.any([current.policy.signal, review.policy.signal, ...(scope.signal ? [scope.signal] : [])]);
        const admissions = new FriendsRelayAdmissions({ storage, profileId, clock });
        const previous = await admissions.read({ relayId: route.relayId, deviceId });
        if (!live()) { note('not-live'); return unavailable(); }
        if (previous.result && !previous.retired && previous.result.expiresAtMs > clock()) {
          return previous.result.origin === route.origin && previous.result.generationId === route.generationId &&
            previous.result.fingerprint === route.tlsFingerprint ? { status: 'already-admitted' } : unavailable();
        }
        if (previous.result?.grantId === carrier.inviteId && previous.retired) { note('retired'); return unavailable(); }
        const withSend = work => rosters.useCurrentDevice({ ...proofScope, proof, nowMs: clock() }, device => {
          if (live() && device.rosterHead === signed.rosterHead && device.deviceKey === signed.deviceKey) return work();
        });
        let receipt;
        try {
          receipt = await redeem({ carrier, roster: proof, expected: { deviceId, rosterHead: signed.rosterHead },
            signRequest: request => devices.signRelayInvitation({ ...request, rosters, requireCurrent: live, clock }),
            withSend, signal, requireCurrent: live, clock,
            ...(diagnose && { diagnoseHttp: status => note(`http-${Number.isInteger(status) ? status : 'unknown'}`) }) });
        } catch (error) {
          note('redeem', error);
          throw error;
        }
        if (!receipt || !live() || !await withSend(() => true)) { note('receipt'); return unavailable(); }
        const localGrant = { origin: route.origin, relayId: route.relayId, generationId: route.generationId,
          fingerprint: route.tlsFingerprint, grantId: receipt.grantId, profileId, deviceId, expiresAtMs: receipt.grantExpiresAtMs };
        const saved = await admissions.save({ result: localGrant, expectedRevision: previous.revision, requireCurrent: live, signal });
        if (!['saved', 'unchanged'].includes(saved.status) || !live()) { note('save'); return unavailable(); }
        // The admission is already protected and durable. A separate verified
        // roster operation may still be necessary before opening the mailbox.
        const common = { identity, devices, rosters, admissions, profileId, route, requireCurrent: live, signal, clock };
        try {
          if (proof.approval.writerDevice === deviceId) {
            const result = await publish({ ...common, expectedRosterHead: signed.rosterHead });
            if (result?.rosterHead !== signed.rosterHead || !['accepted', 'unchanged'].includes(result.decision)) return { status: 'roster-pending' };
          } else {
            const result = await refresh({ ...common, localDeviceId: deviceId,
              confirmation: { grantId: receipt.grantId, rosterHead: signed.rosterHead } });
            if (result?.status !== 'unchanged' || result.rosterHead !== signed.rosterHead) return { status: 'roster-pending' };
          }
          return { status: 'admitted' };
        } catch {
          return { status: 'roster-pending' };
        }
      });
      review.document();
      const outcome = result ?? unavailable();
      try { onChanged?.(outcome.status); } catch { /* Notification cannot change a confirmed admission. */ }
      return outcome;
    } catch (error) {
      note('apply', error);
      authorized(event);
      return unavailable();
    } finally {
      applying = false;
    }
  });
  return clear;
}

module.exports = { registerFriendsRelayInvitationIPC };
