'use strict';

const { readPinnedPermanentOwnDevicePairReceipt } = require('./friends-permanent-own-device-pair.cjs');
const { friendsRelayDeniedFromTransaction } = require('./friends-relay-policy.cjs');
const { readCurrentFriendsRelayAdmissionRecordFromTransaction } = require('./friends-relay-admissions.cjs');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { validRelayPublicationGrant } = require('./dm-relay-session.cjs');
const { isFriendsDeviceId: id, sameOwnDeviceRelayRoute, readOwnDeviceRelayChoice, readOwnDeviceRelayChoiceFromTransaction,
  readOwnDeviceRelayRoster, retainOwnDeviceRelayChoice, withOwnDeviceRelayRoster, acquireOwnDeviceRelayAdmission } =
  require('./friends-own-device-relay-choice.cjs');

const namespace = 'friends-own-unpin-approval';
const time = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => Object.assign(new Error('Invalid protected own-device shared-unpin approval'), {
  code: 'DM_OWN_UNPIN_APPROVAL_INVALID',
});

function keyFor(profileId, deviceId) {
  if (![profileId, deviceId].every(id)) throw invalid();
  return profileId + '.' + deviceId;
}

function canonical(input, profileId, deviceId) {
  const { peerDeviceId, rosterHead, approvalDigest, approvalRevision, sendRevision, receiveRevision, expiresAtMs,
    grantId, admissionRevision, choiceRevision, revoked } = input ?? {};
  const route = readPrivateContactCardRoutes([input?.route])?.[0];
  if (!route || !id(route.generationId) || ![peerDeviceId, rosterHead, approvalDigest].every(id) || peerDeviceId === deviceId ||
      ![approvalRevision, sendRevision, receiveRevision, expiresAtMs, admissionRevision, choiceRevision].every(time) ||
      !validRelayPublicationGrant(grantId) || typeof revoked !== 'boolean') throw invalid();
  return { version: 1, profileId, deviceId, peerDeviceId, route, rosterHead, approvalDigest, approvalRevision,
    sendRevision, receiveRevision, expiresAtMs, grantId, admissionRevision, choiceRevision, revoked };
}

async function load(tx, profileId, deviceId) {
  const raw = await tx.getState(namespace, keyFor(profileId, deviceId));
  if (raw === null) return null;
  let encoded;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 2048) throw invalid();
    const record = canonical(JSON.parse(raw.toString('utf8')), profileId, deviceId);
    encoded = Buffer.from(JSON.stringify(record));
    if (!raw.equals(encoded)) throw invalid();
    return record;
  } finally {
    if (Buffer.isBuffer(raw)) raw.fill(0);
    encoded?.fill(0);
  }
}

async function save(tx, record) {
  const bytes = Buffer.from(JSON.stringify(record));
  try { await tx.putState(namespace, keyFor(record.profileId, record.deviceId), bytes); }
  finally { bytes.fill(0); }
}

async function readCurrentOwnSharedUnpinGrantFromTransaction(tx, { profileId, deviceId, rosterHead, nowMs }) {
  const record = await load(tx, profileId, deviceId);
  if (!record || record.revoked || record.rosterHead !== rosterHead || !time(nowMs) || nowMs >= record.expiresAtMs) return null;
  const { route } = record;
  const choice = await readOwnDeviceRelayChoiceFromTransaction(tx, { profileId, localDeviceId: deviceId }, record.peerDeviceId);
  if (choice.revision !== record.choiceRevision || !sameOwnDeviceRelayRoute(choice.route, route) ||
      await friendsRelayDeniedFromTransaction(tx, profileId, route.relayId)) return null;
  const admission = await readCurrentFriendsRelayAdmissionRecordFromTransaction(tx, { profileId, deviceId, route, nowMs });
  if (admission?.revision !== record.admissionRevision || admission.result.grantId !== record.grantId ||
      admission.result.expiresAtMs < record.expiresAtMs) return null;
  return Object.freeze(record);
}

function ownSharedUnpinJobApproval(grant) {
  return Object.freeze({ category: 'shared-unpin', profileId: grant.profileId, senderDeviceId: grant.deviceId,
    recipientDeviceId: grant.peerDeviceId, relayId: grant.route.relayId, generationId: grant.route.generationId,
    rosterHead: grant.rosterHead, approvalRevision: grant.approvalRevision, sendRevision: grant.sendRevision,
    receiveRevision: grant.receiveRevision, expiresAtMs: grant.expiresAtMs });
}

async function readOwnSharedUnpinSourceApproval(tx, { profileId, senderDeviceId, rosterHead, nowMs }) {
  try {
    const grant = await readCurrentOwnSharedUnpinGrantFromTransaction(tx, { profileId, deviceId: senderDeviceId, rosterHead, nowMs });
    return grant && ownSharedUnpinJobApproval(grant);
  } catch {
    // Approval storage is optional for the ordinary peer unpin. Once a valid
    // approval was read, the joined writer still requires its job to commit.
    return null;
  }
}

// Only the protected owner-reviewed operator workflow can supply the pinned
// receipt. The verified Relay view is checked against this device's durable
// selection, roster and admission at the same authority boundary as the write.
async function applyReviewedOwnSharedUnpinApproval({ scope, peerDeviceId, reviewedDigest, receipt, identity, devices, rosters,
  clock = Date.now }) {
  const pinned = readPinnedPermanentOwnDevicePairReceipt(receipt);
  const { profileId, localDeviceId: deviceId, storage, signal, requireCurrent } = scope;
  const start = clock();
  let observedAt = start;
  function current() {
    const now = clock();
    if (signal.aborted || requireCurrent() !== true || !time(now) || now < observedAt) return false;
    observedAt = now;
    return true;
  }
  if (!pinned || ![profileId, deviceId, peerDeviceId, reviewedDigest].every(id) || !current() || !time(start) ||
      peerDeviceId === deviceId || pinned.profileId !== profileId || reviewedDigest !== receipt.approvalDigest ||
      !pinned.deviceIds.includes(deviceId) || !pinned.deviceIds.includes(peerDeviceId) ||
      (!receipt.revoked && (start >= receipt.expiresAtMs || start >= pinned.confirmUntilMs))) return false;
  const choice = await readOwnDeviceRelayChoice(scope, peerDeviceId);
  if (!sameOwnDeviceRelayRoute(choice.route, pinned) || !current()) return false;
  const roster = await readOwnDeviceRelayRoster({ identity, devices, rosters, scope, clock });
  const admission = roster && await acquireOwnDeviceRelayAdmission(scope, choice.route, clock);
  if (!admission || !current() || (!receipt.revoked && (roster.rosterHead !== pinned.rosterHead ||
      roster.expiresAtMs < receipt.expiresAtMs || admission.expiresAtMs < receipt.expiresAtMs || admission.grant.grantId !== pinned.grantId))) return false;
  const live = () => current() && (receipt.revoked || (observedAt < pinned.confirmUntilMs && observedAt < receipt.expiresAtMs));
  return (await retainOwnDeviceRelayChoice(scope, peerDeviceId, choice, () => admission.lease.withCurrentGrant(admission.grant,
    grantCurrent => withOwnDeviceRelayRoster({ scope, rosters, roster, peerDeviceId, clock }, rosterCurrent => {
      const held = () => live() && grantCurrent() && rosterCurrent();
      return storage.transaction(async tx => {
        if (!held()) return false;
        const previous = await load(tx, profileId, deviceId);
        const sameRoute = previous && sameOwnDeviceRelayRoute(previous.route, choice.route);
        const [sendRevision, receiveRevision] = pinned.deviceIds[0] === deviceId ? receipt.revisions : [...receipt.revisions].reverse();
        if (receipt.revoked) {
          if (!sameRoute || previous.peerDeviceId !== peerDeviceId || previous.approvalDigest !== reviewedDigest ||
              (previous.revoked ? previous.approvalRevision !== receipt.head.revision || previous.sendRevision !== sendRevision ||
                previous.receiveRevision !== receiveRevision : previous.approvalRevision >= receipt.head.revision ||
                previous.sendRevision + 1 !== sendRevision || previous.receiveRevision + 1 !== receiveRevision)) return false;
          if (!previous.revoked) await save(tx, { ...previous, approvalRevision: receipt.head.revision, sendRevision, receiveRevision, revoked: true });
          return held();
        }
        const next = canonical({ peerDeviceId, route: choice.route, rosterHead: roster.rosterHead, approvalDigest: reviewedDigest,
          approvalRevision: receipt.head.revision, sendRevision, receiveRevision, expiresAtMs: receipt.expiresAtMs,
          grantId: admission.grant.grantId, admissionRevision: admission.revision, choiceRevision: choice.revision, revoked: false }, profileId, deviceId);
        if (previous && JSON.stringify(previous) === JSON.stringify(next)) return held();
        if ((sameRoute && previous.approvalRevision >= next.approvalRevision) ||
            (previous && !previous.revoked && previous.expiresAtMs > clock() && (!sameRoute || previous.peerDeviceId !== peerDeviceId))) return false;
        if (!held()) return false;
        await save(tx, next);
        return true;
      }, () => { if (!held()) throw invalid(); });
    })))) === true;
}

module.exports = { applyReviewedOwnSharedUnpinApproval, readCurrentOwnSharedUnpinGrantFromTransaction,
  ownSharedUnpinJobApproval, readOwnSharedUnpinSourceApproval };
