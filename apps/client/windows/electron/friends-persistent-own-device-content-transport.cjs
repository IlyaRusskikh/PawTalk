'use strict';

const { createHash } = require('node:crypto');
const { readPinnedPermanentOwnDevicePairReceipt } = require('./friends-permanent-own-device-pair.cjs');
const { readOwnDeviceRelayChoice, readOwnDeviceRelayChoiceFromTransaction, readOwnDeviceRelayRoster,
  retainOwnDeviceRelayChoice, withOwnDeviceRelayRoster, acquireOwnDeviceRelayAdmission,
  sameOwnDeviceRelayRoute } = require('./friends-own-device-relay-choice.cjs');
const { readCurrentFriendsRelayAdmissionRecordFromTransaction } = require('./friends-relay-admissions.cjs');
const { friendsRelayDeniedFromTransaction } = require('./friends-relay-policy.cjs');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { validRelayPublicationGrant } = require('./dm-relay-session.cjs');

const namespace = 'odm3-transport-approval-v1';
const floor = 2 ** 50;
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const invalid = () => new Error('Invalid protected own-device content transport');
const keyFor = (profileId, deviceId, peerDeviceId, route) => {
  if (![profileId, deviceId, peerDeviceId].every(id) ||
      !route || ![route.relayId, route.generationId].every(id)) throw invalid();
  return createHash('sha256').update(JSON.stringify(['pawtalk-own-content-transport-scope-v1',
    profileId, deviceId, peerDeviceId, route.relayId, route.generationId, route.origin,
    route.tlsFingerprint])).digest('hex');
};

function canonical(input, profileId, deviceId) {
  const { peerDeviceId, rosterHead, approvalDigest, approvalRevision, approvalOperation, permissionRevisions,
    expiresAtMs, grantId, admissionRevision, choiceRevision, revoked } = input ?? {};
  const route = readPrivateContactCardRoutes([input?.route])?.[0];
  if (!id(profileId) || !id(deviceId) || !route || !id(route.generationId) ||
      ![peerDeviceId, rosterHead, approvalDigest, approvalOperation].every(id) || peerDeviceId === deviceId ||
      ![approvalRevision, expiresAtMs, admissionRevision, choiceRevision].every(time) ||
      !Array.isArray(permissionRevisions) || permissionRevisions.length !== 2 ||
      permissionRevisions.some(value => !Number.isSafeInteger(value) || value <= floor) ||
      approvalRevision !== permissionRevisions[0] ||
      !validRelayPublicationGrant(grantId) || typeof revoked !== 'boolean') throw invalid();
  return { version: 1, profileId, deviceId, peerDeviceId, route, rosterHead, approvalDigest,
    approvalRevision, approvalOperation, permissionRevisions: [...permissionRevisions], expiresAtMs, grantId,
    admissionRevision, choiceRevision, revoked };
}

async function load(tx, profileId, deviceId, peerDeviceId, route) {
  const raw = await tx.getState(namespace, keyFor(profileId, deviceId, peerDeviceId, route));
  if (raw === null) return null;
  let encoded;
  try {
    if (!Buffer.isBuffer(raw) || !raw.length || raw.length > 2048) throw invalid();
    const row = canonical(JSON.parse(raw.toString('utf8')), profileId, deviceId);
    if (row.peerDeviceId !== peerDeviceId || !sameOwnDeviceRelayRoute(row.route, route)) throw invalid();
    encoded = Buffer.from(JSON.stringify(row));
    if (!raw.equals(encoded)) throw invalid();
    return row;
  } finally { raw.fill(0); encoded?.fill(0); }
}

async function save(tx, row) {
  const bytes = Buffer.from(JSON.stringify(row));
  try { await tx.putState(namespace, keyFor(row.profileId, row.deviceId, row.peerDeviceId, row.route), bytes); }
  finally { bytes.fill(0); }
}

async function readCurrent(tx, { profileId, deviceId, peerDeviceId, route, rosterHead, nowMs }) {
  const row = await load(tx, profileId, deviceId, peerDeviceId, route);
  if (!row || row.revoked || row.rosterHead !== rosterHead || !time(nowMs) || nowMs >= row.expiresAtMs) return null;
  const choice = await readOwnDeviceRelayChoiceFromTransaction(tx,
    { profileId, localDeviceId: deviceId }, row.peerDeviceId);
  if (choice.revision !== row.choiceRevision || !sameOwnDeviceRelayRoute(choice.route, row.route) ||
      await friendsRelayDeniedFromTransaction(tx, profileId, row.route.relayId)) return null;
  const admission = await readCurrentFriendsRelayAdmissionRecordFromTransaction(tx,
    { profileId, deviceId, route: row.route, nowMs });
  return admission?.revision === row.admissionRevision && admission.result.grantId === row.grantId &&
    admission.result.expiresAtMs >= row.expiresAtMs ? Object.freeze(row) : null;
}

// A pinned Relay lookup is independently performed by each own device. The
// Server must have checked the Host-owned purpose row before returning this
// complete exact-pair view. Commit the view with the current local choice and
// grant, never from renderer JSON or a copied operator response.
async function observePinnedLookup({ storage, profileId, deviceId, peerDeviceId, route, rosterHead,
  grantId, response, nowMs, requireCurrent }) {
  if (!id(profileId) || !id(deviceId) || !id(peerDeviceId) || !id(rosterHead) ||
      !id(response?.approvalDigest) || !id(response?.approvalOperation) || !time(response?.approvalRevision) ||
      !Array.isArray(response.permissionRevisions) || response.permissionRevisions.length !== 2 ||
      response.permissionRevisions.some(value => !Number.isSafeInteger(value) || value <= floor) ||
      response.approvalRevision !== response.permissionRevisions[0] ||
      response.rosterHead !== rosterHead || !time(nowMs) || nowMs >= response.expiresAtMs ||
      typeof requireCurrent !== 'function' || requireCurrent() !== true) return false;
  const pair = [deviceId, peerDeviceId].sort();
  if (response.routeRevision !== response.permissionRevisions[pair[0] === deviceId ? 0 : 1]) return false;
  return storage.transaction(async tx => {
    if (requireCurrent() !== true) return false;
    const choice = await readOwnDeviceRelayChoiceFromTransaction(tx,
      { profileId, localDeviceId: deviceId }, peerDeviceId);
    if (!sameOwnDeviceRelayRoute(choice.route, route) ||
        await friendsRelayDeniedFromTransaction(tx, profileId, route.relayId)) return false;
    const admission = await readCurrentFriendsRelayAdmissionRecordFromTransaction(tx,
      { profileId, deviceId, route, nowMs });
    if (!admission || admission.result.grantId !== grantId ||
        admission.result.expiresAtMs < response.expiresAtMs) return false;
    const previous = await load(tx, profileId, deviceId, peerDeviceId, route);
    const next = canonical({ peerDeviceId, route, rosterHead,
      approvalDigest: response.approvalDigest, approvalRevision: response.approvalRevision,
      approvalOperation: response.approvalOperation,
      permissionRevisions: response.permissionRevisions, expiresAtMs: response.expiresAtMs,
      grantId, admissionRevision: admission.revision, choiceRevision: choice.revision, revoked: false },
    profileId, deviceId);
    if (previous && JSON.stringify(previous) === JSON.stringify(next)) return true;
    if (previous && (previous.approvalRevision >= next.approvalRevision ||
        previous.permissionRevisions.some((value, index) => value >= next.permissionRevisions[index]))) return false;
    if (requireCurrent() !== true) return false;
    await save(tx, next);
    return requireCurrent() === true;
  }, () => requireCurrent() === true);
}

// Only an owner-reviewed, pinned operator response produces this receipt.
// The separate namespace and revision range prevent a content grant from
// replacing or extending shared-unpin authority.
async function applyReviewed({ scope, peerDeviceId, reviewedDigest, receipt, identity, devices, rosters,
  clock = Date.now }) {
  const pinned = readPinnedPermanentOwnDevicePairReceipt(receipt);
  const { profileId, localDeviceId: deviceId, storage, signal, requireCurrent } = scope;
  let observedAt = clock();
  function current() {
    const now = clock();
    if (signal.aborted || requireCurrent() !== true || !time(now) || now < observedAt) return false;
    observedAt = now;
    return true;
  }
  const validPurpose = pinned?.purpose === 'content-transfer-v2' ||
    (receipt.revoked === true && pinned?.purpose === 'content-transfer');
  if (!validPurpose || ![profileId, deviceId, peerDeviceId, reviewedDigest].every(id) ||
      !current() || peerDeviceId === deviceId || pinned.profileId !== profileId ||
      receipt.approvalDigest !== reviewedDigest || !pinned.deviceIds.includes(deviceId) ||
      !pinned.deviceIds.includes(peerDeviceId) ||
      (!receipt.revoked && (observedAt >= receipt.expiresAtMs || observedAt >= pinned.confirmUntilMs))) return false;
  const choice = await readOwnDeviceRelayChoice(scope, peerDeviceId);
  if (!sameOwnDeviceRelayRoute(choice.route, pinned) || !current()) return false;
  const roster = await readOwnDeviceRelayRoster({ identity, devices, rosters, scope, clock });
  const admission = roster && await acquireOwnDeviceRelayAdmission(scope, choice.route, clock);
  if (!admission || !current() || (!receipt.revoked && (roster.rosterHead !== pinned.rosterHead ||
      roster.expiresAtMs < receipt.expiresAtMs || admission.expiresAtMs < receipt.expiresAtMs ||
      admission.grant.grantId !== pinned.grantIds[pinned.deviceIds.indexOf(deviceId)]))) return false;
  const live = () => current() && (receipt.revoked ||
    (observedAt < pinned.confirmUntilMs && observedAt < receipt.expiresAtMs));
  return (await retainOwnDeviceRelayChoice(scope, peerDeviceId, choice, () => admission.lease.withCurrentGrant(admission.grant,
    grantCurrent => withOwnDeviceRelayRoster({ scope, rosters, roster, peerDeviceId, clock }, rosterCurrent => {
      const held = () => live() && grantCurrent() && rosterCurrent();
      return storage.transaction(async tx => {
        if (!held()) return false;
        const previous = await load(tx, profileId, deviceId, peerDeviceId, choice.route);
        const sameRoute = previous && sameOwnDeviceRelayRoute(previous.route, choice.route);
        if (receipt.revoked) {
          if (!sameRoute || previous.peerDeviceId !== peerDeviceId || previous.approvalDigest !== reviewedDigest ||
              (previous.revoked ? previous.approvalRevision !== receipt.revisions[0] ||
                previous.approvalOperation !== receipt.head.operation ||
                previous.permissionRevisions.some((value, index) => value !== receipt.revisions[index]) :
                previous.approvalRevision >= receipt.revisions[0] ||
                previous.permissionRevisions.some((value, index) => value + 1 !== receipt.revisions[index]))) return false;
          if (!previous.revoked) await save(tx, { ...previous,
            approvalRevision: receipt.revisions[0], approvalOperation: receipt.head.operation,
            permissionRevisions: receipt.revisions, revoked: true });
          return held();
        }
        const next = canonical({ peerDeviceId, route: choice.route, rosterHead: roster.rosterHead,
          approvalDigest: reviewedDigest, approvalRevision: receipt.revisions[0],
          approvalOperation: receipt.head.operation,
          permissionRevisions: receipt.revisions, expiresAtMs: receipt.expiresAtMs,
          grantId: admission.grant.grantId, admissionRevision: admission.revision,
          choiceRevision: choice.revision, revoked: false }, profileId, deviceId);
        if (previous && JSON.stringify(previous) === JSON.stringify(next)) return held();
        if ((sameRoute && previous.approvalRevision >= next.approvalRevision) ||
            (previous && !previous.revoked && previous.expiresAtMs > clock() &&
              (!sameRoute || previous.peerDeviceId !== peerDeviceId))) return false;
        if (!held()) return false;
        await save(tx, next);
        return true;
      }, () => { if (!held()) throw invalid(); });
    })))) === true;
}

module.exports = { applyReviewedPersistentOwnDeviceContentTransport: applyReviewed,
  readCurrentPersistentOwnDeviceContentTransportFromTransaction: readCurrent,
  observePinnedPersistentOwnDeviceContentLookup: observePinnedLookup };
