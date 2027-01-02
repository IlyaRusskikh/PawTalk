'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { validRelayPublicationGrant } = require('./dm-relay-session.cjs');
const { relayOperatorView, relayOperatorUsersView, relayOperatorUsersManage, relayOperatorIntentMs,
  hasScope, readRelayOperatorAccess, validHead } = require('./protected-relay-operator.cjs');

const category = 'shared-unpin';
const contentCategory = 'content-transfer';
const contentCategoryV2 = 'content-transfer-v2';
const contentRevisionFloor = 2 ** 50;
const verifiedReceipts = new WeakMap();
const maxConfirmationMs = 10 * 60_000;
const operatorScopes = relayOperatorView | relayOperatorUsersView | relayOperatorUsersManage;
const termFields = ['relayId', 'generationId', 'profileId', 'deviceIds', 'category', 'rosterHead',
  'grantId', 'nonce', 'permissionRevisions', 'expiresAtMs', 'confirmUntilMs'];
const contentV2Fields = termFields.map(field => field === 'grantId' ? 'grantIds' : field);
const hex = (value, size = 64) => typeof value === 'string' && value.length === size && !/[^0-9a-f]/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;
const priorRevision = value => Number.isSafeInteger(value) && value >= 0 && value < Number.MAX_SAFE_INTEGER;
const exact = (input, fields) => input !== null && typeof input === 'object' && !Array.isArray(input) &&
  Reflect.ownKeys(input).length === fields.length && fields.every(field => Object.hasOwn(input, field));

function pair(input, valid) {
  if (!Array.isArray(input) || Reflect.ownKeys(input).length !== 3 || input.length !== 2 ||
      !Object.hasOwn(input, 0) || !Object.hasOwn(input, 1) || !input.every(value => valid(value))) return null;
  return Object.freeze([...input]);
}

function readPair(input) {
  const devices = pair(input, hex);
  return devices && devices[0] < devices[1] ? devices : null;
}

function samePair(first, second) {
  return first[0] === second[0] && first[1] === second[1];
}

function validSignature(signature) {
  if (typeof signature !== 'string' || signature.length !== 86 || /[^A-Za-z0-9_-]/.test(signature)) return false;
  const bytes = Buffer.from(signature, 'base64url');
  return bytes.length === 64 && bytes.toString('base64url') === signature;
}

function readTerms(input) {
  const v2 = input?.category === contentCategoryV2;
  if (!exact(input, v2 ? contentV2Fields : termFields)) return null;
  const { relayId, generationId, profileId, category: purpose, rosterHead, grantId, nonce, expiresAtMs, confirmUntilMs } = input;
  const deviceIds = readPair(input.deviceIds);
  const permissionRevisions = pair(input.permissionRevisions, priorRevision);
  const grantIds = v2 ? pair(input.grantIds, value => hex(value)) : null;
  if (![relayId, generationId, profileId, rosterHead, nonce].every(value => hex(value)) || !deviceIds || !permissionRevisions ||
      ![category, contentCategory, contentCategoryV2].includes(purpose) || (v2 && (!grantIds || grantIds[0] === grantIds[1])) ||
      (purpose === category && permissionRevisions.some(value => value >= contentRevisionFloor - 1)) ||
      (purpose !== category && permissionRevisions.some(value => value < contentRevisionFloor)) ||
      (!v2 && !validRelayPublicationGrant(grantId)) ||
      !time(expiresAtMs) || !time(confirmUntilMs) || confirmUntilMs > expiresAtMs) return null;
  return Object.freeze({ relayId, generationId, profileId, deviceIds, category: purpose, rosterHead,
    ...(v2 ? { grantIds } : { grantId }), nonce,
    permissionRevisions, expiresAtMs, confirmUntilMs });
}

function digestTerms(terms) {
  return createHash('sha256').update(signatureFrame(terms.category === category
    ? 'pawtalk-permanent-own-device-shared-unpin-v1' : terms.category === contentCategoryV2
      ? 'pawtalk-permanent-own-device-content-transfer-v2' : 'pawtalk-permanent-own-device-content-transfer-v1',
    terms.relayId, terms.generationId, terms.profileId, ...terms.deviceIds, terms.category, terms.rosterHead,
    ...(terms.grantIds ?? [terms.grantId]),
    terms.nonce, ...terms.permissionRevisions.map(String), String(terms.expiresAtMs), String(terms.confirmUntilMs))).digest('hex');
}

function permanentOwnDevicePairDigest(input) {
  const terms = readTerms(input);
  return terms ? digestTerms(terms) : null;
}

function preparePermanentOwnDeviceConfirmation(input, { expected, reviewedDigest, nowMs } = {}) {
  const terms = readTerms(input);
  if (!terms || !expected || !time(nowMs) || terms.confirmUntilMs <= nowMs ||
      terms.confirmUntilMs - nowMs > maxConfirmationMs || !time(expected.expiresAtMs) || terms.expiresAtMs > expected.expiresAtMs ||
      !['relayId', 'generationId', 'profileId', 'rosterHead'].every(field => expected[field] === terms[field]) ||
      (terms.grantIds ? terms.grantIds[terms.deviceIds.indexOf(expected.deviceId)] !== expected.grantId
        : expected.grantId !== terms.grantId) ||
      !hex(expected.deviceId) || !hex(expected.peerDeviceId) || expected.deviceId === expected.peerDeviceId ||
      !terms.deviceIds.includes(expected.deviceId) || !terms.deviceIds.includes(expected.peerDeviceId)) return null;
  const revisions = pair(expected.permissionRevisions, priorRevision);
  const digest = digestTerms(terms);
  if (!revisions || !samePair(revisions, terms.permissionRevisions) || reviewedDigest !== digest) return null;
  return Object.freeze({ terms, digest, frame: signatureFrame(terms.category === category
    ? 'pawtalk-permanent-own-device-confirm-v1' : terms.category === contentCategoryV2
      ? 'pawtalk-permanent-own-device-content-confirm-v2' : 'pawtalk-permanent-own-device-content-confirm-v1',
    digest, expected.deviceId) });
}

function preparePermanentOwnDevicePairOperatorAction(access, review, operationId, nowMs) {
  // The trusted Membership client already matched these fields to its pinned
  // session. Select only the wire fields before checking the reviewed snapshot.
  if (!access || !review || !hex(operationId) || !time(nowMs) || !time(review.openedAtMs) || !time(review.validUntilMs) ||
      nowMs < review.openedAtMs || nowMs >= review.validUntilMs || review.validUntilMs - review.openedAtMs > relayOperatorIntentMs) return null;
  const { serverId, cutoverDigest, relayId, generationId, originalProfileId, effectiveProfileId, deviceId, scopes, head, observedAtMs } = access;
  const accessWire = { serverId, cutoverDigest, relayId, generationId, originalProfileId, effectiveProfileId, deviceId, scopes, head, observedAtMs };
  if (!readRelayOperatorAccess(accessWire, { serverId, cutoverDigest, profileId: effectiveProfileId, deviceId }) ||
      !hasScope(accessWire, operatorScopes) || operationId === head.operation || !priorRevision(head.revision)) return null;

  const revoke = review.kind === 'revoke';
  const issueFields = ['kind', 'openedAtMs', 'validUntilMs', 'terms', 'reviewedDigest', 'confirmations'];
  const revokeFields = ['kind', 'openedAtMs', 'validUntilMs', 'profileId', 'deviceIds', 'permissionRevisions', 'approvalDigest', 'expiresAtMs',
    ...(Object.hasOwn(review, 'purpose') ? ['purpose'] : [])];
  if (!exact(review, revoke ? revokeFields : issueFields) || (!revoke && review.kind !== 'issue')) return null;
  const terms = revoke ? null : readTerms(review.terms);
  const content = revoke ? [contentCategory, contentCategoryV2].includes(review.purpose)
    : [contentCategory, contentCategoryV2].includes(terms?.category);
  if (revoke && review.purpose !== undefined && !content) return null;
  if (!revoke && (!terms || terms.relayId !== relayId || terms.generationId !== generationId ||
      terms.confirmUntilMs < review.validUntilMs || terms.confirmUntilMs - nowMs > maxConfirmationMs)) return null;
  const { profileId, expiresAtMs } = terms ?? review;
  const deviceIds = terms?.deviceIds ?? readPair(review.deviceIds);
  const revisions = terms?.permissionRevisions ?? pair(review.permissionRevisions, priorRevision);
  const approvalDigest = revoke ? review.approvalDigest : digestTerms(terms);
  if (!hex(profileId) || !time(expiresAtMs) || !deviceIds || !revisions || !hex(approvalDigest)) return null;
  let signatures;
  if (!revoke) {
    const confirmations = pair(review.confirmations, value => exact(value, ['deviceId', 'digest', 'signature']) &&
      hex(value.deviceId) && value.digest === approvalDigest && validSignature(value.signature));
    if (!confirmations || review.reviewedDigest !== approvalDigest || confirmations[0].deviceId !== deviceIds[0] ||
        confirmations[1].deviceId !== deviceIds[1] || confirmations[0].signature === confirmations[1].signature) return null;
    signatures = confirmations.map(value => value.signature);
  }
  const [firstDeviceId, secondDeviceId] = deviceIds;
  const [firstRevision, secondRevision] = revisions;
  const body = Object.freeze({ serverId, cutoverDigest, relayId, generationId, originalProfileId, effectiveProfileId, deviceId,
    headRevision: head.revision, headOperation: head.operation, headDigest: head.digest, operationId, profileId, firstDeviceId,
    secondDeviceId, firstRevision, secondRevision, validUntilMs: review.validUntilMs,
    ...(revoke ? { approvalDigest } : { category: terms.category, rosterHead: terms.rosterHead,
      ...(terms.grantIds ? { firstGrantId: terms.grantIds[0], secondGrantId: terms.grantIds[1] }
        : { grantId: terms.grantId }),
      nonce: terms.nonce, expiresAtMs, confirmUntilMs: terms.confirmUntilMs, firstConfirmation: signatures[0], secondConfirmation: signatures[1] }) });
  const action = revoke ? 'revoke' : 'issue';
  const frame = signatureFrame('pawtalk-protected-relay-own-device-' + (content ? 'content-' : '') + 'pair-' + action + '-v1',
    serverId, cutoverDigest, relayId, generationId, originalProfileId, effectiveProfileId, deviceId,
    String(head.revision), head.operation, head.digest, operationId, profileId, firstDeviceId, secondDeviceId,
    String(firstRevision), String(secondRevision), approvalDigest, String(review.validUntilMs));
  return Object.freeze({ path: (content ? 'own-device-content-pairs/' : 'own-device-pairs/') + action,
    body, frame, approvalDigest, expiresAtMs, revoke, purpose: revoke ? review.purpose : terms.category });
}

function readPermanentOwnDevicePairOperatorReceipt(input, prepared, pinnedSession) {
  if (!prepared || !exact(input, ['head', 'approvalDigest', 'revisions', 'expiresAtMs', 'revoked']) ||
      !validHead(input.head) || input.head.revision !== prepared.body.headRevision + 1 ||
      input.head.operation !== prepared.body.operationId || input.approvalDigest !== prepared.approvalDigest ||
      input.expiresAtMs !== prepared.expiresAtMs || input.revoked !== prepared.revoke) return null;
  const revisions = pair(input.revisions, time);
  if (!revisions || revisions[0] !== prepared.body.firstRevision + 1 || revisions[1] !== prepared.body.secondRevision + 1) return null;
  const receipt = Object.freeze({ head: Object.freeze({ ...input.head }), approvalDigest: input.approvalDigest,
    revisions, expiresAtMs: input.expiresAtMs, revoked: input.revoked });
  if (pinnedSession !== undefined) {
    let url;
    try { url = new URL(pinnedSession.base); } catch { return receipt; }
    if (url.protocol !== 'https:' || url.username || url.password || !hex(pinnedSession.fingerprint)) return receipt;
    const { relayId, generationId, profileId, firstDeviceId, secondDeviceId, rosterHead, grantId,
      firstGrantId, secondGrantId, confirmUntilMs } = prepared.body;
    verifiedReceipts.set(receipt, Object.freeze({ purpose: prepared.purpose ?? category, origin: url.origin,
      tlsFingerprint: pinnedSession.fingerprint, relayId, generationId, profileId,
      deviceIds: Object.freeze([firstDeviceId, secondDeviceId]), rosterHead,
      ...(firstGrantId ? { grantIds: Object.freeze([firstGrantId, secondGrantId]) } : { grantId }), confirmUntilMs }));
  }
  return receipt;
}

module.exports = { permanentOwnDevicePairDigest, preparePermanentOwnDeviceConfirmation,
  preparePermanentOwnDevicePairOperatorAction, readPermanentOwnDevicePairOperatorReceipt,
  readPinnedPermanentOwnDevicePairReceipt: receipt => verifiedReceipts.get(receipt) ?? null };
