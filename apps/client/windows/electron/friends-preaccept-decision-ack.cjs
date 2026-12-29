'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { friendsProfileIdForRoot, verifyFriendsRootSignature } = require('./friends-root-public.cjs');
const { commitRequesterChoice } = require('./friends-preaccept-requester-choice.cjs');

const names = ['version', 'kind', 'requestId', 'requestDigest', 'intentDigest',
  'fromEpoch', 'toEpoch', 'fromDeviceId', 'toDeviceId', 'predecessor', 'issuedAtMs', 'signature'];
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const exact = (value, keys) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === keys.length && keys.every(key => Object.hasOwn(value, key));
const scopeNames = ['localProfileId', 'peerProfileId', 'requestId', 'requestDigest'];
function canonical64(value) {
  if (typeof value !== 'string') return null;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.length === 64 && bytes.toString('base64url') === value ? bytes : null;
}
function shape(request, intent, proof) {
  return request?.version === 2 && request.decisionFloor === 'decision-epoch-v2' &&
    friendsProfileIdForRoot(request.senderRoot) === request.senderProfileId &&
    exact(proof, names) && proof.version === 1 && proof.kind === 'handoff-ack' &&
    [proof.requestId, proof.requestDigest, proof.intentDigest, proof.fromDeviceId,
      proof.toDeviceId, proof.predecessor].every(hex) &&
    proof.requestId === request.requestId && proof.requestDigest === request.requestDigest &&
    exact(intent, ['version', 'scope', 'fromEpoch', 'toEpoch', 'fromDeviceId', 'toDeviceId',
      'toDeviceKey', 'rosterHead', 'predecessor', 'issuedAtMs', 'expiresAtMs', 'signature']) &&
    intent.version === 1 && exact(intent.scope, scopeNames) &&
    scopeNames.every(name => hex(intent.scope[name])) &&
    intent.scope.requestId === request.requestId &&
    intent.scope.requestDigest === request.requestDigest &&
    intent.scope.localProfileId === request.recipientProfileId &&
    intent.scope.peerProfileId === request.senderProfileId &&
    proof.intentDigest === createHash('sha256').update(JSON.stringify(intent)).digest('hex') &&
    proof.fromEpoch === intent.fromEpoch && proof.toEpoch === intent.toEpoch &&
    proof.fromEpoch >= 1 && proof.toEpoch === proof.fromEpoch + 1 &&
    proof.fromDeviceId === intent.fromDeviceId && proof.toDeviceId === intent.toDeviceId &&
    canonical32(intent.toDeviceKey) &&
    createHash('sha256').update(Buffer.from(intent.toDeviceKey, 'base64url')).digest('hex') === intent.toDeviceId &&
    proof.predecessor === intent.predecessor &&
    Number.isSafeInteger(proof.issuedAtMs) && proof.issuedAtMs >= intent.issuedAtMs &&
    proof.issuedAtMs >= request.issuedAtMs &&
    proof.issuedAtMs < intent.expiresAtMs && proof.issuedAtMs < request.expiresAtMs;
}
function canonical32(value) {
  if (typeof value !== 'string') return false;
  const bytes = Buffer.from(value, 'base64url');
  return bytes.length === 32 && bytes.toString('base64url') === value;
}
function matchesAuthority(authority, proof) {
  return authority?.authoritative === true && authority.head === proof.predecessor &&
    authority.epoch === proof.fromEpoch;
}
function frame(proof) {
  return signatureFrame('pawtalk-friends-preaccept-decision-ack-v1',
    proof.requestId, proof.requestDigest, proof.intentDigest,
    String(proof.fromEpoch), String(proof.toEpoch), proof.fromDeviceId,
    proof.toDeviceId, proof.predecessor, String(proof.issuedAtMs));
}
function preparePreacceptDecisionAck({ request, intent, issuedAtMs }) {
  const proof = { version: 1, kind: 'handoff-ack', requestId: request?.requestId,
    requestDigest: request?.requestDigest,
    intentDigest: intent && createHash('sha256').update(JSON.stringify(intent)).digest('hex'),
    fromEpoch: intent?.fromEpoch, toEpoch: intent?.toEpoch,
    fromDeviceId: intent?.fromDeviceId, toDeviceId: intent?.toDeviceId,
    predecessor: intent?.predecessor, issuedAtMs, signature: '' };
  if (!shape(request, intent, proof)) return null;
  const { signature, ...unsigned } = proof;
  return { proof: Object.freeze(unsigned), frame: frame(proof) };
}
function verifyPreacceptDecisionAckSignature({ request, intent, proof }) {
  const signature = canonical64(proof?.signature);
  return Boolean(shape(request, intent, proof) && signature &&
    verifyFriendsRootSignature(request.senderRoot, frame(proof), signature));
}
async function verifyPreacceptDecisionAck({ request, intent, proof, nowMs, verifyIntent }) {
  // The caller supplies a verified v2 request. verifyIntent must check the
  // signed transfer and a current independent decision-head checkpoint.
  if (!shape(request, intent, proof) || !canonical64(proof.signature) ||
      !Number.isSafeInteger(nowMs) || proof.issuedAtMs > nowMs ||
      nowMs >= intent.expiresAtMs || nowMs >= request.expiresAtMs ||
      typeof verifyIntent !== 'function') return { status: 'malformed' };
  if (!verifyPreacceptDecisionAckSignature({ request, intent, proof })) {
    return { status: 'invalid-signature' };
  }
  const authority = await verifyIntent({ request, intent, proof });
  return matchesAuthority(authority, proof) ? { status: 'verified' } :
    { status: 'decision-head-unverified' };
}
async function commitPreacceptDecisionAck({ storage, request, intent, proof, nowMs,
  verifyIntent, requireCurrent, buildWire, withAuthorityLease }) {
  if (typeof requireCurrent !== 'function' || typeof buildWire !== 'function' ||
      typeof withAuthorityLease !== 'function' || requireCurrent() !== true) {
    return { status: 'unavailable' };
  }
  if (!shape(request, intent, proof)) return { status: 'malformed' };
  const scope = { localProfileId: request.senderProfileId,
    peerProfileId: request.recipientProfileId, requestId: proof.requestId,
    requestDigest: proof.requestDigest };
  const intentDigest = proof.intentDigest;
  // The authority writer must hold this lease across the SQLCipher commit and
  // serialize every change to the exact decision head and transfer intent.
  return withAuthorityLease({ scope, epoch: proof.fromEpoch, head: proof.predecessor,
    intentDigest }, async lease => {
    const current = () => {
      if (requireCurrent() !== true || lease?.exclusive !== true) return false;
      const authority = lease.current?.();
      return matchesAuthority(authority, proof) && authority.intentDigest === intentDigest;
    };
    if (!current()) return { status: 'decision-head-unverified' };
    const verified = await verifyPreacceptDecisionAck({ request, intent, proof, nowMs, verifyIntent });
    if (verified.status !== 'verified' || !current()) return verified.status === 'verified' ?
      { status: 'decision-head-unverified' } : verified;
    return commitRequesterChoice({ storage, scope, kind: 'transfer-ack',
      epoch: proof.fromEpoch, head: proof.predecessor,
      proofDigest: createHash('sha256').update(JSON.stringify(proof)).digest('hex'),
      // The caller builds one protected Signal packet in the same transaction.
      buildWire: tx => buildWire(tx, proof), requireCurrent: current });
  });
}
module.exports = { preparePreacceptDecisionAck, verifyPreacceptDecisionAck,
  verifyPreacceptDecisionAckSignature, commitPreacceptDecisionAck, matchesAuthority };
