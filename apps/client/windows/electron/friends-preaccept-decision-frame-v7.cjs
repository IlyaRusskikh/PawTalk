'use strict';

// Qualified wire codec only. No production v7 decision route is enabled here.
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { verifyFriendsRootSignature } = require('./friends-root-public.cjs');

const decisionDomain = 'pawtalk-friends-preaccept-decision-v2';
const ackDomain = 'pawtalk-friends-preaccept-decision-ack-v2';
const scopeNames = ['localProfileId', 'peerProfileId', 'requestId', 'requestDigest'];
const kinds = {
  genesis: ['holderDeviceId', 'holderDeviceKey', 'rosterHead', 'issuedAtMs', 'expiresAtMs'],
  transfer: ['fromEpoch', 'toEpoch', 'fromDeviceId', 'toDeviceId', 'toDeviceKey',
    'rosterHead', 'predecessor', 'issuedAtMs', 'expiresAtMs'],
  confirm: ['transferDigest', 'requesterAckDigest', 'deviceId', 'issuedAtMs'],
  close: ['epoch', 'deviceId', 'predecessor', 'issuedAtMs'],
  accept: ['epoch', 'deviceId', 'decisionHead', 'resolutionDigest', 'issuedAtMs'],
  ack: ['requestId', 'requestDigest', 'intentDigest', 'fromEpoch', 'toEpoch',
    'fromDeviceId', 'toDeviceId', 'predecessor', 'issuedAtMs'],
};
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const exact = (value, fields) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));

function prepareF7DecisionFrame(kind, proof) {
  if (!Object.hasOwn(kinds, kind) || !proof || typeof proof !== 'object' ||
      proof.version !== 2 || proof.originProtocol !== 7 ||
      (kind === 'genesis' ? proof.predecessorProtocol !== undefined :
        ![6, 7].includes(proof.predecessorProtocol))) return null;
  const names = kind === 'ack' ?
    ['version', 'originProtocol', 'predecessorProtocol', 'kind', ...kinds.ack, 'signature'] :
    ['version', 'originProtocol', ...(kind === 'genesis' ? [] : ['predecessorProtocol']),
      'scope', ...kinds[kind], 'signature'];
  if (!exact(proof, names) || typeof proof.signature !== 'string' ||
      (kind === 'ack' && proof.kind !== 'handoff-ack')) return null;
  let scope;
  if (kind !== 'ack') {
    if (!exact(proof.scope, scopeNames) || scopeNames.some(name => !hex(proof.scope[name])) ||
        proof.scope.localProfileId === proof.scope.peerProfileId ||
        JSON.stringify(proof.scope) !== JSON.stringify(Object.fromEntries(scopeNames.map(name =>
          [name, proof.scope[name]])))) return null;
    scope = JSON.stringify(scopeNames.map(name => proof.scope[name]));
  }
  const values = kinds[kind].map(field => proof[field]);
  if (values.some(value => typeof value !== 'string' && !Number.isSafeInteger(value))) return null;
  let encoded;
  try { encoded = JSON.stringify(proof); } catch { return null; }
  if (typeof encoded !== 'string' || Buffer.byteLength(encoded) > 2048 ||
      encoded !== JSON.stringify(Object.fromEntries(names.map(name => [name, proof[name]])))) return null;
  const prefix = kind === 'ack' ? [ackDomain, '2', '7', String(proof.predecessorProtocol)] :
    [decisionDomain, kind, '2', '7', kind === 'genesis' ? '0' :
      String(proof.predecessorProtocol), scope];
  try { return signatureFrame(...prefix, ...values.map(String)); }
  catch { return null; }
}

function verifyF7DecisionFrame(kind, proof, trustedSignerKey) {
  const frame = prepareF7DecisionFrame(kind, proof);
  if (!frame || typeof proof.signature !== 'string') return false;
  const signature = Buffer.from(proof.signature, 'base64url');
  return signature.length === 64 && signature.toString('base64url') === proof.signature &&
    verifyFriendsRootSignature(trustedSignerKey, frame, signature);
}

module.exports = { prepareF7DecisionFrame, verifyF7DecisionFrame, decisionDomain, ackDomain };
