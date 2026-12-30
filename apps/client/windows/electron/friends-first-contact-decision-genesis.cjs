'use strict';

const { createHash, createPublicKey, verify } = require('node:crypto');
const { prepareShadowDecisionFrame } = require('./friends-preaccept-decision-authority-prototype.cjs');

const namespace = 'friends-decision-genesis-v1';
const hex = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const tick = value => Number.isSafeInteger(value) && value > 0;
const fields = ['version', 'scope', 'holderDeviceId', 'holderDeviceKey', 'rosterHead',
  'issuedAtMs', 'expiresAtMs', 'signature'];
const scopeFields = ['localProfileId', 'peerProfileId', 'requestId', 'requestDigest'];
const exact = (value, names) => value && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === names.length && names.every(name => Object.hasOwn(value, name));

function keyFor({ localProfileId, localDeviceId, peerProfileId, requestId }) {
  if (![localProfileId, localDeviceId, peerProfileId, requestId].every(hex) ||
      localProfileId === peerProfileId) throw new Error('Invalid decision genesis address');
  return [localProfileId, localDeviceId, peerProfileId, requestId].join('.');
}

function verified(proof, address, requestDigest) {
  if (!exact(proof, fields) || !exact(proof.scope, scopeFields) || proof.version !== 1 ||
      proof.scope.localProfileId !== address.localProfileId ||
      proof.scope.peerProfileId !== address.peerProfileId || proof.scope.requestId !== address.requestId ||
      !hex(proof.scope.requestDigest) || (requestDigest && proof.scope.requestDigest !== requestDigest) ||
      proof.holderDeviceId !== address.localDeviceId || !hex(proof.rosterHead) ||
      typeof proof.holderDeviceKey !== 'string' || typeof proof.signature !== 'string' ||
      !tick(proof.issuedAtMs) || !tick(proof.expiresAtMs) || proof.issuedAtMs >= proof.expiresAtMs) return false;
  const raw = Buffer.from(proof.holderDeviceKey ?? '', 'base64url');
  const signature = Buffer.from(proof.signature ?? '', 'base64url');
  if (raw.length !== 32 || raw.toString('base64url') !== proof.holderDeviceKey ||
      createHash('sha256').update(raw).digest('hex') !== address.localDeviceId ||
      signature.length !== 64 || signature.toString('base64url') !== proof.signature) return false;
  try {
    const key = createPublicKey({ format: 'jwk', key: { kty: 'OKP', crv: 'Ed25519', x: proof.holderDeviceKey } });
    return verify(null, prepareShadowDecisionFrame('genesis', proof), key, signature);
  } catch { return false; }
}

async function stageDecisionGenesisFromTransaction(tx, { address, requestDigest, holderDeviceKey,
  rosterHead, issuedAtMs, expiresAtMs, signFrame }) {
  if (typeof tx?.getState !== 'function' || typeof tx?.insertState !== 'function' ||
      typeof signFrame !== 'function' || !hex(requestDigest) || !hex(rosterHead) ||
      !tick(issuedAtMs) || !tick(expiresAtMs) || issuedAtMs >= expiresAtMs) {
    throw new Error('Invalid decision genesis stage');
  }
  const key = keyFor(address);
  if (await tx.getState(namespace, key) !== null) throw new Error('Decision genesis already staged');
  const proof = { version: 1, scope: { localProfileId: address.localProfileId,
    peerProfileId: address.peerProfileId, requestId: address.requestId, requestDigest },
  holderDeviceId: address.localDeviceId, holderDeviceKey, rosterHead, issuedAtMs, expiresAtMs, signature: '' };
  proof.signature = signFrame(prepareShadowDecisionFrame('genesis', proof));
  if (!verified(proof, address, requestDigest)) throw new Error('Invalid decision genesis signature');
  const bytes = Buffer.from(JSON.stringify(proof));
  if (bytes.length > 2048) throw new Error('Decision genesis exceeds wire limit');
  await tx.insertState(namespace, key, bytes);
  return Object.freeze(proof);
}

async function readDecisionGenesisFromTransaction(tx, address, requestDigest) {
  if (typeof tx?.getState !== 'function') throw new Error('Invalid decision genesis reader');
  const raw = await tx.getState(namespace, keyFor(address));
  if (raw === null) return null;
  try {
    if (!Buffer.isBuffer(raw) || raw.length < 2 || raw.length > 2048) throw new Error();
    const proof = JSON.parse(raw.toString('utf8'));
    if (!raw.equals(Buffer.from(JSON.stringify(proof))) || !verified(proof, address, requestDigest)) throw new Error();
    return Object.freeze({ ...proof, scope: Object.freeze({ ...proof.scope }) });
  } catch { throw new Error('Invalid protected decision genesis'); }
  finally { raw.fill(0); }
}

module.exports = { stageDecisionGenesisFromTransaction, readDecisionGenesisFromTransaction };
