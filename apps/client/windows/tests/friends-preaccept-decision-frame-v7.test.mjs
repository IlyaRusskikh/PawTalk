import assert from 'node:assert/strict';
import { createHash, createPrivateKey, createPublicKey, sign } from 'node:crypto';
import { createRequire } from 'node:module';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { prepareF7DecisionFrame, verifyF7DecisionFrame } =
  require('../electron/friends-preaccept-decision-frame-v7.cjs');
const id = value => String(value).padStart(64, '0');

test('F7 edge signs typed F6 predecessor and never accepts the F6 signature domain', () => {
  const privateKey = createPrivateKey({ format: 'der', type: 'pkcs8', key: Buffer.concat([
    Buffer.from('302e020100300506032b657004220420', 'hex'), Buffer.alloc(32, 0x33)]) });
  const publicKey = createPublicKey(privateKey).export({ format: 'jwk' }).x;
  const proof = { version: 2, originProtocol: 7, predecessorProtocol: 6,
    scope: { localProfileId: id(1), peerProfileId: id(2), requestId: id(3),
      requestDigest: id(4) }, fromEpoch: 1, toEpoch: 2,
    fromDeviceId: id(5), toDeviceId: id(6), toDeviceKey: publicKey,
    rosterHead: id(7), predecessor: id(8), issuedAtMs: 1800000000000,
    expiresAtMs: 1800000010000, signature: '' };
  const frame = prepareF7DecisionFrame('transfer', proof);
  assert.ok(frame);
  const signature = sign(null, frame, privateKey).toString('base64url');
  assert.equal(createHash('sha256').update(frame).digest('hex'),
    'b8bd029a9ca36463b96061acf13baabb979aa348f30a4f8f72342ed5d549ac33');
  assert.equal(signature,
    '4onwFQay2-1WTmZNtRjlqB4Moy9GUkozy1LEIOnxQ4Rp8ce00VQjetvUEMX6YwHHyfrsbG42BUl6RjwvQgN4BA');
  assert.equal(verifyF7DecisionFrame('transfer', { ...proof, signature }, publicKey), true);
  assert.equal(verifyF7DecisionFrame('transfer', { ...proof, predecessorProtocol: 7,
    signature }, publicKey), false);
  assert.equal(verifyF7DecisionFrame('transfer', { ...proof, predecessor: id(9),
    signature }, publicKey), false);
  assert.equal(prepareF7DecisionFrame('transfer', { ...proof, version: 1 }), null);
  assert.equal(prepareF7DecisionFrame('transfer', { ...proof, originProtocol: 6 }), null);
  assert.equal(prepareF7DecisionFrame('transfer', { ...proof, predecessorProtocol: 5 }), null);
  assert.equal(prepareF7DecisionFrame('transfer', { ...proof, kind: 'withdraw' }), null);
  assert.equal(prepareF7DecisionFrame('transfer', { predecessorProtocol: 6,
    version: 2, originProtocol: 7, scope: proof.scope, fromEpoch: 1,
    toEpoch: 2, fromDeviceId: proof.fromDeviceId, toDeviceId: proof.toDeviceId,
    toDeviceKey: proof.toDeviceKey, rosterHead: proof.rosterHead,
    predecessor: proof.predecessor, issuedAtMs: proof.issuedAtMs,
    expiresAtMs: proof.expiresAtMs, signature: '' }), null);
  assert.equal(frame.includes(Buffer.from('withdraw')), false);
});

test('F7 ACK and genesis have distinct typed frames', () => {
  const scope = { localProfileId: id(1), peerProfileId: id(2), requestId: id(3),
    requestDigest: id(4) };
  const genesis = { version: 2, originProtocol: 7, scope,
    holderDeviceId: id(5), holderDeviceKey: 'x', rosterHead: id(7),
    issuedAtMs: 1800000000000, expiresAtMs: 1800000010000, signature: '' };
  assert.ok(prepareF7DecisionFrame('genesis', genesis));
  assert.equal(prepareF7DecisionFrame('genesis', { ...genesis, predecessorProtocol: 6 }), null);
  const ack = { version: 2, originProtocol: 7, predecessorProtocol: 6,
    kind: 'handoff-ack', requestId: scope.requestId, requestDigest: scope.requestDigest,
    intentDigest: id(10), fromEpoch: 1, toEpoch: 2, fromDeviceId: id(5),
    toDeviceId: id(6), predecessor: id(8), issuedAtMs: 1800000000001, signature: '' };
  assert.ok(prepareF7DecisionFrame('ack', ack));
  assert.equal(prepareF7DecisionFrame('ack', { ...ack, kind: 'withdraw' }), null);
});
