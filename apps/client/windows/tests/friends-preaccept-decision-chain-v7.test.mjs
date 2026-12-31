import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { wrapHistoricalF6Decision, canonicalMixedDecisionChain,
  mixedDecisionChainDigest } = require('../electron/friends-preaccept-decision-chain-v7.cjs');
const id = value => String(value).padStart(64, '0');

test('typed F6 origin plus F7 transfer preserve original signed proof bytes and predecessor type', () => {
  const scope = { localProfileId: id(1), peerProfileId: id(2), requestId: id(3),
    requestDigest: id(4) };
  const genesis = { version: 1, scope, holderDeviceId: id(5),
    holderDeviceKey: 'historical-key', rosterHead: id(6),
    issuedAtMs: 1800000000000, expiresAtMs: 1800000010000,
    signature: 'historical-signature' };
  const old = { version: 1, scope, genesis, transfers: [], pending: null, closure: null };
  const wrapped = wrapHistoricalF6Decision(old);
  assert.deepEqual(wrapped, { version: 2, scope,
    genesis: { originProtocol: 6, proof: genesis }, transfers: [], pending: null,
    closure: null });
  assert.equal(JSON.stringify(wrapped.genesis.proof), JSON.stringify(genesis));
  const transfer = { version: 2, originProtocol: 7, predecessorProtocol: 6,
    scope, fromEpoch: 1, toEpoch: 2, fromDeviceId: id(5),
    toDeviceId: id(7), toDeviceKey: 'successor-key', rosterHead: id(8),
    predecessor: createHash('sha256').update(JSON.stringify(genesis)).digest('hex'),
    issuedAtMs: 1800000001000, expiresAtMs: 1800000010000,
    signature: 'v7-signature' };
  const ack = { version: 2, originProtocol: 7, predecessorProtocol: 6,
    kind: 'handoff-ack', signature: 'v7-ack' };
  const confirm = { version: 2, originProtocol: 7, predecessorProtocol: 6,
    signature: 'v7-confirm' };
  const mixed = { ...wrapped, transfers: [{ originProtocol: 7, intent: transfer,
    requesterAck: ack, confirmation: confirm }] };
  const wire = canonicalMixedDecisionChain(mixed);
  assert.equal(typeof wire, 'string');
  assert.equal(mixedDecisionChainDigest(mixed),
    '317e9ec7a679b8176ce2497c4035fd2dc5c3c5edd5db7dc1c3fdb63f5e1e483c');
  assert.equal(canonicalMixedDecisionChain({ ...mixed, transfers: [{ ...mixed.transfers[0],
    originProtocol: 6 }] }), null);
  assert.equal(canonicalMixedDecisionChain({ ...mixed, transfers: [{ ...mixed.transfers[0],
    intent: { ...transfer, predecessorProtocol: 7 } }] }), null);
  assert.equal(canonicalMixedDecisionChain({ ...mixed, pending: { originProtocol: 7,
    intent: { ...transfer, predecessorProtocol: 7 }, requesterAck: null },
    closure: { originProtocol: 7, proof: { version: 2, originProtocol: 7,
      predecessorProtocol: 7 } } }), null);
  assert.equal(canonicalMixedDecisionChain({ ...mixed, closure: {
    originProtocol: 6, proof: { version: 1 } } }), null);
});

test('F6 pending intent and CLOSED proof are wrapped without rewriting old signed JSON', () => {
  const scope = { localProfileId: id(1), peerProfileId: id(2), requestId: id(3),
    requestDigest: id(4) };
  const genesis = { version: 1, scope, signature: 'old-genesis' };
  const intent = { version: 1, scope, signature: 'old-intent' };
  const pending = wrapHistoricalF6Decision({ version: 1, scope, genesis,
    transfers: [], pending: intent, closure: null });
  assert.deepEqual(pending.pending, { originProtocol: 6, intent, requesterAck: null });
  assert.ok(canonicalMixedDecisionChain(pending));
  const closure = { version: 1, scope, signature: 'old-close' };
  const closed = wrapHistoricalF6Decision({ version: 1, scope, genesis,
    transfers: [], pending: null, closure });
  assert.deepEqual(closed.closure, { originProtocol: 6, proof: closure });
  assert.ok(canonicalMixedDecisionChain(closed));
});
