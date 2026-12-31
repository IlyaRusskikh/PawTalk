import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { prepareDecisionLineageEdge } =
  require('../electron/friends-preaccept-decision-lineage-v7.cjs');
const id = value => String(value).padStart(64, '0');
const digest = value => createHash('sha256').update(JSON.stringify(value)).digest('hex');

test('typed F6 to F7 handoff carries exact signed proofs and predecessor head', () => {
  const scope = { relayId: id(1), generationId: id(2), requesterId: id(3),
    recipientId: id(4), requestId: id(5), requestDigest: id(6) };
  const intent = { version: 2, originProtocol: 7, predecessorProtocol: 6,
    fromEpoch: 1, toEpoch: 2, predecessor: id(7), rosterHead: id(8),
    signature: 'signed-transfer' };
  const requesterAck = { version: 2, originProtocol: 7, predecessorProtocol: 6,
    fromEpoch: 1, toEpoch: 2, predecessor: intent.predecessor,
    intentDigest: digest(intent), signature: 'signed-requester-ack' };
  const confirmation = { version: 2, originProtocol: 7, predecessorProtocol: 6,
    transferDigest: digest(intent), requesterAckDigest: digest(requesterAck),
    signature: 'signed-successor-confirmation' };
  const args = { scope, predecessorProtocol: 6, originProtocol: 7,
    intent, requesterAck, confirmation };
  const prepared = prepareDecisionLineageEdge(args);
  assert.ok(prepared);
  assert.equal(prepared.edge.predecessorHead, intent.predecessor);
  assert.equal(prepared.edge.successorHead, digest(confirmation));
  assert.equal(prepared.digest,
    'bd69915215c42e42fb266f9bbd3ab8572f581ea4f2d3914cd9cdba189d9bebb0');
  assert.equal(prepareDecisionLineageEdge({ ...args, originProtocol: 6 }), null);
  assert.equal(prepareDecisionLineageEdge({ ...args, predecessorProtocol: 7 }), null);
  assert.equal(prepareDecisionLineageEdge({ ...args, requesterAck: { ...requesterAck,
    intentDigest: id(9) } }), null);
  assert.equal(prepareDecisionLineageEdge({ ...args, confirmation: { ...confirmation,
    requesterAckDigest: id(9) } }), null);
  assert.equal(prepareDecisionLineageEdge({ ...args, intent: { ...intent,
    predecessor: id(9) } }), null);
  assert.equal(prepareDecisionLineageEdge({ ...args, requesterAck: null }), null);
  assert.equal(prepareDecisionLineageEdge({ ...args, scope: { ...scope,
    requesterId: scope.recipientId } }), null);
});
