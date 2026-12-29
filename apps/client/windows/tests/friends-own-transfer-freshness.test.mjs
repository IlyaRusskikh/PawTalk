import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { ownInteractiveFreshnessOperationId } = require('../electron/friends-own-transfer-dispatch.cjs');
const { lifecycleContextDigest } = require('../electron/friends-lifecycle-freshness.cjs');
const id = digit => digit.repeat(64);

test('original-author handoff uses a lifecycle-compatible operation digest', () => {
  const transferId = 'a'.repeat(32);
  const scope = { profileId: id('1'), peerId: id('2'), episodeId: id('3'), category: 'poll',
    operationId: transferId, senderDeviceId: id('4'), recipientDeviceId: id('5'), role: 'sender',
    route: { relayId: id('6'), generationId: id('7') } };
  assert.throws(() => lifecycleContextDigest(scope), { code: 'FRIENDS_LIFECYCLE_FRESHNESS_INVALID' });
  const operationId = ownInteractiveFreshnessOperationId(transferId);
  assert.match(operationId, /^[a-f0-9]{64}$/);
  assert.match(lifecycleContextDigest({ ...scope, operationId }), /^[a-f0-9]{64}$/);
  assert.notEqual(ownInteractiveFreshnessOperationId('b'.repeat(32)), operationId);
  assert.throws(() => ownInteractiveFreshnessOperationId(id('a')), /Invalid interactive transfer ID/);
});
