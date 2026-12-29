import assert from 'node:assert/strict';
import { createRequire } from 'node:module';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { ownInteractiveFreshnessOperationId, matchesOwnInteractiveOriginalSource } =
  require('../electron/friends-own-transfer-dispatch.cjs');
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

test('author handoff requires the exact at-origin body, device, episode epoch and author commitment', () => {
  const source = { deviceId: id('1'), originAuthorization: id('2'), definitionDigest: id('3'),
    eventDigest: id('4'), pairRevision: 7, friendSinceMs: 100,
    scope: { profileId: id('5'), peerId: id('6'), objectId: id('7'),
      rootMessageId: id('8'), rootEventId: id('9'), authorProfileId: id('5') },
    body: { event: { id: id('9'), type: 'poll.create' }, writerSequence: 1 } };
  const wanted = { ...source, bodyDigest: source.eventDigest };
  assert.equal(matchesOwnInteractiveOriginalSource(source, wanted, source.deviceId), true);
  assert.equal(matchesOwnInteractiveOriginalSource({ ...source, pairRevision: 6 }, wanted, source.deviceId), true,
    'an original from the same accepted episode can precede the current review revision');
  for (const [field, changed] of [['originAuthorization', id('a')], ['definitionDigest', id('b')],
    ['eventDigest', id('c')], ['pairRevision', 8], ['friendSinceMs', 101],
    ['scope', { ...source.scope, objectId: id('d') }],
    ['body', { ...source.body, writerSequence: 2 }]]) {
    assert.equal(matchesOwnInteractiveOriginalSource({ ...source, [field]: changed }, wanted, source.deviceId), false, field);
  }
  assert.equal(matchesOwnInteractiveOriginalSource(source, wanted, id('e')), false);
  assert.equal(matchesOwnInteractiveOriginalSource(null, wanted, source.deviceId), false);
});
