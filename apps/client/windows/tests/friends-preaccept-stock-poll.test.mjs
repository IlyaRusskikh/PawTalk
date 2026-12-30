import assert from 'node:assert/strict';
import test from 'node:test';
import polling from '../electron/friends-preaccept-stock-poll.cjs';

const { pollPreacceptPage } = polling;
const id = value => value.repeat(64);
const at = 1_800_000_000_000;
const scope = { localProfileId: id('a'), localDeviceId: id('b'),
  peerProfileId: id('c'), peerDeviceId: id('d'), requestId: id('e'),
  relayId: id('f'), generationId: id('1') };

test('one bounded event poll advances only after protected receive and transport ACK', async () => {
  let outcome = 'unavailable';
  let starts = 0;
  const pending = { senderId: scope.peerProfileId, senderDeviceId: scope.peerDeviceId,
    requestId: scope.requestId, eventId: id('2'), expiresAtMs: at + 1000 };
  const page = { items: [pending, { ...pending, requestId: id('3'), eventId: id('4') }],
    nextCursor: id('5') };
  const calls = [];
  const input = { mailbox: { supportsPreacceptEvents: true,
    async pendingOpaqueFriendEvents(cursor, guard) {
      assert.equal(cursor, null);
      await guard.withSend(() => { starts++; });
      return page;
    } }, direction: 'event', scope, cursor: null,
  storage: { transaction() {} }, requireCurrent: () => true,
  withCurrent: work => work(() => true), now: () => at,
  receive: async item => { calls.push(item.pending.eventId);
    return { status: outcome, transportAcknowledged: outcome === 'committed' }; } };
  assert.deepEqual(await pollPreacceptPage(input),
    { status: 'deferred', processed: 0, nextCursor: null });
  outcome = 'committed';
  assert.deepEqual(await pollPreacceptPage(input),
    { status: 'page', processed: 1, nextCursor: id('5') });
  assert.deepEqual(calls, [id('2'), id('2')]);
  assert.equal(starts, 2);
});

test('polling shape does not depend on decrypted shorten or withdraw kind', async () => {
  async function run(kind) {
    const calls = [];
    const mailbox = { supportsPreacceptEvents: true,
      async pendingOpaqueFriendEvents(_cursor, guard) {
        await guard.withSend(() => { calls.push('pendingOpaqueFriendEvent'); });
        return { items: [{ senderId: scope.peerProfileId, senderDeviceId: scope.peerDeviceId,
          requestId: scope.requestId, eventId: id('2'), expiresAtMs: at + 1000 }], nextCursor: null };
      } };
    const result = await pollPreacceptPage({ mailbox, direction: 'event', scope,
      storage: { transaction() {} }, requireCurrent: () => true,
      withCurrent: work => work(() => true), now: () => at,
      receive: async () => { calls.push('fetch, encrypted receipt, ACK');
        assert.ok(['shorten', 'withdraw'].includes(kind));
        return { status: 'committed', transportAcknowledged: true }; } });
    return { calls, result };
  }
  assert.deepEqual(await run('shorten'), await run('withdraw'));
});
