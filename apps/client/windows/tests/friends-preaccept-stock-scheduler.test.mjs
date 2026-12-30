import assert from 'node:assert/strict';
import test from 'node:test';
import scheduler from '../electron/friends-preaccept-stock-scheduler.cjs';

const { pollPreacceptUntilOriginalExpiry } = scheduler;
const id = digit => digit.repeat(64);
const scope = { profileId: id('a'), peerId: id('b'), requestId: id('c') };

async function world(kind) {
  let at = 1_800_000_000_000;
  const seen = [];
  const controller = new AbortController();
  const actions = {
    async pollPreacceptEventsPage(input) {
      seen.push(['event', input.cursor, at]);
      assert.equal(input.requestId, scope.requestId);
      // This is a private outcome. It must not change the public schedule.
      assert.ok(['shorten', 'withdraw'].includes(kind));
      return { status: 'page', nextCursor: at === 1_800_000_000_000 ? id('d') : null };
    },
    async pollPreacceptReceiptsPage(input) {
      seen.push(['receipt', input.cursor, at]);
      return { status: 'page', nextCursor: null };
    },
  };
  const result = await pollPreacceptUntilOriginalExpiry({ actions, ...scope,
    originalExpiresAtMs: at + 3100, intervalMs: 1000, signal: controller.signal,
    now: () => at, wait: async delay => { at += delay; } });
  return { seen, result };
}

test('shorten and withdraw poll both directions through the same original expiry', async () => {
  const shorten = await world('shorten');
  assert.deepEqual(shorten, await world('withdraw'));
  assert.deepEqual(shorten.seen.map(row => row[0]),
    ['event', 'receipt', 'event', 'receipt', 'event', 'receipt', 'event', 'receipt']);
  assert.equal(shorten.seen[2][1], id('d'));
  assert.deepEqual(shorten.result, { status: 'expired', cycles: 4, failures: 0 });
});

test('failure or deferred event does not suppress receipt polling or later cycles', async () => {
  let at = 1_800_000_000_000;
  const seen = [];
  const result = await pollPreacceptUntilOriginalExpiry({ actions: {
    async pollPreacceptEventsPage() {
      seen.push('event');
      if (seen.length === 1) throw new Error('offline');
      return { status: 'deferred' };
    },
    async pollPreacceptReceiptsPage() {
      seen.push('receipt');
      return { status: 'page', nextCursor: null };
    },
  }, ...scope, originalExpiresAtMs: at + 2000, intervalMs: 1000,
  signal: new AbortController().signal, now: () => at,
  wait: async delay => { at += delay; } });
  assert.deepEqual(seen, ['event', 'receipt', 'event', 'receipt']);
  assert.deepEqual(result, { status: 'expired', cycles: 2, failures: 1 });
});

test('abort stops the loop without another mailbox operation', async () => {
  let at = 1_800_000_000_000;
  const controller = new AbortController();
  const seen = [];
  const result = await pollPreacceptUntilOriginalExpiry({ actions: {
    async pollPreacceptEventsPage() { seen.push('event'); return { status: 'page', nextCursor: null }; },
    async pollPreacceptReceiptsPage() { seen.push('receipt'); return { status: 'page', nextCursor: null }; },
  }, ...scope, originalExpiresAtMs: at + 10_000, intervalMs: 1000,
  signal: controller.signal, now: () => at,
  wait: async () => { controller.abort(); } });
  assert.deepEqual(seen, ['event', 'receipt']);
  assert.deepEqual(result, { status: 'stopped', cycles: 1, failures: 0 });
});

test('invalid request scope cannot start polling', async () => {
  await assert.rejects(pollPreacceptUntilOriginalExpiry({ actions: {}, ...scope,
    requestId: 'not-an-id', originalExpiresAtMs: 1, intervalMs: 1000,
    signal: new AbortController().signal }), TypeError);
});
