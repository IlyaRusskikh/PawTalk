import assert from 'node:assert/strict';
import { test } from 'node:test';
import transport from '../electron/friends-local-relay-transport.cjs';

const { createTemporaryRelayDial } = transport;
const route = { origin: 'https://192.168.10.2:18443', tlsFingerprint: 'a'.repeat(64) };

test('temporary transport dials only the exact authorized private origin and pin', async () => {
  const attempts = [];
  const opened = { socket: { destroy() { assert.fail('current socket was destroyed'); } } };
  let checks = 0;
  const dial = createTemporaryRelayDial({ route, requireCurrent: () => true,
    withCurrent(work) { checks++; return work(); },
    async openTLS(origin, pin) { attempts.push([origin, pin]); return opened; } });

  await assert.rejects(dial('https://192.168.10.3:18443', route.tlsFingerprint));
  await assert.rejects(dial(route.origin, 'b'.repeat(64)));
  assert.throws(() => createTemporaryRelayDial({ route: { ...route, origin: 'https://127.0.0.1:18443' },
    requireCurrent: () => true, withCurrent: work => work() }));
  assert.deepEqual(attempts, []);
  assert.equal(await dial(route.origin, route.tlsFingerprint), opened);
  assert.deepEqual(attempts, [[route.origin, route.tlsFingerprint]]);
  assert.equal(checks, 2);
});

test('temporary transport releases the authority gate during the handshake and closes a stale socket', async () => {
  let enter;
  let finish;
  const entered = new Promise(resolve => { enter = resolve; });
  let checked = true;
  let inside = false;
  let destroyed = false;
  const dial = createTemporaryRelayDial({ route, requireCurrent: () => true,
    async withCurrent(work) {
      if (!checked) return null;
      inside = true;
      try { return await work(); } finally { inside = false; }
    },
    openTLS() {
      enter();
      return new Promise(resolve => { finish = resolve; });
    } });

  const pending = dial(route.origin, route.tlsFingerprint);
  await entered;
  await Promise.resolve();
  assert.equal(inside, false);
  checked = false;
  finish({ socket: { destroy() { destroyed = true; } } });
  await assert.rejects(pending);
  assert.equal(destroyed, true);
});

test('temporary transport does not dial after cancellation while waiting for authority', async () => {
  const controller = new AbortController();
  let release;
  const gate = new Promise(resolve => { release = resolve; });
  const dial = createTemporaryRelayDial({ route, requireCurrent: () => true,
    withCurrent: async work => { await gate; return work(); },
    openTLS() { assert.fail('an expired action started a dial'); } });

  const pending = dial(route.origin, route.tlsFingerprint, { signal: controller.signal });
  controller.abort();
  release();
  await assert.rejects(pending);
});
