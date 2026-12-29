import assert from 'node:assert/strict';
import test from 'node:test';
import { createFriendsTypingDesktopAccess } from '../src/FriendsTypingDesktop.ts';
const peerId = 'a'.repeat(64);
const token = 'b'.repeat(32);
const sessionId = 'c'.repeat(32);
const tick = () => new Promise(resolve => setImmediate(resolve));

test('desktop adapter is absent while the preload qualification gate is closed', () => {
  assert.equal(createFriendsTypingDesktopAccess({ friendsTypingAvailable: false }), undefined);
  assert.equal(createFriendsTypingDesktopAccess({ friendsTypingAvailable: true }), undefined);
});

test('desktop adapter holds early events and request for the exact opened subscription', async () => {
  let finishOpen;
  let observeEvent;
  const events = [];
  const requests = [];
  const closes = [];
  const desktop = { friendsTypingAvailable: true,
    openFriendsTypingWindow: () => new Promise(resolve => { finishOpen = resolve; }),
    requestFriendsTypingWindow: async (...args) => { requests.push(args); return true; },
    publishFriendsTypingWindow: async () => true,
    closeFriendsTypingWindow: async id => { closes.push(id); return true; },
    onFriendsTypingWindowEvent: callback => { observeEvent = callback; return () => { observeEvent = undefined; }; } };
  const access = createFriendsTypingDesktopAccess(desktop);
  const abort = new AbortController();
  access.subscribe({ peerId, token }, abort.signal, event => events.push(event));
  access.request({ peerId, token }, abort.signal, true);
  observeEvent({ sessionId, type: 'connected' });
  finishOpen(sessionId);
  await tick();
  assert.equal(events.length, 1);
  assert.equal(events[0].type, 'connected');
  assert.deepEqual(requests, [[sessionId, true]]);
  access.request({ peerId: 'd'.repeat(64), token }, abort.signal, true);
  assert.equal(requests.length, 1);
  await events[0].session.publish(abort.signal);
  abort.abort();
  await tick();
  assert.deepEqual(closes, [sessionId]);
  await assert.rejects(events[0].session.publish(abort.signal), /unavailable/);
});
