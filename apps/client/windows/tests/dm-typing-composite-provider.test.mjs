import assert from 'node:assert/strict';
import test from 'node:test';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { openTypingCompositePair } = require('../electron/dm-typing-composite-provider.cjs');
const id = c => c.repeat(64);
const forward = { sessionId: id('a'), conversationId: id('b'), relayId: id('c'), generationId: id('d'),
  senderProfileId: id('e'), senderDeviceId: id('f'), recipientProfileId: id('1'), recipientDeviceId: id('2') };
const reverse = { ...forward, sessionId: id('3'),
  senderProfileId: forward.recipientProfileId, senderDeviceId: forward.recipientDeviceId,
  recipientProfileId: forward.senderProfileId, recipientDeviceId: forward.senderDeviceId };

function fixture(override = {}) {
  let active = true;
  const closeCount = [0, 0];
  let finishSend;
  const send = { direction: 'send', scope: forward, requireCurrent: () => active,
    close() { closeCount[0]++; }, publish: () => new Promise(resolve => { finishSend = resolve; }) };
  const receive = { direction: 'receive', scope: reverse, requireCurrent: () => active,
    close() { closeCount[1]++; }, receiveOnce: async () => ({ expiresAtMs: Date.now() + 1000 }) };
  return { options: { openSend: async () => send, openReceive: async () => receive,
    requireCurrent: () => active,
    expectedSendBase: Object.fromEntries(Object.entries(forward).filter(([key]) => key !== 'sessionId')),
    expectedReceiveBase: Object.fromEntries(Object.entries(reverse).filter(([key]) => key !== 'sessionId')),
    ...override }, closeCount, send, receive,
  revoke() { active = false; }, finishSend() { finishSend?.(true); } };
}

test('composite accepts only two current opposite exact directions', async () => {
  const f = fixture();
  const pair = await openTypingCompositePair(f.options);
  assert.equal(pair.requireCurrent(), true);
  assert.ok((await pair.receiveOnce()).expiresAtMs > Date.now());
  const pending = pair.publish();
  f.revoke();
  f.finishSend();
  await assert.rejects(pending, /authority expired/);
  pair.close();
  pair.close();
  assert.deepEqual(f.closeCount, [1, 1]);
});

test('mismatched route or peer closes both transports before exposure', async () => {
  for (const mutation of [{ relayId: id('4') }, { senderDeviceId: id('5') },
    { conversationId: id('6') }, { generationId: id('7') }]) {
    const f = fixture();
    f.receive.scope = { ...reverse, ...mutation };
    await assert.rejects(openTypingCompositePair(f.options), /directions changed/);
    assert.deepEqual(f.closeCount, [1, 1]);
  }
});

test('failed second open retires the already opened sender', async () => {
  const f = fixture({ openReceive: async () => { throw new Error('receive unavailable'); } });
  await assert.rejects(openTypingCompositePair(f.options), /receive unavailable/);
  assert.deepEqual(f.closeCount, [1, 0]);
});

test('one qualified direction remains bounded to its expected base and cannot use the other', async () => {
  const f = fixture({ openSend: async () => null });
  const pair = await openTypingCompositePair(f.options);
  assert.equal(pair.canSend, false);
  assert.equal(pair.canReceive, true);
  await assert.rejects(pair.publish(), /authority expired/);
  pair.close();
  assert.deepEqual(f.closeCount, [0, 1]);
  const bad = fixture({ openReceive: async () => null,
    expectedSendBase: { ...f.options.expectedSendBase, recipientDeviceId: id('4') } });
  await assert.rejects(openTypingCompositePair(bad.options), /directions changed/);
  assert.deepEqual(bad.closeCount, [1, 0]);
  const sending = fixture({ openReceive: async () => null });
  const sendPair = await openTypingCompositePair(sending.options);
  const published = sendPair.publish();
  sending.finishSend();
  assert.equal(await published, true, 'a qualified send-only pair acknowledges its own pulse');
  await assert.rejects(sendPair.receiveOnce(), /authority expired/);
  sendPair.close();
});
