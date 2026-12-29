import assert from 'node:assert/strict';
import test from 'node:test';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { createFriendsTypingConversationDriver } = require('../electron/friends-typing-conversation-driver.cjs');
const id = c => c.repeat(64);
const localProfile = id('a');
const peerProfile = id('b');
const localDevice = id('c');
const peerDevice = id('d');
const episode = id('e');
const route = { relayId: id('f'), generationId: id('1') };
const pin = Buffer.alloc(33, 5).toString('base64url');
const scope = (base, sessionId) => ({ sessionId, ...base });

function fixture(qualify = async () => true) {
  let allowed = true;
  let idle = true;
  let send;
  let receive;
  const actions = [];
  const audience = { profileId: localProfile, peerId: peerProfile, episodeId: episode,
    storage: { transaction: work => work({}) }, requireCurrent: () => allowed };
  const selection = { route, localDeviceId: localDevice, peerDeviceId: peerDevice };
  const lease = { context: { route }, pin, requireCurrent: () => allowed };
  class PublicKey {
    constructor(bytes) { this.bytes = bytes; }
    static deserialize(bytes) { return new PublicKey(bytes); }
    serialize() { return this.bytes; }
  }
  const direct = { typingRoutes: { list: () => [selection], acquire: async () => lease } };
  const driver = createFriendsTypingConversationDriver({ api: { PublicKey }, direct,
    ordinaryIdle: () => idle, qualifyOrdinaryIdle: qualify,
    readLocal: async () => ({ registrationId: 7 }),
    readInitiation: async (_tx, base) => base.senderProfileId === localProfile ? send : receive,
    readProgress: async (_tx, current) => current.sessionId === id('2') ?
      { offerIn: false, offerOut: true, response: true, mutualDigest: null } :
      { offerIn: true, confirm: false, mutualDigest: id('4') },
    start: async options => { actions.push(['start', options.baseScope]); },
    stock: options => ({ advance: async phase => { actions.push([phase, options.scope]); } }),
    openQualified: async options => {
      actions.push(['qualified', options.scope]);
      return { scope: options.scope, direction: options.scope.senderProfileId === localProfile ? 'send' : 'receive',
        requireCurrent: () => allowed, close() {}, publish: async () => true,
        receiveOnce: async () => ({ expiresAtMs: Date.now() + 1000 }) };
    } });
  return { driver, audience, direct, actions, selection,
    setSend(value) { send = value; }, setReceive(value) { receive = value; },
    revoke() { allowed = false; }, busy() { idle = false; } };
}

test('typing driver creates control only for an exact active foreground request', async () => {
  const f = fixture();
  const signal = new AbortController().signal;
  assert.equal(await f.driver.openCurrent({ audience: f.audience, signal, requested: false }), null);
  assert.deepEqual(f.actions, []);
  assert.equal(await f.driver.openCurrent({ audience: f.audience, signal, requested: true }), null);
  assert.equal(f.actions[0][0], 'start');
  assert.equal(f.actions[0][1].conversationId, episode);
  f.busy();
  await f.driver.openCurrent({ audience: f.audience, signal, requested: true });
  assert.equal(f.actions.length, 1, 'ordinary DM activity prevents control traffic');
  f.revoke();
  await f.driver.openCurrent({ audience: f.audience, signal, requested: true });
  assert.equal(f.actions.length, 1);
});

test('ordinary-priority qualification must finish before any route or control work', async () => {
  let finish;
  const f = fixture(() => new Promise(resolve => { finish = resolve; }));
  const pending = f.driver.openCurrent({ audience: f.audience,
    signal: new AbortController().signal, requested: true });
  f.revoke();
  finish(true);
  assert.equal(await pending, null);
  assert.deepEqual(f.actions, []);
  const denied = fixture(async () => false);
  assert.equal(await denied.driver.openCurrent({ audience: denied.audience,
    signal: new AbortController().signal, requested: true }), null);
  assert.deepEqual(denied.actions, []);
});

test('ordinary work beginning during route acquisition prevents setup and pulse exposure', async () => {
  const f = fixture();
  const entered = Promise.withResolvers();
  const release = Promise.withResolvers();
  const acquire = f.direct.typingRoutes.acquire;
  f.direct.typingRoutes.acquire = async (...args) => {
    entered.resolve();
    await release.promise;
    return acquire(...args);
  };
  const pending = f.driver.openCurrent({ audience: f.audience,
    signal: new AbortController().signal, requested: true });
  await entered.promise;
  f.busy();
  release.resolve();
  assert.equal(await pending, null);
  assert.deepEqual(f.actions, []);
});

test('typing driver advances one exact protected phase and does not infer mutuality', async () => {
  const f = fixture();
  const receiveBase = { conversationId: episode, ...route, senderProfileId: peerProfile,
    senderDeviceId: peerDevice, recipientProfileId: localProfile, recipientDeviceId: localDevice };
  f.setReceive(scope(receiveBase, id('2')));
  assert.equal(await f.driver.openCurrent({ audience: f.audience,
    signal: new AbortController().signal, requested: false }), null);
  assert.deepEqual(f.actions.map(([action]) => action), ['response']);
});

test('typing driver exposes only a qualified direction and refuses ambiguous device fanout', async () => {
  const f = fixture();
  const sendBase = { conversationId: episode, ...route, senderProfileId: localProfile,
    senderDeviceId: localDevice, recipientProfileId: peerProfile, recipientDeviceId: peerDevice };
  f.setSend(scope(sendBase, id('3')));
  const pair = await f.driver.openCurrent({ audience: f.audience,
    signal: new AbortController().signal, requested: true });
  assert.equal(pair.canSend, true);
  assert.equal(pair.canReceive, false);
  assert.deepEqual(f.actions.map(([action]) => action), ['qualified']);
  pair.close();
  f.direct.typingRoutes.list = () => [f.selection, f.selection];
  assert.equal(await f.driver.openCurrent({ audience: f.audience,
    signal: new AbortController().signal, requested: true }), null);
  assert.equal(f.actions.length, 1);
});

test('one foreground mode never opens both qualified HTTPS directions', async () => {
  const f = fixture();
  const sendBase = { conversationId: episode, ...route, senderProfileId: localProfile,
    senderDeviceId: localDevice, recipientProfileId: peerProfile, recipientDeviceId: peerDevice };
  const receiveBase = { conversationId: episode, ...route, senderProfileId: peerProfile,
    senderDeviceId: peerDevice, recipientProfileId: localProfile, recipientDeviceId: localDevice };
  f.setSend(scope(sendBase, id('3')));
  f.setReceive(scope(receiveBase, id('5')));
  const signal = new AbortController().signal;
  const sending = await f.driver.openCurrent({ audience: f.audience, signal, requested: true });
  assert.equal(sending.canSend, true);
  assert.equal(sending.canReceive, false);
  assert.deepEqual(f.actions.map(([, value]) => value.senderProfileId), [localProfile]);
  sending.close();
  f.actions.length = 0;
  const waiting = await f.driver.openCurrent({ audience: f.audience, signal, requested: false });
  assert.equal(waiting.canSend, false);
  assert.equal(waiting.canReceive, true);
  assert.deepEqual(f.actions.map(([, value]) => value.senderProfileId), [peerProfile]);
  waiting.close();
});
