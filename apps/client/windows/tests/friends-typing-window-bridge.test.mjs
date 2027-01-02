import assert from 'node:assert/strict';
import test from 'node:test';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { registerFriendsTypingWindowBridge } = require('../electron/friends-typing-window-bridge.cjs');
const peerId = 'a'.repeat(64);
const token = 'b'.repeat(32);
const tick = () => new Promise(resolve => setImmediate(resolve));

test('stock typing bridge registers no transport while its gate is closed', () => {
  const handlers = new Map();
  const bridge = registerFriendsTypingWindowBridge({ enabled: false,
    ipcMain: { handle(name, handler) { handlers.set(name, handler); } } });
  assert.equal(bridge.enabled, false);
  assert.equal(handlers.size, 0);
  bridge.wake({ peerId });
  bridge.revoke();
  bridge.dispose();
});

test('foreground revocation closes the live pair without removing future IPC', async () => {
  const handlers = new Map();
  const events = [];
  let closed = 0;
  let finishReceive;
  const bridge = registerFriendsTypingWindowBridge({ enabled: true,
    ipcMain: { handle(name, handler) { handlers.set(name, handler); },
      removeHandler(name) { handlers.delete(name); } },
    authorized() {}, mayRead: () => true,
    contents: { send: (...args) => events.push(args) },
    history: { withTypingAudience: async (_scope, work) =>
      work({ requireCurrent: () => true }) },
    openCurrent: async () => ({ requireCurrent: () => true, canReceive: true,
      publish: async () => {}, receiveOnce: () => new Promise(resolve => { finishReceive = resolve; }),
      close() { closed++; } }) });
  const open = handlers.get('friends-typing-window-open');
  const first = open(null, { peerId, token });
  await tick();
  assert.equal(events.some(([name, event]) => name === 'friends-typing-window-event' &&
    event.sessionId === first && event.type === 'connected'), true);
  bridge.revoke();
  finishReceive({ expiresAtMs: Date.now() + 1000 });
  await tick();
  assert.equal(closed, 1, 'revocation must close the network pair immediately');
  assert.equal(events.some(([name, event]) => name === 'friends-typing-window-event' &&
    event.sessionId === first && event.type === 'typing'), false,
  'a late receive after revocation must not reach the renderer');
  assert.equal(handlers.size, 4, 'revocation must preserve IPC for a later foreground lease');
  assert.equal(await handlers.get('friends-typing-window-publish')(null, first), false);
  const second = open(null, { peerId, token });
  await tick();
  assert.notEqual(second, first);
  bridge.dispose();
  assert.equal(closed, 2);
  assert.equal(handlers.size, 0);
});

test('typing bridge binds IPC to authorized active window and closes on dispose', async () => {
  const handlers = new Map();
  const events = [];
  let readable = true;
  let allowed = true;
  const ipcMain = { handle(name, handler) { handlers.set(name, handler); },
    removeHandler(name) { handlers.delete(name); } };
  const history = { withTypingAudience: async (scope, work) =>
    readable && scope.peerId === peerId && scope.token === token ?
      work({ requireCurrent: () => allowed && readable }) : null };
  const bridge = registerFriendsTypingWindowBridge({ enabled: true, ipcMain,
    authorized(event) { if (event !== 'trusted') throw new Error('foreign frame'); },
    mayRead: () => readable, contents: { send: (...args) => events.push(args) },
    history, openCurrent: async () => null });
  assert.equal(handlers.size, 4);
  const open = handlers.get('friends-typing-window-open');
  assert.throws(() => open('foreign', { peerId, token }), /foreign frame/);
  assert.equal(open('trusted', { peerId, token: 'wrong' }), null);
  const id = open('trusted', { peerId, token });
  await tick();
  assert.equal(typeof id, 'string');
  assert.equal(handlers.get('friends-typing-window-request')('trusted', id, true), true);
  readable = false;
  assert.equal(await handlers.get('friends-typing-window-publish')('trusted', id), false);
  assert.equal(handlers.get('friends-typing-window-close')('trusted', id), true);
  readable = true;
  allowed = false;
  bridge.wake({ peerId });
  bridge.dispose();
  assert.equal(handlers.size, 0);
  assert.equal(events.filter(([name, event]) => name === 'friends-typing-window-event' &&
    event.type === 'typing').length, 0,
    'an unqualified receive never produces a typing indication');
});
