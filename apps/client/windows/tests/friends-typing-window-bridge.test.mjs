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
  bridge.dispose();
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
