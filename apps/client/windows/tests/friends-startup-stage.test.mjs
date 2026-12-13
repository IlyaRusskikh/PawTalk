import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { createRequire } from 'node:module';
import test from 'node:test';

const require = createRequire(import.meta.url);
const { createFriendsStartupStage, prepareFriendsStartup, beginFriendsBesideCommunity,
  startFriendsBesideCommunity } = require('../electron/friends-startup-stage.cjs');
const { createFriendsSystemAccess } = require('../electron/friends-system-access.cjs');

function fixture(failChannel) {
  const handlers = new Map();
  const ipcMain = {
    handle(channel, handler) {
      if (channel === failChannel) throw new Error('registration failed');
      if (handlers.has(channel)) throw new Error('duplicate live handler');
      handlers.set(channel, handler);
    },
    removeHandler(channel) { handlers.delete(channel); },
  };
  return { ipcMain, handlers, window: new EventEmitter() };
}

test('late Friends construction failure leaves Community IPC free and no partial Friends handlers or listeners', async () => {
  const { ipcMain, handlers, window } = fixture();
  ipcMain.handle('community-connect', () => 'community');
  const stage = createFriendsStartupStage(ipcMain);
  assert.equal(stage.active(), false);
  const disposed = [];
  const candidate = await prepareFriendsStartup(stage, () => {
    stage.onAbort(() => disposed.push('first'));
    stage.listen(window, 'focus', () => {});
    for (let i = 0; i < 11; i++) stage.ipcMain.handle(`friends-${i}`, () => i);
    stage.onAbort(() => disposed.push('last'));
    throw new Error('late Friends constructor failed');
  });
  assert.equal(candidate, null);
  assert.equal(stage.active(), false);
  assert.deepEqual([...handlers.keys()], ['community-connect']);
  assert.equal(window.listenerCount('focus'), 0);
  assert.deepEqual(disposed, ['last', 'first']);
  assert.equal(handlers.get('community-connect')(), 'community');
});

test('asynchronous Friends lock initialization failure retires prepared resources before publication', async () => {
  const { ipcMain, handlers, window } = fixture();
  const stage = createFriendsStartupStage(ipcMain);
  let closed = 0;
  const candidate = await prepareFriendsStartup(stage, () => {
    stage.ipcMain.handle('friends-history-read', () => 'private');
    stage.listen(window, 'blur', () => {});
    stage.onAbort(async () => { closed++; });
    return { async initializePawLock() { throw new Error('protected storage unavailable'); } };
  });
  assert.equal(candidate, null);
  assert.equal(closed, 1);
  assert.equal(handlers.size, 0);
  assert.equal(window.listenerCount('blur'), 0);
});

test('asynchronous stock qualification cannot delay Community or publish Friends after shutdown', async () => {
  const { ipcMain, handlers } = fixture();
  let release;
  const qualification = new Promise(resolve => { release = resolve; });
  const startup = beginFriendsBesideCommunity({ ipcMain,
    registerCommunity() { ipcMain.handle('community-connect', () => 'community'); },
    async construct(stage) {
      await qualification;
      stage.ipcMain.handle('friends-history-read', () => 'private');
      return { async initializePawLock() {} };
    },
    activate() { throw new Error('aborted qualification must not activate'); },
  });
  assert.deepEqual([...handlers.keys()], ['community-connect']);
  assert.equal(handlers.get('community-connect')(), 'community');
  await startup.abort();
  release();
  assert.equal(await startup.ready, null);
  assert.deepEqual([...handlers.keys()], ['community-connect']);
});

test('commit either publishes every Friends route and listener or removes its own partial registration', async () => {
  const failed = fixture('friends-second');
  failed.ipcMain.handle('community-connect', () => 'community');
  const stage = createFriendsStartupStage(failed.ipcMain);
  stage.ipcMain.handle('friends-first', () => 'first');
  stage.ipcMain.handle('friends-second', () => 'second');
  stage.listen(failed.window, 'focus', () => {});
  assert.throws(() => stage.commit(), /registration failed/);
  assert.deepEqual([...failed.handlers.keys()], ['community-connect']);
  assert.equal(failed.window.listenerCount('focus'), 0);
  await stage.abort();

  const good = fixture();
  const ready = createFriendsStartupStage(good.ipcMain);
  let focused = 0;
  ready.ipcMain.handle('friends-history-read', () => 'private');
  ready.listen(good.window, 'focus', () => { focused++; });
  assert.equal(good.handlers.size, 0);
  assert.equal(good.window.listenerCount('focus'), 0);
  ready.commit();
  assert.equal(ready.active(), true);
  assert.equal(good.handlers.get('friends-history-read')(), 'private');
  good.window.emit('focus');
  assert.equal(focused, 1);
  await ready.abort();
  assert.equal(ready.active(), false);
  assert.equal(good.handlers.size, 0);
  assert.equal(good.window.listenerCount('focus'), 0);
});

test('retirement denies a stale IPC route even if native handler removal fails', async () => {
  const { ipcMain, handlers } = fixture();
  ipcMain.removeHandler = () => { throw new Error('native removal failed'); };
  const stage = createFriendsStartupStage(ipcMain);
  stage.ipcMain.handle('friends-history-read', () => 'private');
  stage.commit();
  assert.equal(handlers.get('friends-history-read')(), 'private');
  await stage.abort();
  assert.throws(() => handlers.get('friends-history-read')(), /Friends startup is unavailable/);
});

test('partial power monitor listener installation is rolled back during Friends preparation', () => {
  const powerMonitor = new EventEmitter();
  const originalOn = powerMonitor.on;
  powerMonitor.on = function (event, handler) {
    if (event === 'suspend') throw new Error('power monitor registration failed');
    return originalOn.call(this, event, handler);
  };
  assert.throws(() => createFriendsSystemAccess({ platform: 'win32', powerMonitor, isBound: () => false }),
    /power monitor registration failed/);
  assert.equal(powerMonitor.listenerCount('lock-screen'), 0);
  assert.equal(powerMonitor.listenerCount('unlock-screen'), 0);
});

test('Friends power monitor callbacks remain unpublished until startup commits', async () => {
  const { ipcMain } = fixture();
  const stage = createFriendsStartupStage(ipcMain);
  const powerMonitor = new EventEmitter();
  powerMonitor.getSystemIdleState = () => 'active';
  const observed = [];
  const access = createFriendsSystemAccess({ platform: 'win32', powerMonitor, isBound: () => true,
    attachListener: (event, handler) => stage.listen(powerMonitor, event, handler),
    detachListener() {}, publish: state => observed.push(state) });
  stage.onAbort(() => access.dispose());
  powerMonitor.emit('lock-screen');
  assert.equal(powerMonitor.listenerCount('lock-screen'), 0);
  assert.deepEqual(observed, []);
  stage.commit();
  powerMonitor.emit('lock-screen');
  assert.deepEqual(observed, ['locked']);
  await stage.abort();
  powerMonitor.emit('unlock-screen');
  assert.deepEqual(observed, ['locked']);
});

test('the Main startup sequence still registers Community after a late Friends failure', async () => {
  const { ipcMain, handlers, window } = fixture();
  const started = await startFriendsBesideCommunity({ ipcMain,
    construct(stage) {
      for (let i = 0; i < 11; i++) stage.ipcMain.handle(`friends-${i}`, () => i);
      stage.listen(window, 'focus', () => {});
      throw new Error('late Friends setup failed');
    },
    registerCommunity() { ipcMain.handle('community-connect', () => 'community'); },
    activate() { throw new Error('Friends cannot activate after failure'); },
  });
  assert.equal(started, null);
  assert.deepEqual([...handlers.keys()], ['community-connect']);
  assert.equal(handlers.get('community-connect')(), 'community');
  assert.equal(window.listenerCount('focus'), 0);
});

test('a failed Friends activation retires published routes while Community stays live', async () => {
  const { ipcMain, handlers } = fixture();
  const started = await startFriendsBesideCommunity({ ipcMain,
    construct(stage) {
      stage.ipcMain.handle('friends-history-read', () => 'private');
      return { async initializePawLock() {} };
    },
    registerCommunity() { ipcMain.handle('community-connect', () => 'community'); },
    activate() { throw new Error('Friends activation failed'); },
  });
  assert.equal(started, null);
  assert.deepEqual([...handlers.keys()], ['community-connect']);
});

test('Community IPC is registered while Friends protected initialization is pending', async () => {
  const { ipcMain, handlers } = fixture();
  let release;
  const pending = new Promise(resolve => { release = resolve; });
  const startup = startFriendsBesideCommunity({ ipcMain,
    construct(stage) {
      stage.ipcMain.handle('friends-history-read', () => 'private');
      return { initializePawLock: () => pending };
    },
    registerCommunity() { ipcMain.handle('community-connect', () => 'community'); },
    activate() {},
  });
  assert.equal(handlers.get('community-connect')(), 'community');
  assert.equal(handlers.has('friends-history-read'), false);
  release();
  assert.ok(await startup);
  assert.equal(handlers.get('friends-history-read')(), 'private');
});

test('a permanently pending Friends initialization returns control for Community launch without live Friends routes', async () => {
  const { ipcMain, handlers, window } = fixture();
  let closed = 0;
  const startup = beginFriendsBesideCommunity({ ipcMain,
    construct(stage) {
      stage.ipcMain.handle('friends-history-read', () => 'private');
      stage.listen(window, 'focus', () => {});
      stage.onAbort(() => { closed++; });
      return { initializePawLock: () => new Promise(() => {}) };
    },
    registerCommunity() { ipcMain.handle('community-connect', () => 'community'); },
    activate() { throw new Error('Pending Friends must never activate'); },
  });
  assert.ok(startup.ready instanceof Promise);
  assert.equal(handlers.get('community-connect')(), 'community');
  assert.equal(handlers.has('friends-history-read'), false);
  assert.equal(window.listenerCount('focus'), 0);
  await startup.abort();
  assert.equal(closed, 1);
  assert.equal(handlers.get('community-connect')(), 'community');
});

test('a Friends initialization completing after shutdown cannot publish stale routes', async () => {
  const { ipcMain, handlers } = fixture();
  let release;
  const pending = new Promise(resolve => { release = resolve; });
  let activated = false;
  const startup = beginFriendsBesideCommunity({ ipcMain,
    construct(stage) {
      stage.ipcMain.handle('friends-history-read', () => 'private');
      return { initializePawLock: () => pending };
    },
    registerCommunity() { ipcMain.handle('community-connect', () => 'community'); },
    activate() { activated = true; },
  });
  await startup.abort();
  release();
  assert.equal(await startup.ready, null);
  assert.equal(activated, false);
  assert.deepEqual([...handlers.keys()], ['community-connect']);
});
