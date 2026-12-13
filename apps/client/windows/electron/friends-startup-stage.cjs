'use strict';

// Friends may be unavailable without taking Community down. Construct its
// services before publishing any IPC handler or window listener. A failed
// construction can then retire its resources without leaving a half-live API.
function createFriendsStartupStage(ipcMain) {
  if (!ipcMain || typeof ipcMain.handle !== 'function' || typeof ipcMain.removeHandler !== 'function') {
    throw new Error('Friends IPC registration is unavailable');
  }
  const handlers = new Map();
  const listeners = [];
  const cleanup = [];
  const publishedHandlers = [];
  const publishedListeners = [];
  let state = 'preparing';

  function preparing() {
    if (state !== 'preparing') throw new Error('Friends startup is closed');
  }

  const stagedIPC = Object.freeze({
    handle(channel, handler) {
      preparing();
      if (typeof channel !== 'string' || !channel || typeof handler !== 'function' || handlers.has(channel)) {
        throw new Error('Invalid or duplicate Friends IPC handler');
      }
      handlers.set(channel, (...args) => {
        if (state !== 'active') throw new Error('Friends startup is unavailable');
        return handler(...args);
      });
    },
  });

  function retirePublished() {
    for (const [emitter, event, handler] of publishedListeners.splice(0).reverse()) {
      try { emitter.removeListener(event, handler); } catch { /* Revoked wrapper stays inert. */ }
    }
    for (const channel of publishedHandlers.splice(0).reverse()) {
      try { ipcMain.removeHandler(channel); } catch { /* Revoked wrapper stays inert. */ }
    }
  }

  async function abort() {
    if (state === 'aborted') return;
    state = 'aborted';
    retirePublished();
    handlers.clear();
    listeners.length = 0;
    for (const dispose of cleanup.splice(0).reverse()) {
      try { await dispose(); } catch { /* Continue retiring the remaining Friends resources. */ }
    }
  }

  return Object.freeze({
    ipcMain: stagedIPC,
    active: () => state === 'active',
    assertPreparing: preparing,
    listen(emitter, event, handler) {
      preparing();
      if (!emitter || typeof emitter.on !== 'function' || typeof emitter.removeListener !== 'function' ||
          typeof event !== 'string' || typeof handler !== 'function') throw new Error('Invalid Friends listener');
      listeners.push([emitter, event, (...args) => {
        if (state === 'active') handler(...args);
      }]);
    },
    onAbort(dispose) {
      preparing();
      if (typeof dispose !== 'function') throw new Error('Invalid Friends cleanup');
      cleanup.push(dispose);
    },
    commit() {
      preparing();
      try {
        for (const [channel, handler] of handlers) {
          ipcMain.handle(channel, handler);
          publishedHandlers.push(channel);
        }
        for (const [emitter, event, handler] of listeners) {
          emitter.on(event, handler);
          publishedListeners.push([emitter, event, handler]);
        }
        state = 'active';
      } catch (error) {
        retirePublished();
        throw error;
      }
    },
    abort,
  });
}

async function prepareFriendsStartup(stage, construct) {
  try {
    const candidate = await construct();
    if (!candidate || typeof candidate.initializePawLock !== 'function') throw new Error('Friends startup is incomplete');
    await candidate.initializePawLock();
    return candidate;
  } catch {
    await stage.abort();
    return null;
  }
}

function beginFriendsBesideCommunity({ ipcMain, construct, registerCommunity, activate }) {
  // Community must be available even while protected Friends initialization awaits OS storage.
  registerCommunity();
  let stage;
  const ready = (async () => {
    let candidate;
    try {
      stage = createFriendsStartupStage(ipcMain);
      candidate = await prepareFriendsStartup(stage, () => construct(stage));
      if (!candidate) return null;
      stage.commit();
      activate(candidate);
      return candidate;
    } catch {
      await stage?.abort();
      return null;
    }
  })();
  return Object.freeze({ ready, abort: () => stage?.abort() });
}

async function startFriendsBesideCommunity(options) { return beginFriendsBesideCommunity(options).ready; }

module.exports = { createFriendsStartupStage, prepareFriendsStartup, beginFriendsBesideCommunity, startFriendsBesideCommunity };
