'use strict';

const { createFriendsTypingWindowLane } = require('./friends-typing-window-lane.cjs');

const channels = ['friends-typing-window-open', 'friends-typing-window-request',
  'friends-typing-window-publish', 'friends-typing-window-close'];

// This bridge is deliberately inert unless its caller has qualified the
// native Signal, protected-store, HTTPS mux and installed-client gates.
function registerFriendsTypingWindowBridge({ ipcMain, authorized, mayRead, contents,
  history, openCurrent, enabled = false }) {
  if (!enabled) return Object.freeze({ enabled: false, wake() {}, revoke() {}, dispose() {} });
  if (typeof ipcMain?.handle !== 'function' || typeof ipcMain?.removeHandler !== 'function' ||
      typeof authorized !== 'function' || typeof mayRead !== 'function' ||
      typeof contents?.send !== 'function') throw new Error('Typing window bridge unavailable');
  const lane = createFriendsTypingWindowLane({ history, openCurrent, enabled: true,
    publishEvent(event) {
      if (!mayRead() || contents.isDestroyed?.() === true) return;
      try { contents.send('friends-typing-window-event', event); }
      catch { /* A replaced renderer cannot retain a typing subscription. */ }
    } });
  function permitted(event) { authorized(event); return mayRead() === true; }
  const handlers = [
    (event, request) => permitted(event) ? lane.open(request) : null,
    (event, sessionId, nonempty) => permitted(event) && lane.request(sessionId, nonempty === true),
    (event, sessionId) => permitted(event) ? lane.publish(sessionId) : false,
    (event, sessionId) => { authorized(event); return lane.close(sessionId); },
  ];
  for (let index = 0; index < channels.length; index++) ipcMain.handle(channels[index], handlers[index]);
  let disposed = false;
  return Object.freeze({ enabled: true,
    wake(notification) {
      if (disposed) return;
      if (mayRead() !== true) lane.dispose();
      else lane.wake(notification);
    },
    revoke() { if (!disposed) lane.dispose(); },
    dispose() {
      if (disposed) return;
      disposed = true;
      lane.dispose();
      for (const channel of channels) ipcMain.removeHandler(channel);
    } });
}

module.exports = { registerFriendsTypingWindowBridge };
