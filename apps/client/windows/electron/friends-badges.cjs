'use strict';

const refreshIntervalMs = 15_000;
const maximumBadgeCount = 100;

function validateSnapshot(snapshot) {
  if (snapshot === null) return null;
  const { unreadMessages, incomingRequests, expiresAtMs, activityRevision } = snapshot;
  if (![unreadMessages, incomingRequests].every(count =>
    Number.isInteger(count) && count >= 0 && count <= maximumBadgeCount) ||
    (incomingRequests === 0 ? expiresAtMs !== null : !Number.isSafeInteger(expiresAtMs) || expiresAtMs <= 0) ||
    (activityRevision !== undefined && (!Number.isSafeInteger(activityRevision) || activityRevision < 0))) {
    throw new Error('Invalid Friends badge snapshot');
  }
  return { counts: { unreadMessages, incomingRequests }, expiresAtMs, activityRevision };
}

function createFriendsBadgeMonitor({ mayRead, readSnapshot, publish, onActivityChanged, now = Date.now }) {
  let snapshot = null;
  let lastActivityRevision = 0;
  let generation = 0;
  let timer;
  let pending = false;
  let running = false;

  function permitted() {
    try { return mayRead() === true; } catch { return false; }
  }

  function replace(next) {
    const previous = snapshot?.counts;
    snapshot = next;
    const counts = next?.counts;
    if (counts?.unreadMessages !== previous?.unreadMessages || counts?.incomingRequests !== previous?.incomingRequests) {
      publish(counts ?? null);
    }
    if (next?.activityRevision > lastActivityRevision) {
      lastActivityRevision = next.activityRevision;
      onActivityChanged?.();
    }
  }

  function expired(value) {
    return value?.expiresAtMs != null && value.expiresAtMs <= now();
  }

  function clear() {
    generation++;
    pending = false;
    lastActivityRevision = 0;
    clearTimeout(timer);
    replace(null);
  }

  function refresh() {
    clearTimeout(timer);
    if (!permitted()) return clear();
    if (expired(snapshot)) replace(null);
    generation++;
    pending = true;
    if (!running) void read();
  }

  async function read() {
    running = true;
    pending = false;
    const revision = generation;
    const canRead = () => generation === revision && permitted();
    try {
      const result = validateSnapshot(await readSnapshot(canRead));
      if (canRead()) replace(expired(result) ? null : result);
    } catch {
      if (generation === revision) replace(null);
    } finally {
      running = false;
      if (pending) {
        if (permitted()) void read();
        else clear();
      } else if (generation === revision && permitted()) {
        const delay = snapshot?.expiresAtMs == null ? refreshIntervalMs :
          Math.min(refreshIntervalMs, Math.max(1, snapshot.expiresAtMs - now()));
        timer = setTimeout(refresh, delay);
        timer.unref?.();
      } else if (generation === revision) {
        clear();
      }
    }
  }

  return Object.freeze({
    refresh,
    clear,
    get: () => permitted() && !expired(snapshot) ? snapshot?.counts ?? null : null,
  });
}

function registerFriendsBadgeIPC({ ipcMain, authorized, badges }) {
  ipcMain.handle('friends-badges-get', (event, ...args) => {
    authorized(event);
    if (args.length) throw new Error('FRIENDS_BADGES_INVALID_INPUT');
    return badges.get();
  });
}

module.exports = { createFriendsBadgeMonitor, registerFriendsBadgeIPC };
