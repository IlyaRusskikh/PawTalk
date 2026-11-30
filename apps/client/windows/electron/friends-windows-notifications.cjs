'use strict';

const profileId = /^[a-f0-9]{64}$/;
const maxActive = 12;

function createFriendsWindowsNotifications({ Notification, platform, mayShow, focusForClick, readTarget, openConversation, title, body }) {
  const active = new Map();
  let refreshing = false;
  let refreshRequested = false;
  let stateRevision = 0;

  function close(entry) {
    if (active.get(entry.key) !== entry) return;
    active.delete(entry.key);
    try { entry.notification.close(); } catch { /* OS history may already have removed it. */ }
  }

  async function activate(entry) {
    if (entry.activating || active.get(entry.key) !== entry) return;
    entry.activating = true;
    try {
      if (!await focusForClick() || active.get(entry.key) !== entry || !mayShow()) return;
      if (!await readTarget(entry.target) || active.get(entry.key) !== entry || !mayShow()) return;
      openConversation(entry.target);
    } finally {
      close(entry);
    }
  }

  async function offer(target) {
    if (platform !== 'win32' || !mayShow() ||
        ![target?.profileId, target?.peerId, target?.messageId].every(value => typeof value === 'string' && profileId.test(value)) ||
        target.profileId === target.peerId) return false;
    try {
      if (Notification?.isSupported() !== true) return false;
      const observed = stateRevision;
      const policy = await readTarget(target);
      if (observed !== stateRevision || !mayShow() || typeof policy?.silent !== 'boolean') return false;
      const key = `${target.profileId}.${target.peerId}`;
      const previous = active.get(key);
      if (previous?.target.messageId === target.messageId) return false;
      if (previous) close(previous);
      if (active.size >= maxActive) close(active.values().next().value);
      // These are static app strings. User names, text, avatars, identifiers
      // and reply actions never cross the Windows notification boundary.
      const notification = new Notification({ title: title(), body: body(), silent: policy.silent });
      const entry = { key, notification, target: { ...target }, silent: policy.silent, activating: false };
      notification.once('click', () => { void activate(entry).catch(() => {}); });
      notification.once('failed', () => close(entry));
      notification.once('show', () => {
        if (active.get(key) === entry) return;
        try { notification.close(); } catch { /* The delayed toast may already be gone. */ }
      });
      notification.on('close', details => {
        // A timed-out popup may survive in Action Center. Retain the native
        // object so marking the message read can still request its removal.
        if (details?.reason === 'userCanceled' && !entry.activating && active.get(key) === entry) active.delete(key);
      });
      active.set(key, entry);
      try { notification.show(); } catch { close(entry); return false; }
      return true;
    } catch { return false; }
  }

  async function refresh() {
    stateRevision++;
    refreshRequested = true;
    if (refreshing) return;
    refreshing = true;
    try {
      while (refreshRequested) {
        refreshRequested = false;
        for (const entry of [...active.values()]) {
          if (!mayShow()) return;
          const policy = await readTarget(entry.target).catch(() => null);
          if (!mayShow()) return;
          if (!policy || policy.silent !== entry.silent) close(entry);
        }
      }
    } finally { refreshing = false; }
  }

  function clear() {
    stateRevision++;
    for (const entry of [...active.values()]) close(entry);
  }

  return Object.freeze({ offer, refresh, clear });
}

module.exports = { createFriendsWindowsNotifications };
