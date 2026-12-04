'use strict';

const profileId = /^[a-f0-9]{64}$/;
const maxActive = 12;

function createFriendsWindowsNotifications({ Notification, platform, mayShow, focusForClick, readTarget, openConversation, markRead, title, body, markReadLabel }) {
  const active = new Map();
  let refreshing = false;
  let refreshRequested = false;
  let stateRevision = 0;

  function close(entry) {
    if (active.get(entry.key) !== entry) return;
    active.delete(entry.key);
    try { entry.notification.close(); } catch { /* OS history may already have removed it. */ }
  }

  function capabilities() {
    let available = false;
    try { available = platform === 'win32' && Notification?.isSupported() === true; } catch { /* Runtime can decline notification support. */ }
    return { available, markRead: available && typeof markRead === 'function' && typeof markReadLabel === 'function' &&
      'actions' in (Notification.prototype ?? {}) };
  }

  async function activate(entry, marking = false) {
    if (entry.activating || active.get(entry.key) !== entry) return;
    entry.activating = true;
    const current = () => active.get(entry.key) === entry && mayShow();
    try {
      if (marking) {
        if (entry.canMarkRead && current()) await markRead(entry.target, current);
      } else {
        if (!await focusForClick() || !current() || !await readTarget(entry.target) || !current()) return;
        openConversation(entry.target);
      }
    } finally {
      close(entry);
    }
  }

  async function offer(target) {
    if (platform !== 'win32' || !mayShow() ||
        ![target?.profileId, target?.peerId, target?.messageId].every(value => typeof value === 'string' && profileId.test(value)) ||
        target.profileId === target.peerId) return false;
    try {
      const support = capabilities();
      if (!support.available) return false;
      const observed = stateRevision;
      const policy = await readTarget(target);
      if (observed !== stateRevision || !mayShow() || typeof policy?.silent !== 'boolean') return false;
      const key = `${target.profileId}.${target.peerId}`;
      const previous = active.get(key);
      if (previous?.target.messageId === target.messageId) return false;
      if (target.kind === 'attachment' && typeof target.groupId === 'string' && profileId.test(target.groupId) &&
          previous?.target.kind === 'attachment' && previous.target.groupId === target.groupId &&
          previous.target.friendSinceMs === target.friendSinceMs && previous.target.pairRevision === target.pairRevision) {
        const previousPolicy = await readTarget(previous.target);
        if (observed !== stateRevision || !mayShow() || active.get(key) !== previous) return false;
        if (previousPolicy?.silent === policy.silent && previous.silent === policy.silent) return false;
      }
      if (previous) close(previous);
      if (active.size >= maxActive) close(active.values().next().value);
      // Only app strings and the generic action label cross into Windows.
      const canMarkRead = support.markRead && policy.canMarkRead === true;
      const notification = new Notification({ title: title(), body: body(), silent: policy.silent,
        ...(canMarkRead && { actions: [{ type: 'button', text: markReadLabel() }] }) });
      const entry = { key, notification, target: { ...target }, silent: policy.silent, canMarkRead, activating: false };
      notification.once('click', () => { void activate(entry).catch(() => {}); });
      if (canMarkRead) notification.on('action', details => {
        if (details?.actionIndex === 0 && details.selectionIndex === -1) void activate(entry, true).catch(() => {});
      });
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
          if (!policy || policy.silent !== entry.silent || (entry.canMarkRead && policy.canMarkRead !== true)) close(entry);
        }
      }
    } finally { refreshing = false; }
  }

  function clear() {
    stateRevision++;
    for (const entry of [...active.values()]) close(entry);
  }

  return Object.freeze({ offer, refresh, clear, capabilities });
}

module.exports = { createFriendsWindowsNotifications };
