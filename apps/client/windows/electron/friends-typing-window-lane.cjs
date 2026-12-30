'use strict';

const { randomBytes } = require('node:crypto');

const hex64 = /^[a-f0-9]{64}$/;
const hex32 = /^[a-f0-9]{32}$/;

// Main-process foreground lane. Its opener must qualify the exact bilateral
// route and separate Signal session; this layer only binds an opaque renderer
// subscription to the currently open protected conversation.
function createFriendsTypingWindowLane({ history, openCurrent, publishEvent, enabled = false,
  now = Date.now, retryDelayMs = 1000 }) {
  if (typeof history?.withTypingAudience !== 'function' || typeof openCurrent !== 'function' ||
      typeof publishEvent !== 'function' || typeof now !== 'function' ||
      !Number.isSafeInteger(retryDelayMs) || retryDelayMs < 100 || retryDelayMs > 5000) {
    throw new Error('Invalid Friends typing window lane');
  }
  let active;
  const requestLifetimeMs = 5000;
  // An authenticated control may arrive while ordinary traffic still owns the
  // priority fence. Retry that discovery briefly, then wait for a new control
  // or local typing request instead of polling indefinitely.
  const controlDiscoveryMs = 10_000;
  function requested(entry) { return entry.requestedUntil > now(); }
  function discovering(entry) { return entry.discoveryUntil > now(); }
  function recovering(entry) { return entry.recoveryUntil > now(); }
  function current(entry) {
    return enabled && active === entry && !entry.controller.signal.aborted &&
      entry.audience?.requireCurrent?.() === true;
  }
  function retry(entry) {
    if (!current(entry)) return close(entry);
    clearTimeout(entry.timer);
    entry.timer = setTimeout(() => wake(), retryDelayMs);
  }
  function retryReceive(entry) {
    if (entry.recoveryUntil === 0) entry.recoveryUntil = now() + controlDiscoveryMs;
    if (entry.recoveryUntil > now()) retry(entry);
  }
  function close(entry) {
    if (active !== entry) return;
    active = undefined;
    entry.controller.abort();
    clearTimeout(entry.timer);
    clearTimeout(entry.modeTimer);
    entry.pair?.close();
    publishEvent({ sessionId: entry.id, type: 'closed' });
  }
  async function receive(entry, pair) {
    while (current(entry) && entry.pair === pair && pair.requireCurrent() === true) {
      try {
        const result = await pair.receiveOnce();
        if (!current(entry) || entry.pair !== pair || pair.requireCurrent() !== true) return;
        if (!Number.isSafeInteger(result?.expiresAtMs) || result.expiresAtMs <= now() ||
            result.expiresAtMs > now() + 5000) {
          entry.pair = undefined;
          pair.close();
          retryReceive(entry);
          return;
        }
        entry.recoveryUntil = 0;
        publishEvent({ sessionId: entry.id, type: 'typing', expiresAtMs: result.expiresAtMs });
      } catch {
        if (current(entry) && entry.pair === pair) {
          entry.pair = undefined;
          pair.close();
          retryReceive(entry);
        }
        return;
      }
    }
  }
  async function refresh(entry) {
    if (!enabled || active !== entry || entry.controller.signal.aborted || entry.busy || entry.pair) return;
    entry.busy = true;
    try {
      const result = await history.withTypingAudience({ peerId: entry.peerId, token: entry.token },
        async audience => {
          if (active !== entry || entry.controller.signal.aborted || audience.requireCurrent() !== true) return null;
          entry.audience = audience;
          return openCurrent({ audience, signal: entry.controller.signal, requested: requested(entry) });
        });
      if (!current(entry) || !result) {
        result?.close?.();
        if (!current(entry)) close(entry);
        else if (requested(entry) || discovering(entry) || recovering(entry)) retry(entry);
        return;
      }
      if (typeof result.publish !== 'function' || typeof result.receiveOnce !== 'function' ||
          typeof result.requireCurrent !== 'function' || typeof result.close !== 'function' ||
          result.requireCurrent() !== true) {
        result.close?.();
        return;
      }
      entry.pair = result;
      publishEvent({ sessionId: entry.id, type: 'connected' });
      if (result.canReceive !== false) void receive(entry, result);
    } catch {
      if (!current(entry)) close(entry);
      else if (requested(entry) || discovering(entry) || recovering(entry)) retry(entry);
    } finally {
      entry.busy = false;
      if (entry.wakePending && current(entry)) {
        entry.wakePending = false;
        queueMicrotask(() => void refresh(entry));
      }
    }
  }
  function wake(notification) {
    const entry = active;
    if (!entry || (notification && notification.peerId !== entry.peerId)) return;
    if (notification) {
      entry.discoveryUntil = now() + controlDiscoveryMs;
      entry.recoveryUntil = 0;
    }
    if (entry.audience && !current(entry)) return close(entry);
    if (entry.pair) {
      const pairCurrent = entry.pair.requireCurrent?.() === true;
      if (pairCurrent && entry.pair.canSend === true && entry.pair.canReceive === true) return;
      const needsDirection = requested(entry) ? entry.pair.canSend !== true :
        entry.pair.canReceive !== true;
      if (!notification && !needsDirection && pairCurrent) return;
      entry.pair.close();
      entry.pair = undefined;
    }
    clearTimeout(entry.timer);
    if (entry.busy) entry.wakePending = true;
    else void refresh(entry);
  }
  return Object.freeze({
    open(request) {
      if (!enabled || !hex64.test(request?.peerId ?? '') || !hex32.test(request?.token ?? '')) return null;
      if (active) close(active);
      const entry = { id: randomBytes(16).toString('hex'), peerId: request.peerId,
        token: request.token, controller: new AbortController(), requestedUntil: 0,
        discoveryUntil: 0, recoveryUntil: 0, busy: false, wakePending: false };
      active = entry;
      wake();
      return entry.id;
    },
    request(sessionId, nonempty = true) {
      const entry = active;
      if (!entry || sessionId !== entry.id || entry.controller.signal.aborted ||
          (entry.audience && !current(entry))) return false;
      entry.requestedUntil = nonempty ? now() + requestLifetimeMs : 0;
      clearTimeout(entry.modeTimer);
      if (nonempty) entry.modeTimer = setTimeout(() => wake(), requestLifetimeMs);
      if (entry.pair && (nonempty ? entry.pair.canSend !== true : entry.pair.canReceive !== true)) wake();
      else if (nonempty && !entry.pair) wake();
      return true;
    },
    async publish(sessionId) {
      const entry = active;
      if (!entry || sessionId !== entry.id || !current(entry) || entry.pair?.canSend === false ||
          entry.pair?.requireCurrent() !== true) return false;
      const pair = entry.pair;
      try { await pair.publish(); return current(entry) && entry.pair === pair && pair.requireCurrent() === true; }
      catch { return false; }
    },
    close(sessionId) {
      if (active?.id !== sessionId) return false;
      close(active);
      return true;
    },
    wake,
    dispose() { if (active) close(active); },
  });
}

module.exports = { createFriendsTypingWindowLane };
