'use strict';

const { randomInt } = require('node:crypto');
const { createDMRelayWork } = require('../../../../shared/dm-relay-work.mjs');
const { planDMRetry } = require('../../../../shared/dm-retry.mjs');
const { processRelayInboxPage } = require('./dm-relay-delivery.cjs');

const maxActive = 2;
const maxRoutes = 16;
const attemptLimitMs = 10_000;
const maxRetryDelayMs = 30_000;
const hexID = /^[a-f0-9]{64}$/;

function validTick(tick) {
  return Number.isSafeInteger(tick) && tick >= 0;
}

// Main supplies verified routes and replaces the snapshot on revocation,
// profile change or loss of foreground authority. Reuse a route ID and open
// callback only for the same pin, roster and authorization generation. Open
// and peer resolution must honor cancellation and settle before teardown.
function createRelayInboxWorker({ local, resolvePeer, processPage = processRelayInboxPage, mayRead = () => true, onTextCommitted,
  nowMs = () => Math.floor(performance.now()), idleDelayMs = 5000, pageDelayMs = 100 }) {
  if (![local?.profileId, local?.deviceId].every(id => typeof id === 'string' && hexID.test(id)) ||
      typeof mayRead !== 'function' || typeof resolvePeer !== 'function' || typeof processPage !== 'function' ||
      ![idleDelayMs, pageDelayMs].every(delay => Number.isSafeInteger(delay) && delay > 0)) {
    throw new TypeError('Invalid Relay inbox worker profile or timing');
  }
  const receivingDevice = Object.freeze({ profileId: local.profileId, deviceId: local.deviceId });
  const work = createDMRelayWork({ maxActive, maxTracked: maxRoutes + maxActive, nowMs });
  const running = new Map();
  let routes = new Map();
  let serial = 0;
  let timer;
  let stopped = false;
  let nextRequestedWake = 0;

  function disconnect(route) {
    const inbox = route.inbox;
    route.inbox = null;
    route.cursor = null;
    inbox?.close();
  }

  function revoke(route) {
    route.active?.controller.abort();
    disconnect(route);
  }

  function schedule() {
    clearTimeout(timer);
    if (stopped || !mayRead()) return;
    const now = nowMs();
    let wakeAt = Infinity;
    for (const route of routes.values()) {
      wakeAt = Math.min(wakeAt, route.expiresAtMs);
      if (route.active && !route.active.controller.signal.aborted) {
        wakeAt = Math.min(wakeAt, route.active.deadline);
      } else if (!route.active && running.size < maxActive) {
        wakeAt = Math.min(wakeAt, route.dueAtMs);
      }
    }
    if (wakeAt !== Infinity) {
      timer = setTimeout(pump, Math.min(2_147_483_647, Math.max(0, wakeAt - now)));
    }
  }

  function replaceRoutes(snapshot) {
    if (stopped || !mayRead()) return false;
    const admitted = new Map();
    const now = nowMs();
    const bounded = Array.isArray(snapshot) && snapshot.length <= maxRoutes;
    for (const value of bounded ? snapshot : []) {
      const { id, expiresAtMs, open } = value ?? {};
      if (typeof id !== 'string' || id.length === 0 || id.length > 160) continue;
      if (admitted.has(id) || !validTick(expiresAtMs) || expiresAtMs <= now || typeof open !== 'function') {
        admitted.set(id, null);
        continue;
      }
      const previous = routes.get(id);
      const route = previous?.open === open && previous.expiresAtMs > now
        ? previous
        : { key: String(++serial), open, inbox: null, cursor: null, dueAtMs: now, failures: 0 };
      route.expiresAtMs = expiresAtMs;
      admitted.set(id, route);
    }
    for (const [id, previous] of routes) {
      if (admitted.get(id) !== previous) revoke(previous);
    }
    routes = new Map([...admitted].filter(([, route]) => route));
    schedule();
    return bounded;
  }

  function wake() {
    if (stopped || !mayRead()) return;
    const now = nowMs();
    if (now < nextRequestedWake) return;
    nextRequestedWake = now + Math.min(1000, idleDelayMs);
    for (const route of routes.values()) {
      if (route.failures > 0) continue;
      if (route.active || route.cursor !== null) route.wakeAfterSweep = true;
      else route.dueAtMs = Math.min(route.dueAtMs, now);
    }
    schedule();
  }

  function invalidate(leases) {
    for (const lease of leases) {
      const run = running.get(lease);
      if (run) revoke(run.route);
    }
  }

  function pump() {
    if (stopped || !mayRead()) return;
    const now = nowMs();
    const snapshot = [];
    const byKey = new Map();
    for (const [id, route] of routes) {
      if (route.expiresAtMs <= now) {
        revoke(route);
        routes.delete(id);
        continue;
      }
      if (route.active?.deadline <= now) revoke(route);
      snapshot.push({ id: route.key, dueAtMs: route.dueAtMs, expiresAtMs: route.expiresAtMs });
      byKey.set(route.key, route);
    }
    invalidate(work.replaceSnapshot(snapshot).invalidated);
    while (true) {
      const { lease, invalidated } = work.claim();
      invalidate(invalidated);
      if (!lease) break;
      const route = byKey.get(lease.relayId);
      const run = {
        route, lease, controller: new AbortController(),
        deadline: Math.min(lease.expiresAtMs, nowMs() + attemptLimitMs),
      };
      running.set(lease, run);
      route.active = run;
      run.done = runPage(run);
    }
    schedule();
  }

  async function runPage({ route, lease, controller, deadline }) {
    const { signal } = controller;
    const mayProceed = () => !signal.aborted && mayRead() && work.isCurrent(lease) &&
      nowMs() < Math.min(deadline, route.expiresAtMs);
    try {
      if (!mayProceed()) throw new Error('Relay inbox lease expired');
      if (!route.inbox) {
        const inbox = await route.open(signal);
        if (!mayProceed()) {
          inbox.close();
          throw new Error('Relay inbox lease expired');
        }
        route.inbox = inbox;
      }
      const page = await processPage({ inbox: route.inbox, local: receivingDevice,
        cursor: route.cursor, resolvePeer, signal, mayProceed, onTextCommitted });
      if (mayProceed()) {
        route.cursor = page.nextCursor;
        route.failures = 0;
        const wait = route.cursor === null && !route.wakeAfterSweep ? idleDelayMs : pageDelayMs;
        if (route.cursor === null) route.wakeAfterSweep = false;
        route.dueAtMs = nowMs() + wait;
      } else {
        disconnect(route);
        route.dueAtMs = nowMs() + idleDelayMs;
      }
    } catch {
      disconnect(route);
      const now = nowMs();
      const retry = planDMRetry({ failedAttemptIndex: route.failures, maxAttempts: 5,
        baseDelayMs: Math.min(idleDelayMs, maxRetryDelayMs), maxDelayMs: maxRetryDelayMs,
        nowMs: now, expiresAtMs: route.expiresAtMs, random: randomInt(1_000_000) / 1_000_000,
        retryable: !stopped });
      if (retry.state === 'scheduled') {
        route.failures++;
        route.dueAtMs = retry.retryAtMs;
      } else {
        route.failures = 0;
        route.dueAtMs = now + maxRetryDelayMs;
      }
    } finally {
      route.active = null;
      work.release(lease);
      running.delete(lease);
      schedule();
    }
  }

  async function stop() {
    if (!stopped) {
      stopped = true;
      clearTimeout(timer);
      for (const route of routes.values()) revoke(route);
      routes.clear();
    }
    await Promise.allSettled([...running.values()].map(run => run.done));
  }

  return Object.freeze({ replaceRoutes, wake, stop });
}

module.exports = { createRelayInboxWorker };
