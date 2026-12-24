'use strict';

const { randomInt } = require('node:crypto');
const { createDMRelayWork } = require('../../../../shared/dm-relay-work.mjs');
const { planDMRetry } = require('../../../../shared/dm-retry.mjs');
const { processRelayInboxPage } = require('./dm-relay-delivery.cjs');
const { maxFriendsDirectRoutes } = require('./friends-consent-revocations.cjs');
const { maxTemporaryFriendsConsents } = require('./friends-temporary-consent.cjs');

const maxActive = 2;
const maxRouteGroups = maxFriendsDirectRoutes + maxTemporaryFriendsConsents;
const attemptLimitMs = 10_000;
const sweepLeaseMs = 30_000;
const pagesBeforeRotation = 4;
const maxRetryDelayMs = 30_000;
const hexID = /^[a-f0-9]{64}$/;

function validTick(tick) {
  return Number.isSafeInteger(tick) && tick >= 0;
}

function readSelection(value, now) {
  const { relayId, generationId, senderId, senderDeviceId, envelopeId, expiresAtMs, packetDigest } = value ?? {};
  if (![relayId, generationId, senderId, senderDeviceId, envelopeId, packetDigest].every(id => typeof id === 'string' && hexID.test(id)) ||
      !validTick(now) || !validTick(expiresAtMs) || expiresAtMs <= now) return null;
  return Object.freeze({ relayId, generationId, senderId, senderDeviceId, envelopeId, expiresAtMs, packetDigest });
}

// Main supplies verified routes and replaces the snapshot on revocation,
// profile change or loss of foreground authority. Reuse a route ID and open
// callback only for the same pin, roster and authorization generation. Open
// and peer resolution must honor cancellation and settle before teardown.
function createRelayInboxWorker({ local, resolvePeer, processPage = processRelayInboxPage, mayRead = () => true, onTextCommitted,
  onSelectedAttempt, nowMs = () => Math.floor(performance.now()), wallTimeMs = Date.now, idleDelayMs = 5000, pageDelayMs = 100 }) {
  if (![local?.profileId, local?.deviceId].every(id => typeof id === 'string' && hexID.test(id)) ||
      typeof mayRead !== 'function' || typeof resolvePeer !== 'function' || typeof processPage !== 'function' || typeof wallTimeMs !== 'function' ||
      (onSelectedAttempt !== undefined && typeof onSelectedAttempt !== 'function') ||
      ![idleDelayMs, pageDelayMs].every(delay => Number.isSafeInteger(delay) && delay > 0)) {
    throw new TypeError('Invalid Relay inbox worker profile or timing');
  }
  const receivingDevice = Object.freeze({ profileId: local.profileId, deviceId: local.deviceId });
  const work = createDMRelayWork({ maxActive, maxTracked: maxRouteGroups + maxActive, nowMs });
  const running = new Map();
  const connections = new Set();
  const closing = new Set();
  let routes = new Map();
  let serial = 0;
  let timer;
  let stopped = false;
  let nextRequestedWake = 0;

  function releaseConnection(route) {
    if (!route.opening && !route.closing) connections.delete(route);
  }

  function closeInbox(route, inbox) {
    if (!inbox) return;
    function closeMailbox() { try { return inbox.close(); } catch { /* the route is already detached */ } }
    if (!route.close) { closeMailbox(); return; }
    route.closing = true;
    let task;
    try { task = route.close(inbox); } catch { task = closeMailbox(); }
    const closed = Promise.resolve(task).catch(closeMailbox).catch(() => undefined).finally(() => {
      closing.delete(closed);
      route.closing = false;
      releaseConnection(route);
      schedule();
    });
    closing.add(closed);
  }

  function disconnect(route) {
    const inbox = route.inbox;
    route.inbox = null;
    route.cursor = null;
    route.sweepUntilMs = null;
    route.sweepPages = 0;
    closeInbox(route, inbox);
    // Both a canceled opener and a detached inbox still own the reservation
    // until the connector settles and finishes releasing the handle.
    releaseConnection(route);
  }

  function reclaimableConnection(now) {
    // Let an existing close free its slot before detaching another mailbox.
    if (closing.size) return null;
    const idle = [...connections].filter(entry => !entry.active && !entry.opening);
    const completed = idle.find(entry => entry.cursor === null) ?? idle.find(entry => entry.sweepUntilMs <= now);
    if (completed) return completed;
    // Keep one live cursor progressing past skipped or unsettled entries.
    // Rotate the other slot after a short turn if a different route is due.
    const scanning = [...connections].filter(entry => entry.cursor !== null)
      .sort((left, right) => left.sweepUntilMs - right.sweepUntilMs || Number(left.key) - Number(right.key));
    const [continuing, rotating] = scanning;
    if (continuing && rotating && !rotating.active && rotating.sweepPages >= pagesBeforeRotation) return rotating;
    return null;
  }

  function reserveConnection(route, now) {
    if (route.closing) return false;
    if (connections.delete(route)) {
      connections.add(route);
      return true;
    }
    if (connections.size === maxActive) {
      const idle = reclaimableConnection(now);
      if (!idle) return false;
      disconnect(idle);
      if (connections.size === maxActive) return false;
    }
    connections.add(route);
    return true;
  }

  function revoke(route) {
    route.active?.controller.abort();
    route.selected = null;
    disconnect(route);
  }

  function selectionDue(route, wallAt) {
    if (route.selected && (!validTick(wallAt) || route.selected.expiresAtMs <= wallAt)) route.selected = null;
    return route.selected && !route.mustSweep && route.failures === 0 ? route.selectedAtMs : Infinity;
  }

  function nextDue(route, wallAt) {
    return Math.max(route.connectionRetryAtMs, Math.min(route.dueAtMs, selectionDue(route, wallAt)));
  }

  function schedule() {
    clearTimeout(timer);
    if (stopped || !mayRead()) return;
    const now = nowMs();
    const wallAt = wallTimeMs();
    const slotAvailable = running.size < maxActive &&
      (connections.size < maxActive || reclaimableConnection(now));
    let wakeAt = Infinity;
    for (const route of routes.values()) {
      if (slotAvailable && !connections.has(route) && route.connectionRetryAtMs > now + 1) {
        // The rejected claim consumed its original due time. Offer a fresh
        // time without waiting out the maximum duration of the held slot.
        route.connectionRetryAtMs = now + 1;
      }
      wakeAt = Math.min(wakeAt, route.expiresAtMs);
      if (route.active && !route.active.controller.signal.aborted) {
        wakeAt = Math.min(wakeAt, route.active.deadline);
      } else if (!route.active && running.size < maxActive) {
        wakeAt = Math.min(wakeAt, nextDue(route, wallAt));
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
    const bounded = Array.isArray(snapshot) && snapshot.length <= maxRouteGroups;
    for (const value of bounded ? snapshot : []) {
      const { id, expiresAtMs, open, relayId, generationId, close, processPage: routeProcess, supportsSelection = true } = value ?? {};
      if (typeof id !== 'string' || id.length === 0 || id.length > 160) continue;
      if (admitted.has(id) || !validTick(expiresAtMs) || expiresAtMs <= now || typeof open !== 'function' ||
          (close !== undefined && typeof close !== 'function') || (routeProcess !== undefined && typeof routeProcess !== 'function') ||
          typeof supportsSelection !== 'boolean') {
        admitted.set(id, null);
        continue;
      }
      const previous = routes.get(id);
      const route = previous?.open === open && previous.expiresAtMs > now &&
        previous.relayId === relayId && previous.generationId === generationId && previous.close === close &&
        previous.processPage === routeProcess && previous.supportsSelection === supportsSelection
        ? previous
        : { key: String(++serial), open, close, processPage: routeProcess, supportsSelection, relayId, generationId,
          inbox: null, cursor: null, dueAtMs: now, failures: 0,
          sweepUntilMs: null, sweepPages: 0, opening: false, closing: false, connectionRetryAtMs: 0 };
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

  function wake(value) {
    if (stopped || !mayRead()) return;
    const now = nowMs();
    const wallAt = wallTimeMs();
    const selected = readSelection(value, wallAt);
    let queued = false;
    if (selected) {
      const matches = [...routes.values()].filter(route => route.supportsSelection && route.expiresAtMs > now &&
        route.relayId === selected.relayId && route.generationId === selected.generationId);
      if (matches.length === 1) {
        const [route] = matches;
        selectionDue(route, wallAt);
        const key = `${selected.senderId}.${selected.senderDeviceId}.${selected.envelopeId}.${selected.packetDigest}.${selected.expiresAtMs}`;
        if (!route.selected && key !== route.lastSelectionKey) {
          // One slot per live route. Ordinary sweeps still handle other
          // pending selections and alternate copies on other relays.
          route.selected = selected;
          route.selectedAtMs = now;
          route.lastSelectionKey = key;
          queued = true;
        }
      }
    }
    if (now >= nextRequestedWake) {
      nextRequestedWake = now + Math.min(1000, idleDelayMs);
      for (const route of routes.values()) {
        if (route.failures > 0) continue;
        if (route.active || route.cursor !== null) route.wakeAfterSweep = true;
        else route.dueAtMs = Math.min(route.dueAtMs, now);
      }
    } else if (!queued) {
      return;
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
    const wallAt = wallTimeMs();
    const snapshot = [];
    const byKey = new Map();
    for (const [id, route] of routes) {
      if (route.expiresAtMs <= now) {
        revoke(route);
        routes.delete(id);
        continue;
      }
      if (route.active?.deadline <= now) {
        route.active.controller.abort();
        disconnect(route);
      }
      const dueAt = nextDue(route, wallAt);
      snapshot.push({ id: route.key, dueAtMs: dueAt === Infinity ? null : dueAt, expiresAtMs: route.expiresAtMs });
      byKey.set(route.key, route);
    }
    invalidate(work.replaceSnapshot(snapshot).invalidated);
    while (true) {
      const { lease, invalidated } = work.claim();
      invalidate(invalidated);
      if (!lease) break;
      const route = byKey.get(lease.relayId);
      if (!reserveConnection(route, now)) {
        // A pending close has no deadline. Its own completion wakes waiters
        // rather than turning a cleared cursor's null deadline into a timer.
        const nextRelease = closing.size ? Infinity : Math.min(...[...connections].map(({ active, sweepUntilMs }) =>
          active ? (active.controller.signal.aborted ? Infinity : active.deadline) : sweepUntilMs));
        route.connectionRetryAtMs = Math.max(now + 1, nextRelease);
        work.release(lease);
        continue;
      }
      route.connectionRetryAtMs = 0;
      const selected = selectionDue(route, wallAt) <= now ? route.selected : null;
      // Allow an ordinary page before another selected attempt on this route.
      route.mustSweep = !!selected;
      if (selected) route.selected = null;
      const run = {
        route, lease, selected, controller: new AbortController(), startedAtMs: now,
        deadline: Math.min(lease.expiresAtMs, now + attemptLimitMs, selected ? now + (selected.expiresAtMs - wallAt) : Infinity),
      };
      running.set(lease, run);
      route.active = run;
      run.done = runPage(run);
    }
    schedule();
  }

  async function runPage({ route, lease, selected, controller, deadline, startedAtMs }) {
    const { signal } = controller;
    const mayProceed = () => !signal.aborted && mayRead() && work.isCurrent(lease) &&
      nowMs() < Math.min(deadline, route.expiresAtMs) && (!selected || wallTimeMs() < selected.expiresAtMs);
    try {
      if (!mayProceed()) throw new Error('Relay inbox lease expired');
      if (!route.inbox) {
        let inbox;
        route.opening = true;
        try { inbox = await route.open(signal); }
        finally { route.opening = false; }
        if (!mayProceed()) {
          closeInbox(route, inbox);
          throw new Error('Relay inbox lease expired');
        }
        route.inbox = inbox;
      }
      const page = await (route.processPage ?? processPage)({ inbox: route.inbox, local: receivingDevice,
        cursor: route.cursor, resolvePeer, signal, mayProceed, onTextCommitted,
        ...(selected && { selected, onSelectedAttempt }) });
      if (selected) {
        const outcome = page.processed > 0 ? 'processed' : page.deferred > 0 ? 'deferred' :
          page.failed > 0 ? 'failed' : page.skipped > 0 ? 'skipped' : 'empty';
        try { onSelectedAttempt?.('page', outcome); } catch { /* QA observer cannot affect delivery. */ }
        if (!mayProceed()) disconnect(route);
        return;
      }
      if (mayProceed()) {
        route.cursor = page.nextCursor;
        route.sweepPages = route.cursor === null ? 0 : Math.min(pagesBeforeRotation, route.sweepPages + 1);
        // A cursor belongs to this connection. Leave one slot available for
        // deep scans until the time limit while other queues take shorter turns.
        route.sweepUntilMs = route.cursor === null ? null : route.sweepUntilMs ?? startedAtMs + sweepLeaseMs;
        route.failures = 0;
        const wait = route.cursor === null && !route.wakeAfterSweep ? idleDelayMs : pageDelayMs;
        if (route.cursor === null) route.wakeAfterSweep = false;
        route.dueAtMs = nowMs() + wait;
      } else {
        disconnect(route);
        route.dueAtMs = nowMs() + idleDelayMs;
      }
    } catch (error) {
      if (selected) {
        try { onSelectedAttempt?.('error', error?.code ?? error?.name ?? 'unknown'); } catch { /* QA observer only. */ }
        disconnect(route);
        return;
      }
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
      // The shared scheduler consumes the claimed due time. Keep the pending
      // sweep eligible even if both jobs were due at the same instant.
      if (selected) route.dueAtMs = Math.max(route.dueAtMs, nowMs() + pageDelayMs);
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
    await Promise.allSettled([...closing]);
  }

  return Object.freeze({ replaceRoutes, wake, stop });
}

module.exports = { createRelayInboxWorker };
