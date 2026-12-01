'use strict';

const { randomInt } = require('node:crypto');
const { planDMRetry } = require('../../../../shared/dm-retry.mjs');
const { createNativeFriendsOwnDeviceBootstrapWorker } = require('./friends-native-own-device-bootstrap.cjs');
const { readOwnDeviceRelayChoice, readOwnDeviceRelayRoster, retainOwnDeviceRelayChoice, withOwnDeviceRelayRoster,
  acquireOwnDeviceRelayAdmission } = require('./friends-own-device-relay-choice.cjs');

const retryDelayMs = 5000;
const idleDelayMs = 30000;
const maxPassesBeforeRotation = 2;

function createFriendsOwnDeviceRelayRuntime({ withAccess, identity, devices, rosters, api, policy,
  mayRun, presence, clock = Date.now, openTLS, openWorker = createNativeFriendsOwnDeviceBootstrapWorker }) {
  const statuses = new Map();
  let running;
  const keyFor = ({ profileId, localDeviceId, peerDeviceId }) => [profileId, localDeviceId, peerDeviceId].join('.');

  function status(input) {
    if (!mayRun()) return 'unavailable';
    const state = statuses.get(keyFor(input));
    if (state?.admission?.lease.policySignal?.aborted) return 'unavailable';
    return state?.revision === input.revision ? state.status : 'awaiting-permission';
  }

  async function supervise(access, lifecycle) {
    const signal = AbortSignal.any([access.signal, lifecycle.controller.signal]);
    const live = () => !signal.aborted && mayRun() && access.requireCurrent();
    const scope = { ...access, signal, requireCurrent: live };
    const { profileId, localDeviceId, storage } = scope;
    let active;
    let after;
    const presenceProgress = new Map();

    async function closeWorker() {
      const previous = active;
      active = undefined;
      await previous?.worker.close();
    }

    function pause(delay) {
      return new Promise(resolve => {
        if (!live()) { resolve(); return; }
        const timer = setTimeout(finish, delay);
        timer.unref?.();
        function finish() {
          clearTimeout(timer);
          signal.removeEventListener('abort', finish);
          lifecycle.resume = undefined;
          resolve();
        }
        lifecycle.resume = finish;
        signal.addEventListener('abort', finish, { once: true });
        if (lifecycle.dirty || !live()) finish();
      });
    }

    async function sweep() {
      const roster = await readOwnDeviceRelayRoster({ identity, devices, rosters, scope, clock });
      if (!roster || !live()) return [];
      const candidates = [];
      for (const peerDeviceId of roster.peers.sort()) {
        if (!live()) break;
        const choice = await readOwnDeviceRelayChoice(scope, peerDeviceId);
        if (!choice.route) continue;
        const key = keyFor({ profileId, localDeviceId, peerDeviceId });
        const admission = await acquireOwnDeviceRelayAdmission(scope, choice.route, clock);
        candidates.push({ key, peerDeviceId, choice, roster, admission });
      }
      return candidates;
    }

    function matches(previous, next) {
      return previous?.choice.revision === next.choice.revision && previous.roster.rosterHead === next.roster.rosterHead &&
        previous.admission?.revision === next.admission?.revision && !previous.admission?.lease.policySignal?.aborted;
    }

    function observe(candidate, status) {
      const { choice, roster, admission } = candidate;
      const previous = statuses.get(candidate.key);
      const failures = matches(previous, candidate) ? previous.failures ?? 0 : 0;
      let nextAt = Infinity;
      if (presence && admission && status === 'ready') nextAt = clock() + idleDelayMs;
      if (admission && status !== 'ready') {
        const now = clock();
        if (Number.isSafeInteger(now) && now > 0) {
          const next = planDMRetry({ failedAttemptIndex: failures, maxAttempts: 6, baseDelayMs: retryDelayMs,
            maxDelayMs: idleDelayMs, nowMs: now, expiresAtMs: Math.min(roster.expiresAtMs, admission.expiresAtMs),
            random: randomInt(1_000_000) / 1_000_000, retryable: true });
          if (next.state === 'scheduled') nextAt = next.retryAtMs;
        }
      }
      statuses.set(candidate.key, { ...candidate, revision: choice.revision, status, nextAt, failures: Math.min(4, failures + 1) });
    }

    async function open(candidate) {
      const { choice, peerDeviceId, roster } = candidate;
      const controller = new AbortController();
      const { policySignal } = candidate.admission.lease;
      const workerSignal = AbortSignal.any([signal, controller.signal, ...(policySignal ? [policySignal] : [])]);
      const current = () => live() && !workerSignal.aborted && clock() < roster.expiresAtMs &&
        clock() < candidate.admission.expiresAtMs;
      if (presence && !presenceProgress.has(candidate.key)) presenceProgress.set(candidate.key, {});
      const worker = await openWorker({ identity, devices, rosters, api, storage, clock, openTLS,
        packetTTL: policy.packetTTL, preKeyTTL: policy.preKeyTTL, signal: workerSignal,
        ...(policy.sharedPins && { sharedPinPolicy: policy.sharedPins }),
        ...(presence && { presencePolicy: presence, presenceProgress: presenceProgress.get(candidate.key) }),
        selection: { profileId, deviceId: localDeviceId, peerDeviceId, route: choice.route, requireCurrent: current,
          withCurrent: work => retainOwnDeviceRelayChoice({ ...scope, requireCurrent: current }, peerDeviceId, choice, async () => {
            const checked = await withOwnDeviceRelayRoster({ scope: { ...scope, requireCurrent: current }, rosters,
              roster, peerDeviceId, clock }, () => true);
            return checked === true && current() ? work() : null;
          }) } });
      if (!worker || !current()) {
        controller.abort();
        await worker?.close();
        return null;
      }
      return { candidate, controller, worker, passes: 0 };
    }

    lifecycle.retire = peerDeviceId => {
      const key = keyFor({ profileId, localDeviceId, peerDeviceId });
      statuses.delete(key);
      presenceProgress.delete(key);
      if (active?.candidate.peerDeviceId === peerDeviceId) active.controller.abort();
    };
    try {
      while (live()) {
        lifecycle.dirty = false;
        const candidates = await sweep();
        if (!live()) break;
        const visible = new Set(candidates.map(candidate => candidate.key));
        for (const key of statuses.keys()) if (!visible.has(key)) statuses.delete(key);
        for (const key of presenceProgress.keys()) if (!visible.has(key)) presenceProgress.delete(key);
        const pending = candidates.filter(candidate => {
          const previous = statuses.get(candidate.key);
          if (!candidate.admission) {
            observe(candidate, 'unavailable');
            return false;
          }
          return presence || !matches(previous, candidate) || previous.status !== 'ready';
        });
        const now = clock();
        const due = pending.filter(candidate => {
          const previous = statuses.get(candidate.key);
          return !matches(previous, candidate) || previous.nextAt <= now;
        });
        const retained = active && pending.find(candidate => candidate.key === active.candidate.key && matches(active.candidate, candidate));
        const currentDue = active && due.includes(retained);
        if (active && (!retained || active.controller.signal.aborted ||
            (due.length && (!currentDue || (due.length > 1 && active.passes >= maxPassesBeforeRotation))))) {
          after = active.candidate.peerDeviceId;
          await closeWorker();
        }
        const next = active ? (currentDue ? active.candidate : null) :
          due.find(candidate => !after || candidate.peerDeviceId > after) ?? due[0];
        if (next && live()) {
          active ??= await open(next);
          const result = await active?.worker.poll();
          if (live() && !active?.controller.signal.aborted) {
            observe(next, result?.status ?? 'unavailable');
          }
          if (active) {
            active.passes++;
            if (result?.status === 'ready') {
              after = active.candidate.peerDeviceId;
              await closeWorker();
            }
          } else after = next.peerDeviceId;
        }
        const nextTime = Math.min(...pending.map(candidate => statuses.get(candidate.key)?.nextAt ?? now), now + idleDelayMs);
        await pause(Math.max(1, nextTime - clock()));
      }
    } finally {
      lifecycle.retire = undefined;
      await closeWorker();
      statuses.clear();
    }
  }

  function wake(peerDeviceId) {
    if (!mayRun()) return;
    if (peerDeviceId && running) running.retire?.(peerDeviceId);
    if (presence && !peerDeviceId) {
      for (const state of statuses.values()) if (state.status === 'ready') state.nextAt = 0;
    }
    if (running) {
      running.dirty = true;
      running.resume?.();
      return;
    }
    const lifecycle = { controller: new AbortController() };
    running = lifecycle;
    lifecycle.task = Promise.resolve().then(() => withAccess(scope => supervise(scope, lifecycle))).catch(() => {})
      .finally(() => {
        if (running !== lifecycle) return;
        running = undefined;
        if (lifecycle.controller.signal.aborted && lifecycle.dirty && mayRun()) wake();
      });
  }

  function stop() {
    statuses.clear();
    if (!running) return Promise.resolve();
    const previous = running;
    previous.dirty = false;
    previous.controller.abort();
    return previous.task;
  }

  return Object.freeze({ wake, stop, status });
}

module.exports = { createFriendsOwnDeviceRelayRuntime };
