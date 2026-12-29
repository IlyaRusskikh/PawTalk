'use strict';

const { randomInt } = require('node:crypto');
const { planDMRetry } = require('../../../../shared/dm-retry.mjs');
const { processRelayOutboxPage } = require('./dm-relay-delivery.cjs');
const { withOrdinaryPriority } = require('./friends-typing-priority-scheduler.cjs');

const idPattern = /^[a-f0-9]{64}$/;
const maxAccepted = 128;

// One worker belongs to a local trusted device and its currently available
// route scope. Recreate it on profile, device or route authority replacement.
function createRelayOutboxWorker({ storage, local, resolveRoute, mayProceed, onTransmit, now = Date.now,
  onAttempt, processPage = processRelayOutboxPage, pageDelayMs = 100, retryDelayMs = 5000, maxDelayMs = 30000,
  ordinaryPriority }) {
  if (typeof storage?.transaction !== 'function' || typeof resolveRoute !== 'function' || typeof mayProceed !== 'function' ||
      typeof processPage !== 'function' || typeof now !== 'function' ||
      ![local?.profileId, local?.deviceId].every(id => typeof id === 'string' && idPattern.test(id)) ||
      ![pageDelayMs, retryDelayMs, maxDelayMs].every(delay => Number.isSafeInteger(delay) && delay > 0 && delay <= 30000) ||
      maxDelayMs < retryDelayMs) throw new TypeError('Invalid Relay outbox worker scope');

  const device = Object.freeze({ profileId: local.profileId, deviceId: local.deviceId });
  const accepted = new Map();
  const controller = new AbortController();
  const { signal } = controller;
  const live = () => !signal.aborted && mayProceed() === true;
  const key = ({ recipientProfileId, recipientDeviceId, envelopeId }) => recipientProfileId + recipientDeviceId + envelopeId;
  let running;
  let timer;
  let retryTimer = false;
  let wakePending = false;
  let resumePending = false;
  let nextResumeMs = 0;
  let cursor = null;
  let retry = false;
  let failures = 0;

  function schedule(delay, waitingForRetry = false) {
    if (!live() || timer !== undefined) return;
    retryTimer = waitingForRetry;
    timer = setTimeout(() => {
      timer = undefined;
      retryTimer = false;
      if (!live()) return;
      running = Promise.resolve().then(runPage);
    }, delay);
  }

  function allowEarlyRetry() {
    const time = performance.now();
    if (time < nextResumeMs) return false;
    nextResumeMs = time + retryDelayMs;
    return true;
  }

  function onAccepted(address, expiresAtMs) {
    accepted.set(key(address), expiresAtMs);
    if (accepted.size > maxAccepted) accepted.delete(accepted.keys().next().value);
  }

  async function runPage() {
    let delay = null;
    let waitingForRetry = false;
    if (cursor === null) wakePending = false;
    try {
      const time = now();
      for (const [address, expiresAtMs] of accepted) if (expiresAtMs <= time) accepted.delete(address);
      const page = await withOrdinaryPriority(ordinaryPriority, () => processPage({ storage, local: device, cursor, resolveRoute, now, signal, mayProceed: live,
        shouldAttempt: address => !accepted.has(key(address)), onAccepted,
        ...(onTransmit && { onTransmit }), ...(onAttempt && { onAttempt }) }));
      retry ||= page.deferred > 0 || page.failed > 0;
      cursor = page.nextCursor;
      if (cursor !== null) delay = pageDelayMs;
    } catch (error) {
      try { onAttempt?.('page-error', error?.code ?? error?.name ?? 'unknown'); } catch {}
      cursor = null;
      retry = true;
    } finally {
      running = undefined;
      if (signal.aborted) accepted.clear();
    }
    if (!live()) return;
    if (cursor === null) {
      if (retry) {
        const plan = planDMRetry({ failedAttemptIndex: failures, maxAttempts: 5,
          baseDelayMs: retryDelayMs, maxDelayMs, nowMs: 0, expiresAtMs: maxDelayMs + 1,
          random: randomInt(1_000_000) / 1_000_000, retryable: true });
        waitingForRetry = !resumePending || !allowEarlyRetry();
        delay = waitingForRetry ? (plan.state === 'scheduled' ? plan.delayMs : maxDelayMs) : 0;
        failures = Math.min(4, failures + 1);
      } else {
        failures = 0;
        if (wakePending) delay = pageDelayMs;
      }
      retry = false;
      resumePending = false;
    }
    if (delay !== null) schedule(delay, waitingForRetry);
  }

  function wake() {
    if (!live()) return;
    ordinaryPriority?.invalidate();
    if (running || timer !== undefined) {
      // A new staged row may sort before the cursor of the current pass.
      wakePending = true;
      return;
    }
    schedule(0);
  }

  function resume() {
    if (!live()) return;
    ordinaryPriority?.invalidate();
    if (running) resumePending = true;
    if (timer !== undefined && retryTimer && allowEarlyRetry()) {
      clearTimeout(timer);
      timer = undefined;
      schedule(0);
      return;
    }
    wake();
  }

  async function stop() {
    controller.abort();
    clearTimeout(timer);
    timer = undefined;
    await running;
    accepted.clear();
  }

  wake();
  return Object.freeze({ wake, resume, stop });
}

module.exports = { createRelayOutboxWorker };
