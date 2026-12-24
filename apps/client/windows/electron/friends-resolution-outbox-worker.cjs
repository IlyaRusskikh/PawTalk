'use strict';

const { setTimeout: wait } = require('node:timers/promises');
const { randomInt } = require('node:crypto');
const { planDMRetry } = require('../../../../shared/dm-retry.mjs');

// A run belongs to one foreground profile lease. Every attempt obtains a fresh
// route through submitResolution and uses the original sealed response.
async function drainFriendResolutions({ store, profileId, signal, requireCurrent, listPendingResolutions, submitResolution,
  consumeWake, onAttempt, pageDelayMs = 100, retryDelayMs = 5000 }) {
  let failures = 0;
  do {
    consumeWake();
    let retry = false;
    let cursor = null;
    do {
      if (!requireCurrent()) return;
      const page = await listPendingResolutions({ store, profileId, signal, requireCurrent, cursor });
      try { onAttempt?.('outbox-page', page.items.length ? 'pending' : 'empty'); } catch {}
      for (const { peerProfileId, requestId, crossed } of page.items) {
        if (!requireCurrent()) return;
        try {
          const outcome = await submitResolution({ store, profileId, signal, requireCurrent, peerId: peerProfileId, requestId,
            ...(crossed === true && { crossed }) });
          try { onAttempt?.('outbox-submit', outcome?.status ?? 'unknown'); } catch {}
          retry ||= outcome?.status !== 'relay-accepted';
        } catch (error) {
          try { onAttempt?.('outbox-error', error?.code ?? error?.name ?? 'unknown'); } catch {}
          if (!requireCurrent()) return;
          retry = true;
        }
      }
      cursor = page.nextCursor;
      if (cursor !== null) await wait(pageDelayMs, undefined, { signal, ref: false });
    } while (cursor !== null);
    if (!requireCurrent()) return;
    if (retry) {
      const plan = planDMRetry({ failedAttemptIndex: failures, maxAttempts: 5,
        baseDelayMs: retryDelayMs, maxDelayMs: 30000, nowMs: 0, expiresAtMs: 30001,
        random: randomInt(1_000_000) / 1_000_000, retryable: true });
      failures = Math.min(4, failures + 1);
      await wait(plan.state === 'scheduled' ? plan.delayMs : 30000, undefined, { signal, ref: false });
    } else {
      failures = 0;
      if (!consumeWake()) return;
    }
  } while (requireCurrent());
}

module.exports = { drainFriendResolutions };
