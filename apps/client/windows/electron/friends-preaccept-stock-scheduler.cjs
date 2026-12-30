'use strict';

const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const time = value => Number.isSafeInteger(value) && value > 0;

function waitForNextCycle(delayMs, signal) {
  return new Promise(resolve => {
    if (signal.aborted) return resolve();
    const timer = setTimeout(finish, delayMs);
    function finish() {
      clearTimeout(timer);
      signal.removeEventListener('abort', finish);
      resolve();
    }
    signal.addEventListener('abort', finish, { once: true });
  });
}

// Deliberately receives no decrypted event kind or relationship terminal state.
// One bounded page in each direction per cycle; the caller owns the current
// protected request and must keep this task alive until its original expiry.
// The stock Client does not invoke this module while preaccept is disabled.
async function pollPreacceptUntilOriginalExpiry({ actions, profileId, peerId, requestId,
  originalExpiresAtMs, intervalMs, signal, now = Date.now, wait = waitForNextCycle }) {
  if (!id(profileId) || !id(peerId) || !id(requestId) || !time(originalExpiresAtMs) ||
      !Number.isSafeInteger(intervalMs) || intervalMs < 1000 || intervalMs > 30_000 ||
      !(signal instanceof AbortSignal) || typeof now !== 'function' || typeof wait !== 'function' ||
      typeof actions?.pollPreacceptEventsPage !== 'function' ||
      typeof actions?.pollPreacceptReceiptsPage !== 'function') {
    throw new TypeError('Invalid preaccept polling scope');
  }
  const scope = Object.freeze({ profileId, peerId, requestId, signal });
  const cursors = { event: null, receipt: null };
  const calls = [['event', actions.pollPreacceptEventsPage],
    ['receipt', actions.pollPreacceptReceiptsPage]];
  let cycles = 0;
  let failures = 0;
  while (!signal.aborted && now() < originalExpiresAtMs) {
    for (const [direction, poll] of calls) {
      if (signal.aborted || now() >= originalExpiresAtMs) break;
      try {
        const page = await poll({ ...scope, cursor: cursors[direction] });
        if (page?.status === 'page' &&
            (page.nextCursor === null || id(page.nextCursor))) cursors[direction] = page.nextCursor;
        else if (!['deferred', 'unavailable'].includes(page?.status)) failures++;
      } catch { failures++; }
    }
    cycles++;
    if (signal.aborted || now() >= originalExpiresAtMs) break;
    await wait(Math.min(intervalMs, originalExpiresAtMs - now()), signal);
  }
  return Object.freeze({ status: signal.aborted ? 'stopped' : 'expired', cycles, failures });
}

module.exports = { pollPreacceptUntilOriginalExpiry };
