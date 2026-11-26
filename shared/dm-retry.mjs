// failedAttemptIndex is zero-based, and maxAttempts includes the attempt that
// just failed. Times and durations are safe integer milliseconds. nowMs and
// expiresAtMs use the same monotonic clock. Before sending, the caller must
// check expiry and authorization again, including after scheduler delays.
export function planDMRetry({
  failedAttemptIndex, maxAttempts, baseDelayMs, maxDelayMs,
  nowMs, expiresAtMs, random, retryable,
}) {
  if (!Number.isSafeInteger(failedAttemptIndex) || failedAttemptIndex < 0
    || !Number.isSafeInteger(maxAttempts) || maxAttempts < 1) {
    throw new RangeError('Invalid retry attempt or budget');
  }
  if (!Number.isSafeInteger(baseDelayMs) || baseDelayMs < 1
    || !Number.isSafeInteger(maxDelayMs) || maxDelayMs < baseDelayMs) {
    throw new RangeError('Invalid retry delay bounds');
  }
  if (!Number.isSafeInteger(nowMs) || nowMs < 0
    || !Number.isSafeInteger(expiresAtMs) || expiresAtMs < 0) {
    throw new RangeError('Invalid monotonic retry time or deadline');
  }
  if (!Number.isFinite(random) || random < 0 || random >= 1) {
    throw new RangeError('Invalid retry jitter sample');
  }
  if (typeof retryable !== 'boolean') throw new TypeError('Invalid retry classification');

  if (nowMs >= expiresAtMs) return { state: 'expired' };
  if (!retryable) return { state: 'non-retryable' };
  if (failedAttemptIndex >= maxAttempts - 1) return { state: 'exhausted' };

  // By exponent 53 even a base of 1 exceeds the largest valid delay cap.
  const delayCapMs = Math.min(maxDelayMs, baseDelayMs * 2 ** Math.min(failedAttemptIndex, 53));
  const minimumDelayMs = Math.ceil(delayCapMs / 2);
  const delayMs = minimumDelayMs + Math.floor(random * (delayCapMs - minimumDelayMs + 1));

  if (delayMs >= expiresAtMs - nowMs) return { state: 'expired' };
  return { state: 'scheduled', delayMs, retryAtMs: nowMs + delayMs };
}
