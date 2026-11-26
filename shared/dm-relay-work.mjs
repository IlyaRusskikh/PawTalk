const isTick = value => Number.isSafeInteger(value) && value >= 0;
const isRelayID = value => typeof value === 'string' && value.length > 0 && value.length <= 256;

// The adapter supplies the latest authorized relay snapshot in call order.
// dueAtMs is the current scheduled job, or null while the relay is idle.
// After a claim, repeating the same due time does not enqueue another job.
// Retry/backoff decisions belong to the caller and can supply a new due time.
export function createDMRelayWork({ maxActive, maxTracked, nowMs }) {
  if (!isTick(maxActive) || !isTick(maxTracked) || maxActive > maxTracked || typeof nowMs !== 'function') {
    throw new RangeError('Invalid relay work limits or clock');
  }

  const tracked = new Map();
  let active = 0;
  let lastTime = 0;

  function time() {
    const now = nowMs();
    if (!isTick(now) || now < lastTime) throw new RangeError('Invalid monotonic relay work time');
    lastTime = now;
    return now;
  }

  function invalidate(entry, invalidated) {
    if (entry.lease !== null && entry.leaseCurrent) {
      entry.leaseCurrent = false;
      invalidated.push(entry.lease);
    }
  }

  function retire(id, entry, invalidated) {
    entry.expiresAtMs = null;
    entry.dueAtMs = null;
    entry.pending = false;
    invalidate(entry, invalidated);
    if (entry.lease === null) tracked.delete(id);
  }

  function expire(now, invalidated) {
    for (const [id, entry] of tracked) {
      if (entry.expiresAtMs !== null && entry.expiresAtMs <= now) {
        retire(id, entry, invalidated);
      } else if (entry.lease !== null && entry.leaseDeadlineMs <= now) {
        invalidate(entry, invalidated);
      }
    }
  }

  function replaceSnapshot(relays) {
    const now = time();
    const invalidated = [];
    expire(now, invalidated);

    if (!Array.isArray(relays) || relays.length > maxTracked) {
      for (const [id, entry] of tracked) retire(id, entry, invalidated);
      return { state: Array.isArray(relays) ? 'over-limit' : 'invalid', invalidated, deferred: 0 };
    }

    const latest = new Map();
    for (const relay of relays) {
      const { id, dueAtMs, expiresAtMs } = relay ?? {};
      if (!isRelayID(id)) continue;
      const eligible = !latest.has(id) && isTick(expiresAtMs) && expiresAtMs > now
        && (dueAtMs === null || isTick(dueAtMs));
      // Ambiguous entries remove authorization for this relay in this snapshot.
      latest.set(id, eligible ? { dueAtMs, expiresAtMs } : null);
    }

    for (const [id, entry] of tracked) {
      if (!latest.get(id)) retire(id, entry, invalidated);
    }
    let deferred = 0;
    for (const [id, relay] of latest) {
      if (relay === null) continue;
      let entry = tracked.get(id);
      if (!entry) {
        if (tracked.size >= maxTracked) {
          deferred++;
          continue;
        }
        entry = { dueAtMs: null, pending: false, lease: null, leaseCurrent: false };
        tracked.set(id, entry);
      }
      entry.expiresAtMs = relay.expiresAtMs;
      if (entry.lease !== null) {
        entry.leaseDeadlineMs = Math.min(entry.leaseDeadlineMs, relay.expiresAtMs);
      }
      if (entry.dueAtMs !== relay.dueAtMs) {
        entry.dueAtMs = relay.dueAtMs;
        entry.pending = relay.dueAtMs !== null;
      }
    }
    return { state: 'applied', invalidated, deferred };
  }

  function claim() {
    const now = time();
    const invalidated = [];
    expire(now, invalidated);
    if (active < maxActive) {
      for (const [id, entry] of tracked) {
        if (entry.lease !== null || !entry.pending || entry.dueAtMs > now) continue;
        const lease = Object.freeze({ relayId: id, expiresAtMs: entry.expiresAtMs });
        entry.lease = lease;
        entry.leaseCurrent = true;
        entry.leaseDeadlineMs = lease.expiresAtMs;
        entry.pending = false;
        active++;
        // Keep the next turn stable across repeated or reordered snapshots.
        tracked.delete(id);
        tracked.set(id, entry);
        return { lease, invalidated };
      }
    }
    return { lease: null, invalidated };
  }

  function isCurrent(lease) {
    const now = time();
    const entry = tracked.get(lease?.relayId);
    return !!entry && entry.lease === lease && entry.leaseCurrent && now < entry.leaseDeadlineMs;
  }

  function release(lease) {
    const entry = tracked.get(lease?.relayId);
    if (!entry || entry.lease !== lease) return false;
    entry.lease = null;
    entry.leaseCurrent = false;
    active--;
    if (entry.expiresAtMs === null) tracked.delete(lease.relayId);
    return true;
  }

  // Close or abort reported invalidated leases. They still use their slot
  // until release receives the exact lease object after teardown. Reapply the
  // latest snapshot to reconsider any entries deferred by that tracked bound.
  // Before each send, check the lease and reauthorize at the connector.
  return { replaceSnapshot, claim, isCurrent, release };
}
