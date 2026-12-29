'use strict';

const categories = Object.freeze(['text', 'interactive', 'file', 'receipt']);

async function withOrdinaryPriority(priority, work) {
  if (typeof work !== 'function' || (priority !== undefined && typeof priority?.begin !== 'function')) {
    throw new Error('Ordinary priority hook unavailable');
  }
  const done = priority?.begin();
  try { return await work(); }
  finally { done?.(); }
}

function createFriendsTypingProtectedPendingProbe({ storage, text, interactive, file, receipt }) {
  if (typeof storage?.transaction !== 'function' ||
      ![text, interactive, file, receipt].every(value => typeof value === 'function')) {
    throw new Error('Typing protected pending probe unavailable');
  }
  const readers = { text, interactive, file, receipt };
  return async requested => {
    if (!Array.isArray(requested) || requested.length !== categories.length ||
        !categories.every((category, index) => requested[index] === category)) {
      throw new Error('Incomplete typing priority probe');
    }
    return storage.transaction(async tx => {
      const state = {};
      for (const category of categories) {
        const pending = await readers[category](tx);
        if (typeof pending !== 'boolean') throw new Error('Incomplete typing priority probe');
        state[category] = pending;
      }
      return state;
    });
  };
}

// A conservative synchronous predicate for the typing writer. Each ordinary
// producer must register its pre-commit begin hook. A protected pending probe
// then proves all four queues empty at one epoch. Missing coverage stays off.
function createFriendsTypingPriorityScheduler({ pendingProbe, now = Date.now,
  quietMs = 2000, proofLifetimeMs = 1000 }) {
  if (typeof pendingProbe !== 'function' || typeof now !== 'function' ||
      !Number.isSafeInteger(quietMs) || quietMs < 0 || quietMs > 10_000 ||
      !Number.isSafeInteger(proofLifetimeMs) || proofLifetimeMs < 1 || proofLifetimeMs > 5000) {
    throw new Error('Typing priority prerequisites unavailable');
  }
  const covered = new Set();
  const active = new Map(categories.map(category => [category, 0]));
  let epoch = 0;
  let quietUntil = Infinity;
  let proof;
  function invalidate() {
    epoch++;
    proof = undefined;
    quietUntil = now() + quietMs;
  }
  function allCovered() { return categories.every(category => covered.has(category)); }
  function allFinished() { return categories.every(category => active.get(category) === 0); }
  function cover(category) {
    if (!categories.includes(category) || covered.has(category)) throw new Error('Typing priority category unavailable');
    covered.add(category);
    invalidate();
    // The returned hook must run before any ordinary queue write or network
    // handoff, including retries and receipts.
    return Object.freeze({ begin() {
      invalidate();
      active.set(category, active.get(category) + 1);
      let done = false;
      return () => {
        if (done) return;
        done = true;
        active.set(category, active.get(category) - 1);
        invalidate();
      };
    }, invalidate });
  }
  function idle() {
    const time = now();
    return allCovered() && allFinished() && proof?.epoch === epoch &&
      time >= quietUntil && time >= proof.at && time - proof.at <= proofLifetimeMs;
  }
  async function qualify() {
    if (!allCovered() || !allFinished()) return false;
    const observed = epoch;
    let pending;
    try { pending = await pendingProbe(categories); }
    catch { return false; }
    if (observed !== epoch || !allFinished() || !pending || typeof pending !== 'object' ||
        Reflect.ownKeys(pending).length !== categories.length ||
        !categories.every(category => pending[category] === false)) return false;
    proof = { epoch, at: now() };
    return idle();
  }
  function close() { covered.clear(); invalidate(); }
  return Object.freeze({ cover, qualify, idle, close });
}

module.exports = { createFriendsTypingPriorityScheduler, createFriendsTypingProtectedPendingProbe,
  withOrdinaryPriority };
