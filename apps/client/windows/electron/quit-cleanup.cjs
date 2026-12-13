'use strict';

// Let protected Friends storage and the Community host close together, but
// never keep Electron alive indefinitely if either subsystem stops responding.
async function runBoundedQuitCleanup(cleanups, timeoutMs) {
  if (!Array.isArray(cleanups) || !Number.isSafeInteger(timeoutMs) || timeoutMs < 1) {
    throw new Error('Invalid quit cleanup');
  }
  let timer;
  try {
    return await Promise.race([
      Promise.allSettled(cleanups.map(cleanup => Promise.resolve().then(cleanup))).then(() => 'complete'),
      new Promise(resolve => { timer = setTimeout(() => resolve('timed-out'), timeoutMs); }),
    ]);
  } finally {
    clearTimeout(timer);
  }
}

module.exports = { runBoundedQuitCleanup };
