'use strict';

const { fileURLToPath } = require('node:url');

function isExpectedFriendsDocument(actual, expected) {
  if (typeof actual !== 'string' || typeof expected !== 'string') return false;
  try {
    const intended = new URL(expected);
    if (intended.protocol !== 'file:') return actual === expected;
    const observed = new URL(actual);
    if (observed.protocol !== 'file:' || observed.host || intended.host ||
        observed.search || observed.hash || intended.search || intended.hash) return false;
    return fileURLToPath(observed) === fileURLToPath(intended);
  } catch {
    return false;
  }
}

module.exports = { isExpectedFriendsDocument };
