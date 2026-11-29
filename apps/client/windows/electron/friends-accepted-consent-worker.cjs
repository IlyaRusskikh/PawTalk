'use strict';

const { createHash } = require('node:crypto');
const { readAuthenticatedDirectMailboxRoute } = require('./dm-relay-mailbox.cjs');
const { listPendingAcceptedConsentsFromTransaction } = require('./friends-accepted-consent.cjs');

const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const retryableMailboxErrors = new Set([
  'DM_RELAY_MAILBOX_DENIED', 'DM_RELAY_MAILBOX_CLOSED', 'DM_RELAY_MAILBOX_PROTOCOL', 'DM_RELAY_MAILBOX_BUSY',
]);

class ConsentHandoffLost extends Error {}

function acceptedConsentBinding(localProfileId, job) {
  return createHash('sha256').update('pawtalk-friends-accepted-consent-v1\0')
    .update(JSON.stringify({ localProfileId, ...job })).digest('hex');
}

function sameRoute(left, right) {
  return left.relayId === right.relayId && left.generationId === right.generationId &&
    left.origin === right.origin && left.tlsFingerprint === right.tlsFingerprint;
}

function requireExactMailbox(mailbox, localProfileId, { localDeviceId, route }) {
  if (!mailbox?.supportsDirectConsent ||
      !sameRoute(readAuthenticatedDirectMailboxRoute(mailbox, localProfileId, localDeviceId, 'send'), route) ||
      !sameRoute(readAuthenticatedDirectMailboxRoute(mailbox, localProfileId, localDeviceId, 'receive'), route)) {
    throw new ConsentHandoffLost();
  }
}

// One profile-scoped pass. The trusted provider independently verifies issuer
// terms against this exact context and holds current consent and device authority
// through withCurrent. The local binding is not the issuer's challenge digest.
async function processPendingAcceptedConsents({ storage, localProfileId, signal, requireCurrent, authorize, now = Date.now }) {
  if (!isId(localProfileId) || typeof storage?.transaction !== 'function' || typeof requireCurrent !== 'function' ||
      typeof authorize !== 'function' || typeof now !== 'function') throw new Error('Invalid Friends consent worker options');
  const live = () => !signal?.aborted && requireCurrent() === true;
  let observedAt = 0;
  const awaitingActiveLookup = [];
  let pending = 0;
  function readTime() {
    const time = now();
    if (!isTime(time) || time < observedAt) throw new ConsentHandoffLost();
    observedAt = time;
    return time;
  }
  function readJobs(tx, peerProfileId) {
    return listPendingAcceptedConsentsFromTransaction(tx, { storage, localProfileId, nowMs: readTime(), peerProfileId });
  }
  async function confirm(job) {
    const context = Object.freeze({ localProfileId, ...job });
    const binding = acceptedConsentBinding(localProfileId, job);
    const authority = await authorize({ context, binding, signal });
    if (!authority || authority.binding !== binding || !isId(authority.digest) || !isTime(authority.expiresAtMs) ||
        typeof authority.requireCurrent !== 'function' || typeof authority.withCurrent !== 'function') return false;
    const { mailbox, digest, expiresAtMs } = authority;
    const deadline = Math.min(expiresAtMs, job.expiresAtMs);
    const maySend = () => live() && readTime() < deadline && authority.requireCurrent() === true;
    if (!maySend()) return false;
    requireExactMailbox(mailbox, localProfileId, job);
    const stillStored = async tx => {
      const [current] = await readJobs(tx, job.peerProfileId);
      return current && acceptedConsentBinding(localProfileId, current) === binding;
    };
    const result = await mailbox.confirmDirectConsent({ digest }, { signal,
      async withSend(handoff) {
        let started = false;
        await authority.withCurrent(() => storage.transaction(async tx => {
          if (!maySend() || !await stillStored(tx) || !maySend()) throw new ConsentHandoffLost();
          requireExactMailbox(mailbox, localProfileId, job);
          handoff();
          started = true;
        }));
        if (!started) throw new ConsentHandoffLost();
      },
    });
    if (result.committed !== true || !live() || !await storage.transaction(stillStored) || !live()) return false;
    // A Relay reply is historical. It cannot activate ordinary DM routing.
    awaitingActiveLookup.push(Object.freeze({ status: 'awaiting-active-lookup', context, binding }));
    return true;
  }
  function stopped() {
    return { status: 'stopped', pending: 0, awaitingActiveLookup: [] };
  }
  if (!live()) return stopped();
  let jobs;
  try {
    jobs = await storage.transaction(tx => readJobs(tx));
  } catch (error) {
    if (!live() || error instanceof ConsentHandoffLost) return stopped();
    throw error;
  }
  for (const job of jobs) {
    if (!live()) return stopped();
    try {
      if (!await confirm(job)) pending++;
    } catch (error) {
      if (!live()) return stopped();
      if (!(error instanceof ConsentHandoffLost) && !retryableMailboxErrors.has(error?.code)) throw error;
      pending++;
    }
  }
  return live() ? { status: 'processed', pending, awaitingActiveLookup } : stopped();
}

module.exports = { acceptedConsentBinding, processPendingAcceptedConsents };
