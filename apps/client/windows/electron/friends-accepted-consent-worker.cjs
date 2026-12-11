'use strict';

const { readAuthenticatedDirectMailboxRoute } = require('./dm-relay-mailbox.cjs');
const { listPendingAcceptedConsentsFromTransaction } = require('./friends-accepted-consent.cjs');
const { firstContactReturnBinding, readFirstContactReturnFromTransaction } = require('./friends-first-contact-return.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { acceptedConsentBinding, captureFriendsReauthPredecessorFromTransaction,
  noteFriendsDirectRouteFromTransaction, trackFriendsConsentFromTransaction } =
  require('./friends-consent-revocations.cjs');

const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const retryableMailboxErrors = new Set([
  'DM_RELAY_MAILBOX_DENIED', 'DM_RELAY_MAILBOX_CLOSED', 'DM_RELAY_MAILBOX_PROTOCOL', 'DM_RELAY_MAILBOX_BUSY',
]);

class ConsentHandoffLost extends Error {}

function retryable(error) {
  return error instanceof ConsentHandoffLost || retryableMailboxErrors.has(error?.code);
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
async function processPendingAcceptedConsents({ storage, localProfileId, signal, requireCurrent, authorize,
  trackRevocations = false, enableReauthPredecessorCapture = false, now = Date.now }) {
  if (!isId(localProfileId) || typeof storage?.transaction !== 'function' || typeof requireCurrent !== 'function' ||
      typeof authorize !== 'function' || typeof now !== 'function') throw new Error('Invalid Friends consent worker options');
  const live = () => !signal?.aborted && requireCurrent() === true;
  let observedAt = 0;
  const awaitingActiveLookup = [];
  const activeSnapshots = [];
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
  async function perform(operation, { job, context, binding, stillStored }, expectedDigest) {
    if (!live()) return null;
    const authority = await authorize({ operation, context, binding, signal, ...(expectedDigest && { expectedDigest }) });
    if (!authority || authority.binding !== binding || !isId(authority.digest) || !isTime(authority.expiresAtMs) ||
        (expectedDigest !== undefined && expectedDigest !== authority.digest) ||
        typeof authority.requireCurrent !== 'function' || typeof authority.withCurrent !== 'function') return null;
    const { mailbox, digest, expiresAtMs } = authority;
    const deadline = Math.min(expiresAtMs, job.expiresAtMs);
    const maySend = () => live() && readTime() < deadline && authority.requireCurrent() === true;
    if (!maySend()) return null;
    const mustTrack = operation === 'confirm' && trackRevocations;
    if (mustTrack && (!isTime(authority.routeExpiresAtMs) || !authority.authority)) return null;
    requireExactMailbox(mailbox, localProfileId, job);
    const method = operation === 'confirm' ? 'confirmDirectConsent' : 'lookupDirectConsent';
    const reply = await mailbox[method]({ digest }, { signal,
      async withSend(handoff) {
        let started = false;
        await authority.withCurrent(async () => {
          if (mustTrack) {
            const recorded = await storage.transaction(async tx => {
              if (!maySend() || !await stillStored(tx) || !maySend()) return false;
              const at = readTime();
              const locator = await readFirstContactReturnFromTransaction(tx, context, at);
              if (!locator || firstContactReturnBinding(locator) !== context.returnBinding || !maySend()) return false;
              return trackFriendsConsentFromTransaction(tx, { localProfileId, job, digest,
                routeExpiresAtMs: authority.routeExpiresAtMs, nowMs: readTime(),
                direct: { context, binding, pin: locator.peerSignalPublicKey, authority: authority.authority } });
            });
            if (!recorded) return;
          }
          // The revocation record has committed before the TLS handoff. A local
          // relationship change between the two writers prevents confirmation.
          await storage.transaction(async tx => {
            if (!maySend() || !await stillStored(tx) || !maySend()) throw new ConsentHandoffLost();
            requireExactMailbox(mailbox, localProfileId, job);
            handoff();
            started = true;
          });
        });
        if (!started) throw new ConsentHandoffLost();
      },
    });
    return { reply, digest, deadline, maySend, mailbox, withCurrent: work => authority.withCurrent(work) };
  }
  async function confirmThenLookup(job) {
    const context = Object.freeze({ localProfileId, ...job });
    const binding = acceptedConsentBinding(localProfileId, job);
    const stillStored = async tx => {
      const [current] = await readJobs(tx, job.peerProfileId);
      return current && acceptedConsentBinding(localProfileId, current) === binding;
    };
    const scope = { job, context, binding, stillStored };
    const confirmation = await perform('confirm', scope);
    if (!confirmation?.reply.committed || !live() || !await storage.transaction(stillStored)) return false;
    let lookup;
    try {
      lookup = await perform('lookup', scope, confirmation.digest);
    } catch (error) {
      if (!retryable(error)) throw error;
    }
    let observation;
    if (lookup?.reply.active) {
      try {
        await lookup.withCurrent(async () => {
          observation = await storage.transaction(async tx => {
            if (!lookup.maySend() || !await stillStored(tx) || !lookup.maySend()) return null;
            requireExactMailbox(lookup.mailbox, localProfileId, job);
            const { sendRevision, receiveRevision, expiresAtMs: relayExpiresAtMs } = lookup.reply;
            const expiresAtMs = Math.min(lookup.deadline, relayExpiresAtMs);
            const observedAtMs = readTime();
            if (trackRevocations && !await noteFriendsDirectRouteFromTransaction(tx, { localProfileId, digest: lookup.digest,
              binding, sendRevision, receiveRevision, expiresAtMs: relayExpiresAtMs, observedAtMs })) return null;
            if (enableReauthPredecessorCapture === true && trackRevocations) await captureFriendsReauthPredecessorFromTransaction(tx, { localProfileId,
              digest: lookup.digest, nowMs: observedAtMs, pairStore: new FriendsPairStore({ storage, localProfileId }) });
            // Timestamp the exact protected read. The result is an observation.
            return observedAtMs < expiresAtMs ? Object.freeze({ status: 'active-snapshot', context, binding,
              sendRevision, receiveRevision, observedAtMs, expiresAtMs,
              ...(trackRevocations && { digest: lookup.digest }) }) : null;
          });
        });
      } catch (error) {
        if (!retryable(error)) throw error;
        observation = undefined;
      }
    }
    observation ??= await storage.transaction(async tx => {
      if (!live() || !await stillStored(tx) || !live()) return null;
      // Confirmation alone is historical, including when the lookup fails.
      return Object.freeze({ status: 'awaiting-active-lookup', context, binding });
    });
    if (!observation || !live()) return false;
    if (observation.status === 'active-snapshot') activeSnapshots.push(observation);
    else awaitingActiveLookup.push(observation);
    return true;
  }
  function stopped() {
    return { status: 'stopped', pending: 0, awaitingActiveLookup: [], activeSnapshots: [] };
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
      if (!await confirmThenLookup(job)) pending++;
    } catch (error) {
      if (!live()) return stopped();
      if (!retryable(error)) throw error;
      pending++;
    }
  }
  return live() ? { status: 'processed', pending, awaitingActiveLookup, activeSnapshots } : stopped();
}

module.exports = { acceptedConsentBinding, processPendingAcceptedConsents };
