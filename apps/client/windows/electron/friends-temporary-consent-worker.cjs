'use strict';

const { createHash } = require('node:crypto');
const { readAuthenticatedDirectMailboxRoute, readAuthenticatedDirectMailboxStorage } = require('./dm-relay-mailbox.cjs');
const { firstContactReturnBinding } = require('./friends-first-contact-return.cjs');
const { listTemporaryConsentsFromTransaction, readCurrentTemporaryConsentFromTransaction,
  readTemporaryConsentLocatorFromTransaction, isTemporaryConsentPairCurrentFromTransaction,
  saveTemporaryConsentFromTransaction } = require('./friends-temporary-consent.cjs');

const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const unavailable = new Set([
  'DM_RELAY_MAILBOX_DENIED', 'DM_RELAY_MAILBOX_CLOSED', 'DM_RELAY_MAILBOX_PROTOCOL', 'DM_RELAY_MAILBOX_BUSY',
]);
const roomAttemptIntervalMs = 10000;
const maxAttemptsPerPass = 4;

class TemporaryConsentUnavailable extends Error {}

function sameRoute(left, right) {
  return left.origin === right.origin && left.tlsFingerprint === right.tlsFingerprint &&
    left.relayId === right.relayId && left.generationId === right.generationId;
}

function requireMailbox({ mailbox, route }, localProfileId, { binding, job }, operation) {
  if (!route || route.relayId !== binding.relayId || route.generationId !== binding.generationId ||
      !mailbox?.supportsDirectConsent || (operation === 'issue' && !mailbox.supportsDirectConsentIssue) ||
      !sameRoute(readAuthenticatedDirectMailboxRoute(mailbox, localProfileId, job.localDeviceId, 'send'), route) ||
      !sameRoute(readAuthenticatedDirectMailboxRoute(mailbox, localProfileId, job.localDeviceId, 'receive'), route) ||
      readAuthenticatedDirectMailboxStorage(mailbox, localProfileId, job.localDeviceId) !== 'volatile') {
    throw new TemporaryConsentUnavailable();
  }
}

function revocationId(localProfileId, { offer, job }) {
  return createHash('sha256').update(JSON.stringify([
    'pawtalk-temporary-consent-revocation-v1', localProfileId, job.localDeviceId, job.requestId, offer.digest,
  ])).digest('hex');
}

// Reopening a socket does not release its Relay credential. Limit new
// consent sessions per room and rotate among its exact work items.
function createTemporaryConsentPacing() {
  const nextAt = new Map();
  const attemptedAt = new Map();
  const key = ({ job }) => `${job.localProfileId}.${job.peerProfileId}.${job.requestId}`;
  return Object.freeze({
    order(entries, retired, nowMs) {
      for (const [room, next] of nextAt) if (next <= nowMs) nextAt.delete(room);
      const current = new Set(entries.map(key));
      for (const previous of attemptedAt.keys()) if (!current.has(previous)) attemptedAt.delete(previous);
      return [...entries].sort((a, b) => Number(retired.has(b)) - Number(retired.has(a)) ||
        (attemptedAt.get(key(a)) ?? 0) - (attemptedAt.get(key(b)) ?? 0));
    },
    claim(entry, nowMs) {
      const { serverId } = entry.binding;
      if ((nextAt.get(serverId) ?? 0) > nowMs) return false;
      nextAt.set(serverId, nowMs + roomAttemptIntervalMs);
      attemptedAt.set(key(entry), nowMs);
      return true;
    },
  });
}

// The provider holds the exact temporary room, signed local grant and device
// rosters through withCurrent. Only opaque bindings enter protected storage.
async function processTemporaryFriendsConsents({ storage, localProfileId, signal, requireCurrent, acquire, pacing, now = Date.now }) {
  if (!isId(localProfileId) || typeof storage?.transaction !== 'function' || typeof requireCurrent !== 'function' ||
      typeof acquire !== 'function' || typeof now !== 'function') throw new TypeError('Invalid temporary Friends consent worker');

  const live = () => !signal?.aborted && requireCurrent() === true;
  const summary = { activeChanged: false, pending: 0 };
  let observedAt = 0;
  let attempts = 0;
  function readTime() {
    const time = now();
    if (!isTime(time) || time < observedAt) throw new TemporaryConsentUnavailable();
    observedAt = time;
    return time;
  }
  const shouldRetry = error => error instanceof TemporaryConsentUnavailable || unavailable.has(error?.code);

  async function process(initial) {
    if (initial.revoked) return;
    let entry = initial;
    const selector = () => ({ storage, localProfileId, entry, nowMs: readTime() });
    const currentLocator = tx => readCurrentTemporaryConsentFromTransaction(tx, selector());
    const retiredLocator = async tx => entry.offer && !await isTemporaryConsentPairCurrentFromTransaction(tx, selector()) &&
      await readTemporaryConsentLocatorFromTransaction(tx, selector());
    const locator = await storage.transaction(async tx => {
      const current = await currentLocator(tx);
      if (current) return { value: current, retiring: false };
      const retired = await retiredLocator(tx);
      return retired ? { value: retired, retiring: true } : null;
    });
    if (!locator || !live() || (entry.active && !locator.retiring)) return;
    if (pacing && (attempts >= maxAttemptsPerPass || !pacing.claim(entry, readTime()))) {
      throw new TemporaryConsentUnavailable();
    }
    attempts++;
    const operation = locator.retiring ? 'revoke' : 'issue';
    const expectedLocator = firstContactReturnBinding(locator.value);
    async function verifyEntry(tx) {
      if (!live()) return false;
      const stored = await (locator.retiring ? retiredLocator(tx) : currentLocator(tx));
      return Boolean(stored && firstContactReturnBinding(stored) === expectedLocator && live());
    }
    const authority = await acquire({ storage, entry, locator: locator.value, signal, requireCurrent: live, operation, verifyEntry });
    try {
      if (!authority || !isTime(authority.expiresAtMs) || typeof authority.requireCurrent !== 'function' ||
          typeof authority.withCurrent !== 'function') throw new TemporaryConsentUnavailable();
      const requestDeadline = operation === 'revoke' ? entry.offer.routeExpiresAtMs : entry.job.expiresAtMs;
      const deadline = Math.min(requestDeadline, authority.expiresAtMs);
      const operationSignal = authority.signal ?? signal;
      const mayUse = () => live() && !operationSignal?.aborted && readTime() < deadline && authority.requireCurrent() === true;

      async function held(work) {
        let result;
        await authority.withCurrent(async requireAuthority => {
          if (typeof requireAuthority !== 'function') throw new TemporaryConsentUnavailable();
          const current = () => mayUse() && requireAuthority() === true;
          function fence() { if (!current()) throw new TemporaryConsentUnavailable(); }
          result = await storage.transaction(async tx => {
            fence();
            if (!await verifyEntry(tx)) throw new TemporaryConsentUnavailable();
            fence();
            requireMailbox(authority, localProfileId, entry, operation);
            return work(tx, fence);
          }, fence);
          return true;
        });
        if (result === undefined) throw new TemporaryConsentUnavailable();
        return result;
      }

      if (!mayUse()) throw new TemporaryConsentUnavailable();
      requireMailbox(authority, localProfileId, entry, operation);
      const guard = (wireDeadline = deadline) => ({ signal: operationSignal, withSend: start => held((_tx, fence) => {
        fence();
        if (readTime() >= wireDeadline) throw new TemporaryConsentUnavailable();
        start();
        return true;
      }) });
      const { mailbox } = authority;
      async function save(change) {
        const next = await held(tx => saveTemporaryConsentFromTransaction(tx, { ...selector(), ...change }));
        if (!next) throw new TemporaryConsentUnavailable();
        entry = next;
      }
      if (operation === 'revoke') {
        await mailbox.invalidateDirectConsent({ digest: entry.offer.digest, requestId: revocationId(localProfileId, entry) }, guard());
        await save({ revoked: true });
        summary.activeChanged = Boolean(entry.active) || summary.activeChanged;
        return;
      }

      async function observeActive() {
        const observation = await mailbox.lookupDirectConsent({ digest: entry.offer.digest }, guard(entry.offer.routeExpiresAtMs));
        if (!observation.active) return false;
        const { sendRevision, receiveRevision, expiresAtMs } = observation;
        if (![sendRevision, receiveRevision, expiresAtMs].every(isTime) ||
            expiresAtMs <= readTime() || expiresAtMs > entry.offer.routeExpiresAtMs) throw new TemporaryConsentUnavailable();
        await save({ active: { sendRevision, receiveRevision, expiresAtMs } });
        summary.activeChanged = true;
        return true;
      }

      if (!entry.offer || readTime() >= entry.offer.challengeExpiresAtMs) {
        const previous = entry.offer;
        if (previous && readTime() < previous.routeExpiresAtMs && await observeActive()) return;
        const { direction, peerProfileId, peerDeviceId, requestId } = entry.job;
        const requesterId = direction === 'outgoing' ? localProfileId : peerProfileId;
        const offer = await mailbox.issueDirectConsent({ requesterId, requestId, includeRouteExpiry: true }, guard());
        const { digest, challengeExpiresAtMs, routeExpiresAtMs } = offer;
        if (offer.peerProfileId !== peerProfileId || offer.peerDeviceId !== peerDeviceId || !isId(digest) ||
            !isTime(challengeExpiresAtMs) || !isTime(routeExpiresAtMs) || routeExpiresAtMs <= Math.max(challengeExpiresAtMs, readTime())) {
          throw new TemporaryConsentUnavailable();
        }
        await save({ offer: { digest, challengeExpiresAtMs, routeExpiresAtMs },
          ...(previous && digest !== previous.digest && { replaceExpiredOffer: true }) });
      }
      // The exact offer commits before sending confirm so a lost response can
      // be recovered or revoked with the same digest.
      if (readTime() < entry.offer.challengeExpiresAtMs) {
        const confirmation = await mailbox.confirmDirectConsent({ digest: entry.offer.digest }, guard(entry.offer.challengeExpiresAtMs));
        if (!confirmation.committed) throw new TemporaryConsentUnavailable();
      }
      if (!await observeActive()) throw new TemporaryConsentUnavailable();
    } catch (error) {
      if (authority?.signal?.aborted && (error === authority.signal.reason || error?.name === 'AbortError')) {
        throw new TemporaryConsentUnavailable();
      }
      throw error;
    } finally {
      authority?.release?.();
    }
  }

  if (!live()) return summary;
  let entries;
  try {
    entries = await storage.transaction(async tx => {
      const nowMs = readTime();
      const current = await listTemporaryConsentsFromTransaction(tx, { localProfileId, nowMs });
      if (!pacing) return current;
      const retired = new Set();
      for (const entry of current) {
        if (!live()) return [];
        if (entry.offer && !entry.revoked &&
            !await isTemporaryConsentPairCurrentFromTransaction(tx, { storage, localProfileId, entry, nowMs })) retired.add(entry);
      }
      return pacing.order(current, retired, nowMs);
    });
  } catch (error) {
    if (!live() || shouldRetry(error)) return summary;
    throw error;
  }
  for (const entry of entries) {
    if (!live()) break;
    try {
      await process(entry);
    } catch (error) {
      if (!live()) break;
      if (!shouldRetry(error)) throw error;
      summary.pending++;
    }
  }
  return summary;
}

module.exports = { createTemporaryConsentPacing, processTemporaryFriendsConsents };
