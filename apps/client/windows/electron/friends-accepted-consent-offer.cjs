'use strict';

const { readAuthenticatedDirectMailboxRoute } = require('./dm-relay-mailbox.cjs');
const { listPendingAcceptedConsentsFromTransaction } = require('./friends-accepted-consent.cjs');
const { acceptedConsentBinding } = require('./friends-accepted-consent-worker.cjs');

const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const unavailable = new Set([
  'DM_RELAY_MAILBOX_DENIED', 'DM_RELAY_MAILBOX_CLOSED', 'DM_RELAY_MAILBOX_PROTOCOL', 'DM_RELAY_MAILBOX_BUSY',
]);

class OfferUnavailable extends Error {}

function requireSelectedMailbox(mailbox, localProfileId, { localDeviceId, route }) {
  if (!mailbox?.supportsDirectConsentIssue) throw new OfferUnavailable();
  const auth = readAuthenticatedDirectMailboxRoute(mailbox, localProfileId, localDeviceId, 'send');
  readAuthenticatedDirectMailboxRoute(mailbox, localProfileId, localDeviceId, 'receive');
  if (auth.origin !== route.origin || auth.relayId !== route.relayId || auth.generationId !== route.generationId ||
      auth.tlsFingerprint !== route.tlsFingerprint) throw new OfferUnavailable();
}

// Main only. The provider must hold explicit current selection, active device
// authority and local profile/foreground authorization through withCurrent.
async function issueAcceptedConsentOffer({ storage, localProfileId, peerProfileId, authorize, requireCurrent, signal,
  includeRouteExpiry = false, now = Date.now }) {
  if (!isId(localProfileId) || !isId(peerProfileId) || localProfileId === peerProfileId ||
      typeof storage?.transaction !== 'function' || typeof requireCurrent !== 'function' || typeof now !== 'function') {
    throw new Error('Invalid Friends consent offer scope');
  }
  const live = () => !signal?.aborted && requireCurrent() === true;
  if (typeof authorize !== 'function' || !live()) return null;
  let observedAt = 0;
  function readTime() {
    const time = now();
    if (!isTime(time) || time < observedAt) throw new OfferUnavailable();
    observedAt = time;
    return time;
  }
  async function readJob(tx) {
    const [job] = await listPendingAcceptedConsentsFromTransaction(tx, { storage, localProfileId, peerProfileId, nowMs: readTime() });
    return job;
  }
  try {
    const job = await storage.transaction(readJob);
    if (!job || !live()) return null;
    const binding = acceptedConsentBinding(localProfileId, job);
    const context = Object.freeze({ localProfileId, ...job });
    const authority = await authorize({ operation: 'issue', context, binding, signal });
    if (!authority || authority.binding !== binding || !isTime(authority.expiresAtMs) ||
        typeof authority.requireCurrent !== 'function' || typeof authority.withCurrent !== 'function') return null;
    const { mailbox } = authority;
    const deadline = Math.min(job.expiresAtMs, authority.expiresAtMs);
    const mayProceed = () => live() && readTime() < deadline && authority.requireCurrent() === true;
    async function stillStored(tx) {
      const current = await readJob(tx);
      return current && acceptedConsentBinding(localProfileId, current) === binding;
    }
    if (!mayProceed()) return null;
    requireSelectedMailbox(mailbox, localProfileId, job);
    const requesterId = job.direction === 'outgoing' ? localProfileId : peerProfileId;
    const offer = await mailbox.issueDirectConsent({ requesterId, requestId: job.requestId,
      ...(includeRouteExpiry && { includeRouteExpiry: true }) }, { signal,
      async withSend(handoff) {
        let started = false;
        await authority.withCurrent(() => storage.transaction(async tx => {
          if (!mayProceed() || !await stillStored(tx) || !mayProceed()) throw new OfferUnavailable();
          requireSelectedMailbox(mailbox, localProfileId, job);
          handoff();
          started = true;
        }));
        if (!started) throw new OfferUnavailable();
      },
    });
    if (offer.peerProfileId !== job.peerProfileId || offer.peerDeviceId !== job.peerDeviceId) return null;
    let bound;
    await authority.withCurrent(async () => {
      bound = await storage.transaction(async tx => {
        if (!mayProceed() || !await stillStored(tx) || !mayProceed()) return null;
        requireSelectedMailbox(mailbox, localProfileId, job);
        // A persisted offer can identify an already active pair after its
        // original challenge expired. Only the local authority bounds this use.
        return Object.freeze({ digest: offer.digest, binding, expiresAtMs: deadline,
          ...(offer.routeExpiresAtMs !== undefined && { routeExpiresAtMs: offer.routeExpiresAtMs }) });
      });
    });
    return live() ? bound ?? null : null;
  } catch (error) {
    if (!live() || error instanceof OfferUnavailable || unavailable.has(error?.code)) return null;
    throw error;
  }
}

module.exports = { issueAcceptedConsentOffer };
