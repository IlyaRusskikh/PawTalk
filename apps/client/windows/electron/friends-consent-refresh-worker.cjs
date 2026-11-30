'use strict';

const { activateFriendsConsentRefreshFromTransaction, readFriendsConsentRefreshAnchorFromTransaction,
  readFriendsConsentRefreshProposalFromTransaction, readFriendsDirectRouteFromTransaction,
  findFriendsConsentRefreshProposalFromTransaction, rememberHistoricalFriendsConsentRefreshFromTransaction,
  stageFriendsConsentRefreshFromTransaction } = require('./friends-consent-revocations.cjs');

class RefreshAuthorityLost extends Error {}

function sameAuthority(left, right) {
  return left.grantId === right.grantId && left.grantRevision === right.grantRevision &&
    left.localRosterHead === right.localRosterHead && left.peerRosterHead === right.peerRosterHead;
}

function refreshContext(record) {
  const { context } = record.direct;
  const expiresAtMs = context.kind === 'sibling' ? Math.min(context.expiresAtMs, record.routeExpiresAtMs) : record.routeExpiresAtMs;
  return { ...context, expiresAtMs };
}

async function discoverFriendsConsentRoster({ record, consent, storage, signal, leaseSignal, requireCurrent, clock = Date.now }) {
  const { localProfileId, digest, direct } = record;
  const live = () => !signal.aborted && !leaseSignal.aborted && requireCurrent() === true;
  if (!live()) return false;
  const authority = await consent.authorizeRosterDiscovery({
    context: refreshContext(record), binding: direct.binding, previousAuthority: direct.authority,
    storage, signal: leaseSignal, requireCurrent: live,
  });
  if (!authority?.mailbox?.supportsDirectConsentRefreshRoster || authority.binding !== direct.binding ||
      !authority.rosterDiscovery || !live()) return false;
  const { knownRevision, knownHead, observe } = authority.rosterDiscovery;
  async function verifyAnchor(tx) {
    const stored = await readFriendsConsentRefreshAnchorFromTransaction(tx, { localProfileId, digest, nowMs: clock() });
    return stored?.direct.binding === direct.binding && sameAuthority(stored.direct.authority, direct.authority);
  }
  try {
    const { roster, chain } = await authority.mailbox.getDirectConsentRefreshRoster({ digest, knownRevision, knownHead }, {
      signal,
      withSend: start => authority.withCurrent(() => storage.transaction(async tx => {
        if (!live() || !authority.requireCurrent() || !await verifyAnchor(tx) || !await authority.verifyPair(tx) ||
            !live() || !authority.requireCurrent()) throw new RefreshAuthorityLost();
        start();
      })),
    });
    // Observation can advance the peer checkpoint. Acquire it outside the
    // guarded handoff, which holds the old checkpoint through network start.
    return live() && authority.requireCurrent() && chain.length > 0 ? observe(roster, chain, verifyAnchor) : false;
  } catch (error) {
    if (!live() || error instanceof RefreshAuthorityLost || error?.code === 'DM_RELAY_MAILBOX_DENIED' ||
        error?.code === 'DM_RELAY_MAILBOX_PROTOCOL') return false;
    throw error;
  }
}

async function recoverHistoricalFriendsConsentRefresh({ record, consent, storage, signal, leaseSignal, requireCurrent, clock = Date.now }) {
  const { localProfileId, digest: anchorDigest, direct } = record;
  const live = () => !signal.aborted && !leaseSignal.aborted && requireCurrent() === true;
  if (!live() || typeof consent.authorizeRosterDiscovery !== 'function') return false;
  const proposal = await storage.transaction(tx => findFriendsConsentRefreshProposalFromTransaction(tx, {
    localProfileId, anchorDigest, nowMs: clock(),
  }));
  if (!proposal || !live()) return false;
  const authority = await consent.authorizeRosterDiscovery({
    context: refreshContext(record), binding: direct.binding, previousAuthority: direct.authority,
    storage, signal: leaseSignal, requireCurrent: live,
  });
  if (!authority?.mailbox?.supportsDirectConsentRefreshCompletion || authority.binding !== direct.binding || !live()) return false;

  const { digest, routeExpiresAtMs } = proposal;
  const expected = { localProfileId, anchorDigest, digest };
  let latest = 0;
  function check() {
    const nowMs = clock();
    if (!Number.isSafeInteger(nowMs) || nowMs < latest || nowMs >= routeExpiresAtMs || !live() || !authority.requireCurrent()) {
      throw new RefreshAuthorityLost();
    }
    latest = nowMs;
    return nowMs;
  }
  function withWriter(work) {
    return authority.withCurrent(() => storage.transaction(async tx => {
      if (!await authority.verifyPair(tx)) throw new RefreshAuthorityLost();
      const current = await readFriendsConsentRefreshProposalFromTransaction(tx, { ...expected, nowMs: check() });
      if (current?.direct.binding !== direct.binding || current.direct.pin !== direct.pin ||
          !sameAuthority(current.direct.authority, proposal.direct.authority) || current.routeExpiresAtMs !== routeExpiresAtMs) {
        throw new RefreshAuthorityLost();
      }
      const result = await work(tx);
      check();
      return result;
    }, () => check()));
  }
  try {
    const completion = await authority.mailbox.getDirectConsentRefreshCompletion({ digest, anchorDigest }, {
      signal, withSend: start => withWriter(() => { check(); start(); }),
    });
    if (completion.localRosterHead !== proposal.direct.authority.localRosterHead ||
        completion.peerRosterHead !== proposal.direct.authority.peerRosterHead || completion.routeExpiresAtMs !== routeExpiresAtMs) {
      return false;
    }
    return (await withWriter(tx => rememberHistoricalFriendsConsentRefreshFromTransaction(tx, {
      ...expected, sendRevision: completion.sendRevision, receiveRevision: completion.receiveRevision, routeExpiresAtMs, nowMs: check(),
    }))) === true;
  } catch (error) {
    if (!live() || error instanceof RefreshAuthorityLost || error?.code === 'DM_RELAY_MAILBOX_DENIED' ||
        error?.code === 'DM_RELAY_MAILBOX_PROTOCOL') return false;
    throw error;
  }
}

async function refreshFriendsConsent({ record, consent, storage, signal, leaseSignal, requireCurrent, clock = Date.now }) {
  const { digest: anchorDigest, localProfileId, direct, routeExpiresAtMs } = record;
  const { context, binding, authority: previousAuthority } = direct;
  const live = () => !signal.aborted && !leaseSignal.aborted && requireCurrent() === true;
  if (!live()) return null;
  const authority = await consent.authorizeRefresh({
    context: refreshContext(record),
    binding, previousAuthority, storage, signal: leaseSignal, requireCurrent: live,
  });
  if (!authority?.mailbox?.supportsDirectConsentRefresh || authority.binding !== binding || !live()) return null;
  let latest = 0;
  function check() {
    const nowMs = clock();
    if (!Number.isSafeInteger(nowMs) || nowMs < latest || nowMs >= routeExpiresAtMs ||
        !live() || !authority.requireCurrent()) throw new RefreshAuthorityLost();
    latest = nowMs;
    return nowMs;
  }
  async function checkAnchor(tx) {
    const stored = await readFriendsConsentRefreshAnchorFromTransaction(tx, { localProfileId, digest: anchorDigest, nowMs: check() });
    if (stored?.direct.binding !== binding || stored.direct.pin !== direct.pin ||
        !sameAuthority(stored.direct.authority, previousAuthority) ||
        stored.active.sendRevision !== record.active.sendRevision || stored.active.receiveRevision !== record.active.receiveRevision) {
      throw new RefreshAuthorityLost();
    }
  }
  function withWriter(work) {
    return authority.withCurrent(() => storage.transaction(async tx => {
      if (!await authority.verifyPair(tx)) throw new RefreshAuthorityLost();
      await checkAnchor(tx);
      const result = await work(tx);
      check();
      return result;
    }, () => check()));
  }
  try {
    const offer = await authority.mailbox.issueDirectConsentRefresh({ digest: anchorDigest }, {
      signal, withSend: start => withWriter(() => { check(); start(); }),
    });
    if (offer.peerProfileId !== context.peerProfileId || offer.peerDeviceId !== context.peerDeviceId ||
        offer.localRosterHead !== authority.authority.localRosterHead || offer.peerRosterHead !== authority.authority.peerRosterHead ||
        offer.routeExpiresAtMs > routeExpiresAtMs || offer.routeExpiresAtMs <= check()) return null;
    const { digest, challengeExpiresAtMs } = offer;
    const expected = { localProfileId, anchorDigest, digest };
    const staged = await withWriter(tx => stageFriendsConsentRefreshFromTransaction(tx, {
      ...expected, authority: authority.authority, routeExpiresAtMs: offer.routeExpiresAtMs, challengeExpiresAtMs, nowMs: check(),
    }));
    if (!staged) return null;

    const withSend = start => withWriter(async tx => {
      const proposal = await readFriendsConsentRefreshProposalFromTransaction(tx, { ...expected, nowMs: check() });
      if (!proposal || !sameAuthority(proposal.direct.authority, authority.authority)) throw new RefreshAuthorityLost();
      check();
      start();
    });
    const lookup = () => authority.mailbox.lookupDirectConsent({ digest }, { signal, withSend });
    let status = await lookup();
    if (!status.active && check() < challengeExpiresAtMs) {
      const reply = await authority.mailbox.confirmDirectConsentRefresh({ digest, anchorDigest }, {
        signal,
        withSend: start => withSend(() => {
          if (check() >= challengeExpiresAtMs) throw new RefreshAuthorityLost();
          start();
        }),
      });
      if (!reply.committed) return { retry: true };
      status = await lookup();
    }
    if (!status.active) return { retry: true };
    if (status.expiresAtMs > offer.routeExpiresAtMs) return null;
    const updated = await withWriter(async tx => {
      const nowMs = check();
      if (!await activateFriendsConsentRefreshFromTransaction(tx, { ...expected, nowMs, sendRevision: status.sendRevision,
        receiveRevision: status.receiveRevision, expiresAtMs: status.expiresAtMs })) return null;
      return readFriendsDirectRouteFromTransaction(tx, { localProfileId, digest, nowMs });
    });
    return updated ? { record: updated } : null;
  } catch (error) {
    if (!live() || error instanceof RefreshAuthorityLost) return null;
    if (error?.code === 'DM_RELAY_MAILBOX_PROTOCOL') return null;
    return { retry: true };
  }
}

module.exports = { discoverFriendsConsentRoster, recoverHistoricalFriendsConsentRefresh, refreshFriendsConsent };
