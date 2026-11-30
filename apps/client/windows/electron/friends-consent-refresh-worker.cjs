'use strict';

const { activateFriendsConsentRefreshFromTransaction, readFriendsConsentRefreshAnchorFromTransaction,
  readFriendsConsentRefreshProposalFromTransaction, readFriendsDirectRouteFromTransaction,
  stageFriendsConsentRefreshFromTransaction } = require('./friends-consent-revocations.cjs');

class RefreshAuthorityLost extends Error {}

function sameAuthority(left, right) {
  return left.grantId === right.grantId && left.grantRevision === right.grantRevision &&
    left.localRosterHead === right.localRosterHead && left.peerRosterHead === right.peerRosterHead;
}

async function refreshFriendsConsent({ record, consent, storage, signal, leaseSignal, requireCurrent, clock = Date.now }) {
  const { digest: anchorDigest, localProfileId, direct, routeExpiresAtMs } = record;
  const { context, binding, authority: previousAuthority } = direct;
  const live = () => !signal.aborted && !leaseSignal.aborted && requireCurrent() === true;
  if (!live()) return null;
  const authority = await consent.authorizeRefresh({
    context: { ...context, expiresAtMs: context.kind === 'sibling' ? Math.min(context.expiresAtMs, routeExpiresAtMs) : routeExpiresAtMs },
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

module.exports = { refreshFriendsConsent };
