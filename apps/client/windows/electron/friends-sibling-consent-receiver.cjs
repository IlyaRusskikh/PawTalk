'use strict';

const { openRelayMailbox, readAuthenticatedDirectMailboxRoute } = require('./dm-relay-mailbox.cjs');
const { validRelayPublicationGrant } = require('./dm-relay-session.cjs');
const { acquireNativeFriendsRequestRoute } = require('./friends-native-request-route.cjs');
const { readDirectConsentRoute } = require('./friends-sibling-consent-intent-store.cjs');
const { captureFriendsReauthPredecessorFromTransaction, noteFriendsDirectRouteFromTransaction, siblingConsentBinding,
  readFriendsTrackedConsentFromTransaction, trackFriendsConsentFromTransaction } = require('./friends-consent-revocations.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { verifyFriendsSignalIdentityProof } = require('./friends-signal-identity.cjs');

const isId = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const directScopes = 4 | 8;
const unavailable = Object.freeze({ status: 'unavailable' });
const retry = Object.freeze({ status: 'retry' });
const retryable = new Set(['DM_RELAY_MAILBOX_CLOSED', 'DM_RELAY_MAILBOX_BUSY']);
const siblingNamespace = 'friends-sibling-consent-receive';
const alternateNamespace = 'friends-alt-consent-receive';
const maxRecoveryItems = 16;
const maxAdvanceItems = 4;
const maxRecoveryBytes = 16 * 1024;
const deniedSessionRenewalMs = 30_000;

class SiblingReceiverAuthorityLost extends Error {}

function snapshotOf(roster) {
  const { localDeviceId, route, authority, selectionRevision, pairRevision, friendSinceMs } = roster;
  return Object.freeze({ localDeviceId, route, authority, selectionRevision, pairRevision, friendSinceMs });
}

function sameSnapshot(left, right) {
  return left.localDeviceId === right.localDeviceId && left.selectionRevision === right.selectionRevision &&
    left.pairRevision === right.pairRevision && left.friendSinceMs === right.friendSinceMs &&
    ['origin', 'relayId', 'generationId', 'tlsFingerprint'].every(field => left.route[field] === right.route[field]) &&
    ['grantId', 'grantRevision', 'localRosterHead', 'peerRosterHead'].every(field => left.authority[field] === right.authority[field]);
}

function validInput(input) {
  return input && isId(input.profileId) && isId(input.peerId) && input.profileId !== input.peerId &&
    typeof input.storage?.transaction === 'function' && typeof input.requireCurrent === 'function' && Boolean(input.signal);
}

function readSnapshot(input) {
  const { localDeviceId, selectionRevision, pairRevision, friendSinceMs } = input ?? {};
  const { grantId, grantRevision, localRosterHead, peerRosterHead } = input?.authority ?? {};
  const route = readDirectConsentRoute(input?.route);
  if (![localDeviceId, localRosterHead, peerRosterHead].every(isId) || !route || !validRelayPublicationGrant(grantId) ||
      ![selectionRevision, pairRevision, friendSinceMs, grantRevision].every(isTime)) throw invalidRecovery();
  return snapshotOf({ localDeviceId, route, authority: Object.freeze({ grantId, grantRevision, localRosterHead, peerRosterHead }),
    selectionRevision, pairRevision, friendSinceMs });
}

const invalidRecovery = () => new Error('Invalid protected sibling consent recovery');
const recoveryKey = (input, snapshot) => [input.profileId, snapshot.localDeviceId, input.peerId].join('.');
const ticketKey = record => record.attemptId + record.ticket;

function readOffer(input, authority) {
  const { digest, challengeExpiresAtMs, routeExpiresAtMs, localRosterHead, peerRosterHead } = input ?? {};
  if (!isId(digest) || !isTime(challengeExpiresAtMs) || !isTime(routeExpiresAtMs) || routeExpiresAtMs <= challengeExpiresAtMs ||
      (authority && (localRosterHead !== authority.localRosterHead || peerRosterHead !== authority.peerRosterHead))) return null;
  return Object.freeze({ digest, challengeExpiresAtMs, routeExpiresAtMs, ...(authority && { localRosterHead, peerRosterHead }) });
}

function sameOffer(left, right) {
  return left?.digest === right.digest && left.challengeExpiresAtMs === right.challengeExpiresAtMs &&
    left.routeExpiresAtMs === right.routeExpiresAtMs && left.localRosterHead === right.localRosterHead &&
    left.peerRosterHead === right.peerRosterHead;
}

async function readRecovery(tx, namespace, input, snapshot) {
  const raw = await tx.getState(namespace, recoveryKey(input, snapshot));
  if (raw === null) return [];
  let canonical;
  try {
    if (!Buffer.isBuffer(raw) || raw.length > maxRecoveryBytes) throw invalidRecovery();
    const decoded = JSON.parse(raw.toString('utf8'));
    const saved = readSnapshot(decoded?.snapshot);
    if (saved.localDeviceId !== snapshot.localDeviceId || !Array.isArray(decoded.items) ||
        !decoded.items.length || decoded.items.length > maxRecoveryItems) throw invalidRecovery();
    const items = decoded.items.map(({ attemptId, ticket, peerDeviceId, expiresAtMs, authorizedAtMs, recoverUntilMs,
      offer, dispatchAtMs, promotedAtMs }) => {
      const alternate = namespace === alternateNamespace;
      const ready = offer === undefined ? undefined : readOffer(offer, alternate ? saved.authority : undefined);
      if (![attemptId, ticket, peerDeviceId].every(isId) || ![expiresAtMs, authorizedAtMs, recoverUntilMs].every(isTime) ||
          authorizedAtMs < saved.friendSinceMs || authorizedAtMs >= expiresAtMs || expiresAtMs > recoverUntilMs ||
          ready === null || (ready && ready.challengeExpiresAtMs <= authorizedAtMs)) throw invalidRecovery();
      if (dispatchAtMs !== undefined && (!alternate || !ready || !isTime(dispatchAtMs) || dispatchAtMs < authorizedAtMs ||
          dispatchAtMs >= ready.challengeExpiresAtMs || dispatchAtMs >= recoverUntilMs)) throw invalidRecovery();
      if (promotedAtMs !== undefined && (dispatchAtMs === undefined || !isTime(promotedAtMs) || promotedAtMs < dispatchAtMs ||
          promotedAtMs >= ready.routeExpiresAtMs || promotedAtMs >= recoverUntilMs)) throw invalidRecovery();
      return { attemptId, ticket, peerDeviceId, expiresAtMs, authorizedAtMs, recoverUntilMs, ...(ready && { offer: ready }),
        ...(dispatchAtMs !== undefined && { dispatchAtMs }), ...(promotedAtMs !== undefined && { promotedAtMs }) };
    });
    canonical = Buffer.from(JSON.stringify({ version: 1, profileId: input.profileId, peerId: input.peerId, snapshot: saved, items }));
    if (!raw.equals(canonical) || items.some((item, index) => index > 0 && ticketKey(items[index - 1]) >= ticketKey(item))) {
      throw invalidRecovery();
    }
    return sameSnapshot(saved, snapshot) ? items : [];
  } catch {
    throw invalidRecovery();
  } finally {
    if (Buffer.isBuffer(raw)) raw.fill(0);
    canonical?.fill(0);
  }
}

function matchesNotice(item, notice, at) {
  return ticketKey(item) === ticketKey(notice) && item.peerDeviceId === notice.peerDeviceId &&
    item.authorizedAtMs <= at && at < item.recoverUntilMs;
}

function readyHint(notice, snapshot, roster, offer) {
  return Object.freeze({ status: 'ready', ...offer, peerProfileId: notice.peerId, peerDeviceId: notice.peerDeviceId,
    attemptId: notice.attemptId, expiresAtMs: Math.min(notice.deadline, roster.expiresAtMs, offer.challengeExpiresAtMs),
    scope: Object.freeze({ localProfileId: notice.profileId, peerProfileId: notice.peerId, ...snapshot }) });
}

async function saveRecovery(tx, namespace, input, snapshot, items) {
  const raw = Buffer.from(JSON.stringify({ version: 1, profileId: input.profileId, peerId: input.peerId, snapshot, items }));
  try {
    if (raw.length > maxRecoveryBytes) throw invalidRecovery();
    await tx.putState(namespace, recoveryKey(input, snapshot), raw);
  } finally {
    raw.fill(0);
  }
}

// This receiver is called by trusted main code with current protected profile
// access. It discovers and accepts a collector invitation for an existing
// friend. Acceptance yields a peer-bound offer hint, never a delivery grant.
function createFriendsConsentReceiver({ identity, devices, rosters, consent, api, clock = Date.now, openTLS,
  enableReauthPredecessorCapture = false }, alternate) {
  if (typeof identity?.get !== 'function' || typeof devices?.get !== 'function' || typeof rosters?.readStoredProof !== 'function' ||
      typeof consent?.withTextRoster !== 'function' || typeof clock !== 'function') {
    throw new TypeError('Trusted sibling consent receipt authority is required');
  }
  const namespace = alternate ? alternateNamespace : siblingNamespace;
  const listMethod = alternate ? 'listAlternateConsentRequests' : 'listSiblingConsentRequests';
  const acceptMethod = alternate ? 'acceptAlternateConsent' : 'acceptSiblingConsent';
  let tokens = new WeakMap();
  const sessions = new Map();
  let advanceAfter;

  function invalidate() {
    tokens = new WeakMap();
    advanceAfter = undefined;
    for (const { mailbox } of sessions.values()) mailbox.close();
    sessions.clear();
  }

  async function withMailbox(input, startAt, stillOwned, expected, work) {
    let previousTime = startAt;
    function readTime() {
      const at = clock();
      if (!isTime(at) || at < previousTime || !stillOwned() || input.signal.aborted || input.requireCurrent() !== true) return null;
      previousTime = at;
      return at;
    }
    const live = () => readTime() !== null;
    const args = { ...input, requireCurrent: live };
    const { storage, profileId, peerId, signal } = input;

    // Keep the roster gates only around local verification and synchronous
    // network handoff. Neither signing nor a network reply runs inside them.
    function underRoster(snapshot, action, commitCurrent) {
      return consent.withTextRoster(args, roster => {
        if (snapshot && !sameSnapshot(snapshot, snapshotOf(roster))) return null;
        return storage.transaction(async tx => {
          const at = readTime();
          if (at === null || at >= roster.expiresAtMs || !roster.requireCurrent() || !await roster.verifyPair(tx) ||
              !live() || !roster.requireCurrent()) return null;
          return action(roster, at, tx);
        }, () => {
          const at = readTime();
          if (at === null || (expected && at >= expected.deadline) || !roster.requireCurrent() ||
              (commitCurrent && !commitCurrent(at))) throw new SiblingReceiverAuthorityLost();
        });
      });
    }

    if (!live()) return unavailable;
    let lease;
    let mailbox;
    let sessionKey;
    let cached;
    try {
      const initial = await underRoster(expected?.snapshot, async (roster, at, tx) => {
        const snapshot = snapshotOf(roster);
        if (expected && (at >= expected.deadline || !roster.deviceIds.includes(expected.peerDeviceId) ||
            (expected.verify && !await expected.verify(tx, snapshot, at)))) return null;
        return snapshot;
      });
      if (!initial || !live()) return unavailable;
      lease = await acquireNativeFriendsRequestRoute({ identity, devices, rosters, storage, route: initial.route,
        profileId, localDeviceId: initial.localDeviceId, peerProfileId: peerId, signal, requireCurrent: live, clock: readTime });
      if (!lease || lease.rosterHead !== initial.authority.localRosterHead || !live()) return unavailable;
      const checkPeer = (roster, at) => !expected || (at < expected.deadline && roster.deviceIds.includes(expected.peerDeviceId));
      const withSend = async (start, verifyRecorded) => {
        const handedOff = await underRoster(initial, async (roster, at, tx) => {
          if (!lease.requireCurrent() || !checkPeer(roster, at) || (verifyRecorded && !await verifyRecorded(tx, initial, at))) return false;
          const currentAt = readTime();
          if (currentAt === null || !checkPeer(roster, currentAt) || !lease.requireCurrent() || !roster.requireCurrent()) return false;
          start();
          return true;
        });
        if (handedOff !== true) throw new SiblingReceiverAuthorityLost();
      };
      const { origin, relayId, generationId, tlsFingerprint: fingerprint } = initial.route;
      sessionKey = JSON.stringify([origin, relayId, generationId, fingerprint, profileId, initial.localDeviceId,
        lease.rosterHead, initial.authority.grantId, initial.authority.grantRevision]);
      cached = sessions.get(sessionKey);
      mailbox = cached?.mailbox;
      if (mailbox) {
        try {
          readAuthenticatedDirectMailboxRoute(mailbox, profileId, initial.localDeviceId, 'send');
        } catch {
          sessions.delete(sessionKey);
          mailbox.close();
          mailbox = undefined;
        }
      }
      if (!mailbox) {
        mailbox = await openRelayMailbox({ origin, signal: lease.policySignal ? AbortSignal.any([signal, lease.policySignal].filter(Boolean)) : signal,
          ...(openTLS && { openTLS }),
          expected: { profileId, deviceId: initial.localDeviceId, rosterHead: lease.rosterHead,
            relayId, generationId, fingerprint, scopes: directScopes },
          signChallenge: lease.signChallenge, withHandshakeSend: withSend });
        if (!live()) {
          mailbox.close();
          return unavailable;
        }
        if (!sessions.has(sessionKey) && sessions.size >= 8) {
          const [oldest, old] = sessions.entries().next().value;
          sessions.delete(oldest);
          old.mailbox.close();
        }
        sessions.get(sessionKey)?.mailbox.close();
        cached = { mailbox, acceptedAtMs: readTime() };
        sessions.set(sessionKey, cached);
      }
      if (!(alternate ? mailbox.supportsAlternateConsent : mailbox.supportsSiblingConsent) || !lease.requireCurrent()) return unavailable;

      const result = await work({ mailbox, withSend, inspect: (action, commitCurrent) => underRoster(initial, (roster, at, tx) =>
        lease.requireCurrent() && checkPeer(roster, at) ? action(initial, roster, at, tx) : unavailable, commitCurrent) }) ?? unavailable;
      if (result !== unavailable && live()) cached.acceptedAtMs = previousTime;
      return result;
    } catch (error) {
      const reusableDenial = error?.code === 'DM_RELAY_MAILBOX_DENIED' &&
        clock() - cached?.acceptedAtMs < deniedSessionRenewalMs;
      if (mailbox && sessions.get(sessionKey) === cached && !reusableDenial &&
          ['DM_RELAY_MAILBOX_DENIED', 'DM_RELAY_MAILBOX_CLOSED', 'DM_RELAY_MAILBOX_PROTOCOL'].includes(error?.code)) {
        sessions.delete(sessionKey);
        mailbox.close();
      }
      if (!live() || error instanceof SiblingReceiverAuthorityLost ||
          error?.code === 'DM_RELAY_MAILBOX_DENIED' || error?.code === 'DM_RELAY_MAILBOX_PROTOCOL') return unavailable;
      if (retryable.has(error?.code)) return retry;
      throw error;
    } finally {
      lease?.release();
    }
  }

  async function list(input) {
    if (!validInput(input)) return unavailable;
    const current = tokens;
    return withMailbox(input, 0, () => tokens === current, null, async ({ mailbox, withSend, inspect }) => {
      const { items } = await mailbox[listMethod]({ withSend, signal: input.signal });
      return inspect(async (snapshot, roster, at, tx) => {
        const eligible = [];
        const known = new Map(items.filter(notice => notice.peerProfileId === input.peerId &&
          roster.deviceIds.includes(notice.peerDeviceId) && notice.expiresAtMs > at).map(notice => [ticketKey(notice), notice]));
        for (const recovery of await readRecovery(tx, namespace, input, snapshot)) {
          if (alternate && recovery.offer) {
            known.delete(ticketKey(recovery));
          } else if (at >= recovery.authorizedAtMs && at < recovery.recoverUntilMs && roster.deviceIds.includes(recovery.peerDeviceId)) {
            known.set(ticketKey(recovery), recovery);
          }
        }
        for (const notice of known.values()) {
          const token = Object.freeze({});
          const expiresAtMs = Math.min(roster.expiresAtMs, notice.expiresAtMs);
          const deadline = Math.min(roster.expiresAtMs, notice.recoverUntilMs ?? expiresAtMs);
          current.set(token, { snapshot, profileId: input.profileId, peerId: input.peerId, peerDeviceId: notice.peerDeviceId,
            attemptId: notice.attemptId, ticket: notice.ticket, expiresAtMs, deadline, observedAtMs: at,
            authorizedAtMs: notice.authorizedAtMs, busy: false });
          eligible.push(Object.freeze({ token, peerDeviceId: notice.peerDeviceId, expiresAtMs: deadline,
            ...(notice.authorizedAtMs !== undefined && { authorized: true }) }));
        }
        return Object.freeze({ status: 'ready', items: Object.freeze(eligible) });
      });
    });
  }

  async function accept(input) {
    if (!validInput(input)) return unavailable;
    const token = input.token;
    const current = tokens;
    const notice = current.get(token);
    if (!notice || notice.busy || notice.profileId !== input.profileId || notice.peerId !== input.peerId) return unavailable;

    notice.busy = true;
    try {
      const result = await withMailbox(input, notice.observedAtMs, () => tokens === current && current.get(token) === notice, notice,
        async ({ mailbox, withSend, inspect }) => {
          // Commit authorization before network handoff. A crash after the
          // server settles the invitation leaves its exact recovery ticket.
          const prepared = await inspect(async (snapshot, roster, at, tx) => {
            const items = (await readRecovery(tx, namespace, input, snapshot)).filter(item =>
              item.recoverUntilMs > at && (!alternate || !item.offer || item.offer.challengeExpiresAtMs > at));
            const previous = items.find(item => ticketKey(item) === ticketKey(notice));
            if (previous) {
              if (!matchesNotice(previous, notice, at)) return unavailable;
              if (previous.offer) return previous.offer.routeExpiresAtMs > at && (!alternate || previous.offer.challengeExpiresAtMs > at)
                ? readyHint(notice, snapshot, roster, previous.offer) : unavailable;
              return true;
            }
            if (notice.authorizedAtMs !== undefined || items.length >= maxRecoveryItems || at >= notice.expiresAtMs) return unavailable;
            items.push({ attemptId: notice.attemptId, ticket: notice.ticket, peerDeviceId: notice.peerDeviceId,
              expiresAtMs: notice.expiresAtMs, authorizedAtMs: at, recoverUntilMs: roster.expiresAtMs });
            items.sort((left, right) => ticketKey(left) < ticketKey(right) ? -1 : 1);
            await saveRecovery(tx, namespace, input, snapshot, items);
            return true;
          });
          if (prepared !== true) return prepared ?? unavailable;
          const reply = await mailbox[acceptMethod]({ attemptId: notice.attemptId, ticket: notice.ticket },
            { signal: input.signal, withSend: start => withSend(start, async (tx, snapshot, at) =>
              (await readRecovery(tx, namespace, input, snapshot)).some(item => matchesNotice(item, notice, at))) });
          return inspect(async (snapshot, roster, at, tx) => {
            const latest = Math.min(notice.deadline, roster.expiresAtMs);
            if (reply.state === 'pending' && reply.expiresAtMs > at) {
              return Object.freeze({ status: 'pending', expiresAtMs: Math.min(latest, reply.expiresAtMs) });
            }
            const offer = readOffer(reply, alternate ? snapshot.authority : undefined);
            if (reply.state !== 'ready' || reply.peerProfileId !== notice.peerId || reply.peerDeviceId !== notice.peerDeviceId ||
                !offer || offer.challengeExpiresAtMs <= at || (alternate && offer.routeExpiresAtMs > roster.expiresAtMs)) return unavailable;
            const items = await readRecovery(tx, namespace, input, snapshot);
            const accepted = items.find(item => matchesNotice(item, notice, at));
            if (!accepted || (accepted.offer && !sameOffer(accepted.offer, offer))) return unavailable;
            if (!accepted.offer) await saveRecovery(tx, namespace, input, snapshot, items.map(item => item === accepted ? { ...item, offer } : item));
            return readyHint(notice, snapshot, roster, offer);
          });
        });
      if (result.status !== 'retry' && result.status !== 'pending') current.delete(token);
      return result;
    } finally {
      notice.busy = false;
    }
  }

  async function readAcceptedOffers(input, read) {
    if (!validInput(input)) return unavailable;
    const current = tokens;
    const live = () => tokens === current && !input.signal.aborted && input.requireCurrent() === true;
    if (!live()) return unavailable;
    return await consent.withTextRoster({ ...input, requireCurrent: live }, roster => input.storage.transaction(async tx => {
      const snapshot = snapshotOf(roster);
      if (!live() || !await roster.verifyPair(tx) || !roster.requireCurrent()) return unavailable;
      const items = await readRecovery(tx, namespace, input, snapshot);
      const at = clock();
      if (!isTime(at) || !live() || !roster.requireCurrent() || at >= roster.expiresAtMs) return unavailable;
      return read(items.filter(item => item.offer && item.promotedAtMs === undefined &&
        at >= item.authorizedAtMs && at < item.recoverUntilMs && item.offer.routeExpiresAtMs > at &&
        item.offer.routeExpiresAtMs <= roster.expiresAtMs && roster.deviceIds.includes(item.peerDeviceId)), snapshot, roster, at);
    })) ?? unavailable;
  }

  function readAccepted(input) {
    return readAcceptedOffers(input, (items, snapshot, roster, at) => {
      const offers = items.filter(item => item.offer.challengeExpiresAtMs > at).map(item => readyHint({
        ...item, deadline: item.recoverUntilMs, profileId: input.profileId, peerId: input.peerId,
      }, snapshot, roster, item.offer));
      return Object.freeze({ status: 'ready', items: Object.freeze(offers) });
    });
  }

  async function promoteActiveOffer({ input, hint, offer, snapshot, stillOwned, mailbox, guard, inspect, verify, reply, savePromotion }) {
    const context = Object.freeze({ kind: 'sibling', localProfileId: input.profileId, peerProfileId: input.peerId,
      localDeviceId: snapshot.localDeviceId, peerDeviceId: hint.peerDeviceId, requestId: hint.attemptId,
      pairRevision: snapshot.pairRevision, friendSinceMs: snapshot.friendSinceMs,
      expiresAtMs: offer.routeExpiresAtMs, route: snapshot.route, selectionRevision: snapshot.selectionRevision });
    const binding = siblingConsentBinding(context, 'receiver');
    const peer = await consent.authorize({ context, binding, storage: input.storage, signal: input.signal,
      expectedAuthority: snapshot.authority, localOnly: true,
      requireCurrent: () => stillOwned() && !input.signal.aborted && input.requireCurrent() === true });
    const peerRosterHead = snapshot.authority.peerRosterHead;
    const peerDevice = peer?.peerDevice;
    if (peer?.binding !== binding || !peer.requireCurrent() || peerDevice?.peerProfileId !== input.peerId ||
        peerDevice.deviceId !== hint.peerDeviceId || peerDevice.rosterHead !== peerRosterHead) return unavailable;
    const proof = await mailbox.fetchConsentSignalIdentity({ digest: offer.digest, peerProfileId: input.peerId,
      peerDeviceId: hint.peerDeviceId, peerRosterHead }, guard);
    let expiresAtMs;
    return inspect(async (authority, roster, at, tx) => {
      expiresAtMs = Math.min(reply.expiresAtMs, context.expiresAtMs, roster.expiresAtMs, peer.expiresAtMs);
      if (expiresAtMs <= at || !peer.requireCurrent() || !await verify(tx, authority, at)) return unavailable;
      const key = verifyFriendsSignalIdentityProof({ api, proof, device: peerDevice, peerProfileId: input.peerId, nowMs: at });
      if (!key) return unavailable;
      const pin = Buffer.from(key.publicKey.serialize()).toString('base64url');
      const { sendRevision, receiveRevision } = reply;
      const tracked = await trackFriendsConsentFromTransaction(tx, { localProfileId: input.profileId, job: context,
        digest: offer.digest, routeExpiresAtMs: offer.routeExpiresAtMs, nowMs: at,
        direct: { context, binding, pin, authority: authority.authority, bootstrapRole: 'receiver' } });
      if (!tracked) return unavailable;
      const observed = await noteFriendsDirectRouteFromTransaction(tx, { localProfileId: input.profileId,
        digest: offer.digest, binding, sendRevision, receiveRevision, expiresAtMs, observedAtMs: at });
      if (!observed || (savePromotion && !await savePromotion(tx, authority, at))) throw new SiblingReceiverAuthorityLost();
      if (enableReauthPredecessorCapture === true) await captureFriendsReauthPredecessorFromTransaction(tx,
        { localProfileId: input.profileId, digest: offer.digest, nowMs: at,
          pairStore: new FriendsPairStore({ storage: input.storage, localProfileId: input.profileId }) });
      return Object.freeze({ status: 'active-snapshot', context, binding, digest: offer.digest,
        sendRevision, receiveRevision, expiresAtMs, observedAtMs: at });
    }, at => (expiresAtMs === undefined || at < expiresAtMs) && peer.requireCurrent());
  }

  async function advanceAlternateOffer(input, item, snapshot, stillOwned) {
    const { offer, attemptId, peerDeviceId } = item;
    const { profileId, peerId, signal } = input;
    const readItem = async (tx, at) => (await readRecovery(tx, namespace, input, snapshot)).find(saved =>
      matchesNotice(saved, item, at) && !saved.promotedAtMs && sameOffer(saved.offer, offer));
    const verify = async (tx, _snapshot, at) => {
      const saved = await readItem(tx, at);
      if (!saved?.dispatchAtMs || at < saved.dispatchAtMs) return false;
      const tracked = await readFriendsTrackedConsentFromTransaction(tx, { localProfileId: profileId, digest: offer.digest, nowMs: at });
      return tracked?.localDeviceId === snapshot.localDeviceId && tracked.peerProfileId === peerId &&
        tracked.peerDeviceId === peerDeviceId && tracked.offerRequestId === attemptId &&
        tracked.routeExpiresAtMs === offer.routeExpiresAtMs && JSON.stringify(tracked.route) === JSON.stringify(snapshot.route);
    };
    const expected = { snapshot, peerDeviceId, deadline: Math.min(item.recoverUntilMs, offer.routeExpiresAtMs),
      verify: async (tx, _snapshot, at) => Boolean(await readItem(tx, at)) };
    return withMailbox(input, item.authorizedAtMs, stillOwned, expected, async ({ mailbox, withSend, inspect }) => {
      if (!mailbox.supportsConsentPreKey) return unavailable;
      const guard = { signal, withSend: start => withSend(start, verify) };
      const lookup = () => mailbox.lookupDirectConsent({ digest: offer.digest }, guard);
      let status;
      if (item.dispatchAtMs !== undefined) {
        status = await lookup();
      } else {
        const prepared = await inspect(async (_snapshot, _roster, at, tx) => {
          const saved = await readItem(tx, at);
          if (!saved || at >= offer.challengeExpiresAtMs) return false;
          if (saved.dispatchAtMs !== undefined) return verify(tx, snapshot, at);
          const tracked = await trackFriendsConsentFromTransaction(tx, { localProfileId: profileId, digest: offer.digest,
            routeExpiresAtMs: offer.routeExpiresAtMs, nowMs: at, job: { localDeviceId: snapshot.localDeviceId,
              peerProfileId: peerId, peerDeviceId, route: snapshot.route, requestId: attemptId } });
          if (!tracked) return false;
          const items = await readRecovery(tx, namespace, input, snapshot);
          await saveRecovery(tx, namespace, input, snapshot, items.map(record => ticketKey(record) === ticketKey(saved)
            ? { ...record, dispatchAtMs: at } : record));
          return true;
        }, at => at < offer.challengeExpiresAtMs);
        if (prepared !== true) return unavailable;
      }
      if (!status?.active && clock() < offer.challengeExpiresAtMs) {
        const reply = await mailbox.confirmAlternateConsent({ digest: offer.digest }, { signal, withSend: start =>
          withSend(start, (tx, authority, at) => at < offer.challengeExpiresAtMs && verify(tx, authority, at)) });
        if (!reply.committed) return unavailable;
        status = await lookup();
      }
      if (!status?.active || status.sendRevision !== 1 || status.receiveRevision !== 1 ||
          status.expiresAtMs > offer.routeExpiresAtMs) return unavailable;
      return promoteActiveOffer({ input, hint: { attemptId, peerDeviceId }, offer, snapshot, stillOwned,
        mailbox, guard, inspect, verify, reply: status, async savePromotion(tx, _authority, at) {
          const saved = await readItem(tx, at);
          if (!saved?.dispatchAtMs) return false;
          const items = await readRecovery(tx, namespace, input, snapshot);
          await saveRecovery(tx, namespace, input, snapshot, items.map(record => ticketKey(record) === ticketKey(saved)
            ? { ...record, promotedAtMs: at } : record));
          return true;
        } });
    });
  }

  async function advance(input) {
    if (typeof api?.PublicKey?.deserialize !== 'function' || typeof consent.authorize !== 'function') return { committed: 0 };
    const current = tokens;
    const stillOwned = () => tokens === current;
    const pending = await readAcceptedOffers(input, (items, snapshot, _roster, at) => ({
      items: items.filter(item => item.dispatchAtMs !== undefined || item.offer.challengeExpiresAtMs > at), snapshot,
    }));
    let committed = 0;
    if (pending.items?.length && stillOwned()) {
      const { items, snapshot } = pending;
      const start = items.findIndex(item => ticketKey(item) === advanceAfter) + 1;
      const ordered = items.slice(start).concat(items.slice(0, start));
      for (const item of ordered.slice(0, maxAdvanceItems)) {
        if (!stillOwned() || input.signal.aborted || input.requireCurrent() !== true) break;
        advanceAfter = ticketKey(item);
        const result = await advanceAlternateOffer(input, item, snapshot, stillOwned);
        if (result?.status === 'active-snapshot') committed++;
      }
    }
    return { committed };
  }

  async function offerOperation(input, operation) {
    if (!validInput(input)) return unavailable;
    const confirming = operation === 'confirm';
    const promoting = operation === 'promote';
    if (promoting && (typeof api?.PublicKey?.deserialize !== 'function' || typeof consent.authorize !== 'function')) return unavailable;
    const hint = input.offer;
    const offer = readOffer(hint);
    if (!offer || hint.status !== 'ready' || !isId(hint.attemptId) || !isId(hint.peerDeviceId) ||
        hint.scope?.localProfileId !== input.profileId || hint.scope.peerProfileId !== input.peerId || hint.peerProfileId !== input.peerId) {
      return unavailable;
    }
    let snapshot;
    try {
      snapshot = readSnapshot(hint.scope);
    } catch {
      return unavailable;
    }
    const current = tokens;
    const verify = async (tx, _snapshot, at) => (await readRecovery(tx, namespace, input, snapshot)).some(item =>
      item.attemptId === hint.attemptId && item.peerDeviceId === hint.peerDeviceId &&
      item.authorizedAtMs <= at && at < item.recoverUntilMs && sameOffer(item.offer, offer));
    const expected = { snapshot, peerDeviceId: hint.peerDeviceId, verify,
      deadline: confirming ? offer.challengeExpiresAtMs : offer.routeExpiresAtMs };
    const stillOwned = () => tokens === current;
    return withMailbox(input, 0, stillOwned, expected, async ({ mailbox, withSend, inspect }) => {
      if (promoting && !mailbox.supportsConsentPreKey) return unavailable;
      const track = async (tx, authority, at) => {
        if (!await verify(tx, authority, at)) return false;
        // Consent may need revocation as soon as this device confirms. Without
        // an authenticated Signal pin this record grants no direct route use.
        return trackFriendsConsentFromTransaction(tx, { localProfileId: input.profileId, digest: offer.digest,
          routeExpiresAtMs: offer.routeExpiresAtMs, nowMs: at, job: { localDeviceId: authority.localDeviceId,
            peerProfileId: input.peerId, peerDeviceId: hint.peerDeviceId, route: authority.route, requestId: hint.attemptId } });
      };
      if (confirming && await inspect((authority, _roster, at, tx) => track(tx, authority, at)) !== true) return unavailable;
      const method = confirming ? 'confirmDirectConsent' : 'lookupDirectConsent';
      const guard = { signal: input.signal, withSend: start => withSend(start, confirming ? track : verify) };
      const reply = await mailbox[method]({ digest: offer.digest }, guard);
      if (promoting && reply.active) {
        return promoteActiveOffer({ input, hint, offer, snapshot, stillOwned, mailbox, guard, inspect, verify, reply });
      }
      return inspect(async (authority, roster, at, tx) => {
        if (!await verify(tx, authority, at)) return unavailable;
        if (confirming) return Object.freeze({ status: 'confirmed', committed: reply.committed });
        if (!reply.active) return Object.freeze({ status: 'inactive' });
        const expiresAtMs = Math.min(reply.expiresAtMs, offer.routeExpiresAtMs, roster.expiresAtMs);
        return expiresAtMs > at ? Object.freeze({ status: 'active', sendRevision: reply.sendRevision,
          receiveRevision: reply.receiveRevision, expiresAtMs }) : unavailable;
      });
    });
  }

  if (alternate) return Object.freeze({ list, accept, readAccepted, advance, invalidate });
  return Object.freeze({ list, accept, confirm: input => offerOperation(input, 'confirm'),
    lookup: input => offerOperation(input, 'lookup'), promote: input => offerOperation(input, 'promote'), invalidate });
}

function createFriendsSiblingConsentReceiver(input) {
  return createFriendsConsentReceiver(input, false);
}

function createFriendsAlternateConsentReceiver(input) {
  return createFriendsConsentReceiver(input, true);
}

module.exports = { createFriendsSiblingConsentReceiver, createFriendsAlternateConsentReceiver };
