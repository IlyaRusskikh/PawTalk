'use strict';

const { randomBytes } = require('node:crypto');
const { listFriendsConsentRefreshAnchorsFromTransaction, readFriendsConsentRefreshAnchorFromTransaction } =
  require('./friends-consent-revocations.cjs');

const namespace = 'friends-alternate-device-requests';
const isDigest = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
class AlternateAuthorityLost extends Error {}

function createFriendsAlternateDeviceRequests({ consent, clock = Date.now }) {
  const bindContext = record => ({ ...record.direct.context, expiresAtMs: record.routeExpiresAtMs });

  async function verifyAnchor(tx, record) {
    const stored = await readFriendsConsentRefreshAnchorFromTransaction(tx, {
      localProfileId: record.localProfileId, digest: record.digest, nowMs: clock(),
    });
    return stored?.direct.binding === record.direct.binding && stored.direct.pin === record.direct.pin &&
      stored.active.sendRevision === record.active.sendRevision && stored.active.receiveRevision === record.active.receiveRevision;
  }

  function authorize(input, record, discover = false) {
    const { storage, signal, requireCurrent } = input;
    return consent.authorizeAlternate({
      context: bindContext(record), binding: record.direct.binding, previousAuthority: record.direct.authority,
      storage, signal, requireCurrent,
    }, discover);
  }

  function withWriter({ storage, requireCurrent }, record, authority, work) {
    const live = () => requireCurrent() && authority.requireCurrent();
    return authority.withCurrent(() => storage.transaction(async tx => {
      if (!live() || !await verifyAnchor(tx, record) || !await authority.verifyPair(tx) || !live()) throw new AlternateAuthorityLost();
      const result = await work(tx);
      if (!live()) throw new AlternateAuthorityLost();
      return result;
    }, () => { if (!live()) throw new AlternateAuthorityLost(); }));
  }

  async function list(input) {
    const { storage, profileId, peerId, friendSinceMs, pairRevision, anchorDigest, signal, requireCurrent } = input;
    const records = await storage.transaction(tx => listFriendsConsentRefreshAnchorsFromTransaction(tx, {
      localProfileId: profileId, nowMs: clock(),
    }));
    const anchors = records.filter(record => record.peerProfileId === peerId && record.direct.context.friendSinceMs === friendSinceMs &&
      record.direct.context.pairRevision === pairRevision && (!anchorDigest || record.digest === anchorDigest));
    if (anchors.length !== 1 || !requireCurrent()) return null;
    const [record] = anchors;
    const discovery = await authorize(input, record, true);
    if (!discovery?.mailbox?.supportsAlternateConsent || !requireCurrent()) return null;
    if (discovery.mailbox.supportsAlternateConsentRoster) {
      const { knownRevision, knownHead, observe } = discovery.rosterDiscovery;
      const { roster, chain } = await discovery.mailbox.getAlternateConsentRoster({ digest: record.digest, knownRevision, knownHead },
        { signal, withSend: start => withWriter(input, record, discovery, () => start()) });
      if (chain.length && await observe(roster, chain, tx => verifyAnchor(tx, record)) !== true) return null;
    }
    const authority = await authorize(input, record);
    if (!authority?.mailbox?.supportsAlternateConsent || !authority.alternateDeviceIds?.length || !requireCurrent()) return null;
    return withWriter(input, record, authority, () => ({
      anchorDigest: record.digest, deviceIds: authority.alternateDeviceIds, authority: authority.authority,
      expiresAtMs: Math.min(record.routeExpiresAtMs, authority.expiresAtMs),
    }));
  }

  async function readAttempt(tx, key, scope, nowMs) {
    const raw = await tx.getState(namespace, key);
    if (raw !== null) {
      try {
        if (!Buffer.isBuffer(raw) || raw.length > 1024) throw new AlternateAuthorityLost();
        const item = JSON.parse(raw.toString('utf8'));
        if (!isDigest(item?.attemptId) || !Number.isSafeInteger(item.expiresAtMs)) throw new AlternateAuthorityLost();
        if (item.expiresAtMs > nowMs) {
          if (Object.entries(scope).some(([field, value]) => item[field] !== value)) throw new AlternateAuthorityLost();
          return item;
        }
      } finally {
        raw?.fill?.(0);
      }
    }
    return null;
  }

  async function rememberAttempt(tx, key, scope, selected, nowMs) {
    const saved = await readAttempt(tx, key, scope, nowMs);
    if (saved) return saved;
    const attemptId = randomBytes(32).toString('hex');
    const attempt = { ...scope, attemptId, expiresAtMs: selected.expiresAtMs };
    const body = Buffer.from(JSON.stringify(attempt));
    try { await tx.putState(namespace, key, body); } finally { body.fill(0); }
    return attempt;
  }

  async function request(input, selected) {
    const { storage, profileId, peerId, friendSinceMs, pairRevision, signal, requireCurrent } = input;
    if (input.anchorDigest && input.anchorDigest !== selected.anchorDigest) return false;
    const record = await storage.transaction(tx => readFriendsConsentRefreshAnchorFromTransaction(tx, {
      localProfileId: profileId, digest: selected.anchorDigest, nowMs: clock(),
    }));
    if (record?.peerProfileId !== peerId || record.direct.context.friendSinceMs !== friendSinceMs ||
        record.direct.context.pairRevision !== pairRevision || !requireCurrent()) return false;
    const authority = await authorize(input, record);
    if (!authority?.mailbox?.supportsAlternateConsent || !authority.alternateDeviceIds?.includes(selected.deviceId) ||
        Object.entries(selected.authority).some(([field, value]) => authority.authority[field] !== value)) return false;
    const current = () => requireCurrent() && clock() < selected.expiresAtMs;
    const scoped = { ...input, requireCurrent: current };
    const key = profileId + '.' + peerId;
    const scope = { ...authority.authority, anchorDigest: record.digest, targetDeviceId: selected.deviceId,
      binding: record.direct.binding };
    const attempt = await withWriter(scoped, record, authority, tx => rememberAttempt(tx, key, scope, selected, clock()));
    if (!attempt || !current()) return false;
    const reply = await authority.mailbox.requestAlternateConsent({
      anchorDigest: selected.anchorDigest, attemptId: attempt.attemptId, siblingDeviceId: selected.deviceId,
    }, { signal, withSend: start => withWriter(scoped, record, authority, async tx => {
      const saved = await readAttempt(tx, key, scope, clock());
      if (saved?.attemptId !== attempt.attemptId || saved.expiresAtMs !== attempt.expiresAtMs || !current() || !authority.requireCurrent()) {
        throw new AlternateAuthorityLost();
      }
      start();
    }) });
    return current() && authority.requireCurrent() && (reply.state === 'pending' || (reply.state === 'ready' &&
      reply.peerProfileId === peerId && reply.peerDeviceId === selected.deviceId && reply.routeExpiresAtMs <= selected.expiresAtMs &&
      reply.routeExpiresAtMs <= attempt.expiresAtMs && clock() < reply.challengeExpiresAtMs &&
      reply.localRosterHead === selected.authority.localRosterHead && reply.peerRosterHead === selected.authority.peerRosterHead));
  }

  return Object.freeze({ list, request });
}

module.exports = { createFriendsAlternateDeviceRequests };
