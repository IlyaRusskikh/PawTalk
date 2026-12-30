'use strict';

const { randomBytes } = require('node:crypto');
const { isDeepStrictEqual } = require('node:util');
const { captureFriendsReauthPredecessorFromTransaction, listFriendsConsentRefreshAnchorsFromTransaction, readFriendsConsentRefreshAnchorFromTransaction,
  noteFriendsDirectRouteFromTransaction, readFriendsDirectRouteFromTransaction, readFriendsTrackedConsentFromTransaction,
  siblingConsentBinding, trackFriendsConsentFromTransaction } =
  require('./friends-consent-revocations.cjs');
const { createFriendsSignalPreKeyBundle } = require('./friends-signal-prekey-bundle.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { verifyFriendsSignalIdentityProof } = require('./friends-signal-identity.cjs');
const { saveSiblingBootstrap } = require('./friends-sibling-bootstrap-state.cjs');

const namespace = 'friends-alt-device-requests';
const maximumRetiredOffers = 16;
const isDigest = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const noProgress = Object.freeze({ committed: 0 });
class AlternateAuthorityLost extends Error {}

function createFriendsAlternateDeviceRequests({ consent, api, clock = Date.now, enableReauthPredecessorCapture = false }) {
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
        if (!Buffer.isBuffer(raw) || raw.length > 4096) throw new AlternateAuthorityLost();
        const item = JSON.parse(raw.toString('utf8'));
        if (!isDigest(item?.attemptId) || !isTime(item.expiresAtMs) || ![item.anchorDigest, item.targetDeviceId, item.binding,
          item.localRosterHead, item.peerRosterHead].every(isDigest)) throw new AlternateAuthorityLost();
        if (item.retiredOfferDigests !== undefined && (!Array.isArray(item.retiredOfferDigests) ||
            item.retiredOfferDigests.length > maximumRetiredOffers || !item.retiredOfferDigests.every(isDigest) ||
            item.retiredOfferDigests.includes(item.offer?.digest))) throw new AlternateAuthorityLost();
        if (item.expiresAtMs > nowMs) {
          if (scope && Object.entries(scope).some(([field, value]) => item[field] !== value)) throw new AlternateAuthorityLost();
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
    await writeAttempt(tx, key, attempt);
    return attempt;
  }

  async function writeAttempt(tx, key, attempt) {
    const body = Buffer.from(JSON.stringify(attempt));
    try { await tx.putState(namespace, key, body); } finally { body.fill(0); }
  }

  function readReady(reply, attempt, peerId, nowMs, allowExpiredChallenge = false) {
    if (reply.state !== 'ready' || !isDigest(reply.digest) || reply.digest === attempt.anchorDigest ||
        attempt.retiredOfferDigests?.includes(reply.digest) ||
        reply.peerProfileId !== peerId || reply.peerDeviceId !== attempt.targetDeviceId ||
        !isTime(reply.routeExpiresAtMs) || !isTime(reply.challengeExpiresAtMs) ||
        reply.routeExpiresAtMs > attempt.expiresAtMs || reply.challengeExpiresAtMs >= reply.routeExpiresAtMs ||
        nowMs >= reply.routeExpiresAtMs || (!allowExpiredChallenge && nowMs >= reply.challengeExpiresAtMs) ||
        reply.localRosterHead !== attempt.localRosterHead ||
        reply.peerRosterHead !== attempt.peerRosterHead) return null;
    const { digest, routeExpiresAtMs, challengeExpiresAtMs, localRosterHead, peerRosterHead } = reply;
    return { digest, routeExpiresAtMs, challengeExpiresAtMs, localRosterHead, peerRosterHead };
  }

  async function saveReady(tx, key, record, saved, reply, peerId, nowMs) {
    const ready = readReady(reply, saved, peerId, nowMs);
    if (!ready) return null;
    const context = { ...record.direct.context, kind: 'sibling', requestId: saved.attemptId,
      peerDeviceId: saved.targetDeviceId, expiresAtMs: ready.routeExpiresAtMs };
    // Ordinary first-contact request evidence does not belong to the new pair.
    for (const key of ['requestDigest', 'acceptanceDigest', 'returnBinding', 'direction']) delete context[key];
    const offer = { ...ready, context };
    if (saved.offer) return isDeepStrictEqual(saved.offer, offer) ? saved : null;
    const updated = { ...saved, offer };
    await writeAttempt(tx, key, updated);
    return updated;
  }

  async function requireTracked(tx, attempt, nowMs) {
    const { digest, context, routeExpiresAtMs } = attempt.offer;
    const tracked = await readFriendsTrackedConsentFromTransaction(tx, { localProfileId: context.localProfileId, digest, nowMs });
    if (tracked?.localDeviceId !== context.localDeviceId || tracked.peerProfileId !== context.peerProfileId ||
        tracked.peerDeviceId !== attempt.targetDeviceId || tracked.offerRequestId !== attempt.attemptId ||
        tracked.routeExpiresAtMs !== routeExpiresAtMs || !isDeepStrictEqual(tracked.route, context.route)) throw new AlternateAuthorityLost();
  }

  async function lookupExpiredDispatch({ storage, signal, requireCurrent }, key, attempt, expectedAuthority) {
    if (typeof consent.authorize !== 'function') return null;
    const { context, digest, routeExpiresAtMs } = attempt.offer;
    const current = () => !signal.aborted && requireCurrent() && clock() < routeExpiresAtMs;
    const binding = siblingConsentBinding(context, 'initiator');
    const target = await consent.authorize({ context, binding, storage, signal, requireCurrent: current, expectedAuthority });
    if (!target?.mailbox?.supportsAlternateConsent || target.binding !== binding ||
        !isDeepStrictEqual(target.authority, expectedAuthority) || typeof target.mailbox.lookupDirectConsent !== 'function') return null;
    const checked = () => current() && target.requireCurrent();
    const verify = work => target.withCurrent(() => storage.transaction(async tx => {
      const nowMs = clock();
      if (!checked() || !await target.verifyPair(tx) ||
          !isDeepStrictEqual(await readAttempt(tx, key, null, nowMs), attempt)) throw new AlternateAuthorityLost();
      await requireTracked(tx, attempt, nowMs);
      if (!checked()) throw new AlternateAuthorityLost();
      return work();
    }, () => { if (!checked()) throw new AlternateAuthorityLost(); }));
    let status;
    try {
      status = await target.mailbox.lookupDirectConsent({ digest }, { signal, withSend: start => verify(() => { start(); }) });
    } catch (error) {
      // A lost renewal response can leave only the new invitation at the Relay.
      // A denial still requires positive renewal evidence from the explicit request.
      if (error?.code !== 'DM_RELAY_MAILBOX_DENIED') throw error;
      return await verify(() => false);
    }
    return await verify(() => typeof status?.active === 'boolean' ? status.active : null);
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
    if (attempt.promoted) return true;
    const renewing = attempt.offer && clock() >= attempt.offer.challengeExpiresAtMs;
    if (renewing && attempt.dispatchedAtMs && clock() < attempt.offer.routeExpiresAtMs) {
      const active = await lookupExpiredDispatch(scoped, key, attempt, authority.authority);
      if (active !== false) return active === true;
    }
    if (renewing && attempt.retiredOfferDigests?.length === maximumRetiredOffers) return false;
    const reply = await authority.mailbox.requestAlternateConsent({
      anchorDigest: selected.anchorDigest, attemptId: attempt.attemptId, siblingDeviceId: selected.deviceId,
    }, { signal, withSend: start => withWriter(scoped, record, authority, async tx => {
      const saved = await readAttempt(tx, key, scope, clock());
      if (!isDeepStrictEqual(saved, attempt) || !current() || !authority.requireCurrent()) {
        throw new AlternateAuthorityLost();
      }
      start();
    }) });
    if (!current() || !authority.requireCurrent()) return false;
    if (reply.routeExpiresAtMs > selected.expiresAtMs) return false;
    return await withWriter(scoped, record, authority, async tx => {
      const nowMs = clock();
      const saved = await readAttempt(tx, key, scope, nowMs);
      if (!isDeepStrictEqual(saved, attempt)) return false;
      if (!saved.offer) return reply.state === 'pending' || Boolean(await saveReady(tx, key, record, saved, reply, peerId, nowMs));
      if (reply.state === 'ready' && reply.digest === saved.offer.digest) {
        const { context, ...terms } = saved.offer;
        return isDeepStrictEqual(readReady(reply, saved, peerId, nowMs, true), terms);
      }
      if (!renewing) return false;
      const { offer, dispatchedAtMs, ...retained } = saved;
      const renewed = { ...retained, retiredOfferDigests: [...(saved.retiredOfferDigests ?? []), offer.digest] };
      if (reply.state === 'pending') {
        if (!isTime(reply.expiresAtMs) || reply.expiresAtMs <= nowMs) return false;
        await writeAttempt(tx, key, renewed);
        return true;
      }
      return Boolean(await saveReady(tx, key, record, renewed, reply, peerId, nowMs));
    }) === true;
  }

  async function advance(input) {
    const { storage, profileId, peerId, signal, requireCurrent } = input;
    if (!api || typeof consent.authorize !== 'function' || ![profileId, peerId].every(isDigest) || profileId === peerId ||
        !signal || typeof requireCurrent !== 'function') return noProgress;
    const key = profileId + '.' + peerId;
    const live = () => !signal.aborted && requireCurrent() === true;
    let lastTime = 0;
    function now() {
      const at = clock();
      if (!isTime(at) || at < lastTime || !live()) throw new AlternateAuthorityLost();
      lastTime = at;
      return at;
    }

    try {
      let attempt = await storage.transaction(tx => readAttempt(tx, key, null, now()));
      if (!attempt || attempt.promoted) return noProgress;
      const { attemptId, anchorDigest, targetDeviceId } = attempt;
      const { grantId, grantRevision, localRosterHead, peerRosterHead } = attempt;
      const expectedAuthority = { grantId, grantRevision, localRosterHead, peerRosterHead };
      const expectedScope = { ...expectedAuthority, anchorDigest, targetDeviceId, binding: attempt.binding };
      const common = { ...input, requireCurrent: () => now() < attempt.expiresAtMs };
      const loadAnchor = async tx => {
        const record = await readFriendsConsentRefreshAnchorFromTransaction(tx, { localProfileId: profileId, digest: anchorDigest, nowMs: now() });
        return record?.peerProfileId === peerId && record.direct.binding === attempt.binding && record.peerDeviceId !== targetDeviceId &&
          record.direct.authority.grantId === grantId && record.direct.authority.grantRevision === grantRevision ? record : null;
      };
      async function exactAttempt(tx) {
        const saved = await readAttempt(tx, key, expectedScope, now());
        if (!isDeepStrictEqual(saved, attempt)) throw new AlternateAuthorityLost();
        return saved;
      }

      if (!attempt.offer) {
        const record = await storage.transaction(loadAnchor);
        const authority = record && await authorize(common, record);
        if (!authority?.mailbox?.supportsAlternateConsentLookup || !authority.alternateDeviceIds?.includes(targetDeviceId) ||
            !isDeepStrictEqual(authority.authority, expectedAuthority)) return noProgress;
        const reply = await authority.mailbox.lookupAlternateConsentRequest({ anchorDigest, attemptId, siblingDeviceId: targetDeviceId },
          { signal, withSend: start => withWriter(common, record, authority, async tx => { await exactAttempt(tx); start(); }) });
        if (reply.state !== 'ready' || !common.requireCurrent()) return noProgress;
        attempt = await withWriter(common, record, authority, async tx =>
          saveReady(tx, key, record, await exactAttempt(tx), reply, peerId, now()));
        if (!attempt) return noProgress;
      }

      const { digest, routeExpiresAtMs, challengeExpiresAtMs, context } = attempt.offer;
      if (!isDigest(digest) || digest === anchorDigest || !isTime(routeExpiresAtMs) || !isTime(challengeExpiresAtMs) ||
          routeExpiresAtMs > attempt.expiresAtMs || challengeExpiresAtMs >= routeExpiresAtMs ||
          (attempt.dispatchedAtMs !== undefined && (!isTime(attempt.dispatchedAtMs) ||
            attempt.dispatchedAtMs >= challengeExpiresAtMs || attempt.dispatchedAtMs > now())) ||
          context?.kind !== 'sibling' || context.localProfileId !== profileId || context.peerProfileId !== peerId ||
          context.peerDeviceId !== targetDeviceId || context.requestId !== attemptId || context.expiresAtMs !== routeExpiresAtMs ||
          attempt.offer.localRosterHead !== localRosterHead || attempt.offer.peerRosterHead !== peerRosterHead) return noProgress;
      const binding = siblingConsentBinding(context, 'initiator');
      let deadline = routeExpiresAtMs;
      const current = () => now() < deadline;
      const target = await consent.authorize({ context, binding, storage, signal, requireCurrent: current, expectedAuthority });
      const { mailbox, peerDevice } = target ?? {};
      if (!mailbox?.supportsAlternateConsent || !mailbox.supportsConsentPreKey || target.binding !== binding ||
          !isDeepStrictEqual(target.authority, expectedAuthority) || peerDevice?.peerProfileId !== peerId ||
          peerDevice.deviceId !== targetDeviceId || peerDevice.rosterHead !== peerRosterHead) return noProgress;

      function withTarget(work) {
        const checked = () => current() && target.requireCurrent();
        return target.withCurrent(() => storage.transaction(async tx => {
          if (!checked() || !await target.verifyPair(tx)) throw new AlternateAuthorityLost();
          const saved = await exactAttempt(tx);
          return work(tx, saved);
        }, () => { if (!checked()) throw new AlternateAuthorityLost(); }));
      }
      const checkTracked = tx => requireTracked(tx, attempt, now());
      async function requireOrigin(tx) {
        const origin = await loadAnchor(tx);
        if (!origin || origin.localDeviceId !== context.localDeviceId || origin.routeExpiresAtMs < routeExpiresAtMs ||
            origin.direct.context.friendSinceMs !== context.friendSinceMs || origin.direct.context.pairRevision !== context.pairRevision ||
            origin.direct.context.selectionRevision !== context.selectionRevision || !isDeepStrictEqual(origin.route, context.route)) {
          throw new AlternateAuthorityLost();
        }
      }
      function guard(check = checkTracked) {
        return { signal, async withSend(start) {
          const sent = await withTarget(async tx => {
            await check(tx);
            if (!current() || !target.requireCurrent()) return false;
            start();
            return true;
          });
          if (sent !== true) throw new AlternateAuthorityLost();
        } };
      }
      const lookup = () => mailbox.supportsDirectConsentTTL === true
        ? mailbox.lookupDirectConsentV2({ digest }, guard()) : mailbox.lookupDirectConsent({ digest }, guard());
      let status = attempt.dispatchedAtMs ? await lookup() : null;
      if (!status?.active) {
        if (now() >= challengeExpiresAtMs) return noProgress;
        if (!attempt.dispatchedAtMs) {
          const staged = await withTarget(async (tx, saved) => {
            await requireOrigin(tx);
            const dispatchedAtMs = now();
            if (dispatchedAtMs >= challengeExpiresAtMs || !await trackFriendsConsentFromTransaction(tx, {
              localProfileId: profileId, job: context, digest, routeExpiresAtMs, nowMs: dispatchedAtMs,
            })) throw new AlternateAuthorityLost();
            const dispatch = { ...saved, dispatchedAtMs };
            await writeAttempt(tx, key, dispatch);
            return dispatch;
          });
          if (!staged) return noProgress;
          attempt = staged;
        }
        const confirmation = await mailbox.confirmAlternateConsent({ digest }, guard(async tx => {
          await checkTracked(tx);
          await requireOrigin(tx);
          if (now() >= challengeExpiresAtMs) throw new AlternateAuthorityLost();
        }));
        if (!confirmation.committed || !current()) return noProgress;
        status = await lookup();
      }
      if (!status.active || status.sendRevision !== 1 || status.receiveRevision !== 1 ||
          !isTime(status.expiresAtMs) || status.expiresAtMs > routeExpiresAtMs) return noProgress;
      deadline = status.expiresAtMs;
      if (!current()) return noProgress;
      const exactPeer = { peerProfileId: peerId, peerDeviceId: targetDeviceId, peerRosterHead };
      const identityProof = await mailbox.fetchConsentSignalIdentity({ digest, ...exactPeer }, guard());
      const identity = verifyFriendsSignalIdentityProof({ api, proof: identityProof, device: peerDevice, peerProfileId: peerId, nowMs: now() });
      if (!identity || !current()) return noProgress;
      const preKeyProof = await mailbox.claimConsentSignalPreKey({ digest, attemptId, ...exactPeer }, guard());
      const verified = createFriendsSignalPreKeyBundle({ api, route: context.route, device: peerDevice, identityProof, preKeyProof, nowMs: now() });
      if (!verified) return noProgress;
      deadline = Math.min(deadline, verified.expiresAtMs, target.expiresAtMs);
      return await withTarget(async (tx, saved) => {
        await checkTracked(tx);
        const observedAtMs = now();
        if (!current()) throw new AlternateAuthorityLost();
        const pin = Buffer.from(verified.publicKey.serialize()).toString('base64url');
        if (!await trackFriendsConsentFromTransaction(tx, { localProfileId: profileId, job: context, digest, routeExpiresAtMs,
          nowMs: observedAtMs, direct: { context, binding, pin, authority: expectedAuthority, bootstrapRole: 'initiator' } }) ||
            !await saveSiblingBootstrap(tx, profileId, { digest, expiresAtMs: deadline, identityProof, preKeyProof, peerDevice }) ||
            !await noteFriendsDirectRouteFromTransaction(tx, { localProfileId: profileId, digest, binding, sendRevision: status.sendRevision,
              receiveRevision: status.receiveRevision, expiresAtMs: status.expiresAtMs, observedAtMs,
              ...(status.version === 2 && { messageDeadlineMs: Math.min(status.expiresAtMs,
                status.observedAtMs + status.maxMessageTTLms - 1000),
              attachmentDeadlineMs: status.maxAttachmentTTLms > 0 ? Math.min(status.expiresAtMs,
                status.observedAtMs + status.maxAttachmentTTLms - 1000) : 0 }) })) throw new AlternateAuthorityLost();
        if (enableReauthPredecessorCapture === true) await captureFriendsReauthPredecessorFromTransaction(tx,
          { localProfileId: profileId, digest, nowMs: observedAtMs,
            pairStore: new FriendsPairStore({ storage, localProfileId: profileId }) });
        await writeAttempt(tx, key, { ...saved, promoted: true });
        return { committed: 1 };
      }) ?? noProgress;
    } catch (error) {
      if (!live() || error instanceof AlternateAuthorityLost ||
          ['DM_RELAY_MAILBOX_CLOSED', 'DM_RELAY_MAILBOX_BUSY', 'DM_RELAY_MAILBOX_DENIED', 'DM_RELAY_MAILBOX_PROTOCOL'].includes(error?.code)) {
        return noProgress;
      }
      throw error;
    }
  }

  async function withSendTarget({ storage, profileId, peerId, friendSinceMs, pairRevision, signal, requireCurrent, target }, work) {
    if (![profileId, peerId].every(isDigest) || profileId === peerId || !isTime(friendSinceMs) || !isTime(pairRevision) ||
        !signal || typeof requireCurrent !== 'function' || typeof consent.authorize !== 'function') return null;
    const key = profileId + '.' + peerId;
    const live = () => !signal.aborted && requireCurrent() === true;
    const read = (tx, digest) => readFriendsDirectRouteFromTransaction(tx, { localProfileId: profileId, digest, nowMs: clock() });
    try {
      if (!live()) return null;
      const { attempt, record } = await storage.transaction(async tx => {
        const attempt = await readAttempt(tx, key, null, clock());
        return { attempt, record: attempt?.promoted && attempt.offer ? await read(tx, attempt.offer.digest) : null };
      });
      if (!attempt?.promoted || !record?.active || !live()) return null;
      const { offer, targetDeviceId, grantId, grantRevision, localRosterHead, peerRosterHead } = attempt;
      const { context, binding, pin, authority: savedAuthority, bootstrapRole } = record.direct;
      const expectedAuthority = { grantId, grantRevision, localRosterHead, peerRosterHead };
      if (record.refreshOf || bootstrapRole !== 'initiator' || context.kind !== 'sibling' || context.localProfileId !== profileId ||
          context.peerProfileId !== peerId || context.peerDeviceId !== targetDeviceId || context.requestId !== attempt.attemptId ||
          context.friendSinceMs !== friendSinceMs || context.pairRevision !== pairRevision || context.expiresAtMs !== offer.routeExpiresAtMs ||
          record.routeExpiresAtMs !== offer.routeExpiresAtMs || record.active.sendRevision !== 1 || record.active.receiveRevision !== 1 ||
          !isDeepStrictEqual(context, offer.context) || !isDeepStrictEqual(savedAuthority, expectedAuthority) ||
          binding !== siblingConsentBinding(context, 'initiator')) return null;
      const authority = await consent.authorize({ operation: 'lookup', context, binding, storage, signal,
        requireCurrent: live, expectedAuthority, localOnly: true });
      if (!authority || authority.binding !== binding || !isDeepStrictEqual(authority.authority, expectedAuthority) ||
          authority.peerDevice?.deviceId !== targetDeviceId || authority.peerDevice.peerProfileId !== peerId ||
          authority.peerDevice.rosterHead !== peerRosterHead || !isTime(authority.expiresAtMs)) return null;
      const expiresAtMs = Math.min(attempt.expiresAtMs, record.active.expiresAtMs, authority.expiresAtMs);
      const current = () => live() && clock() < expiresAtMs;
      const selection = Object.freeze({ deviceId: targetDeviceId, digest: record.digest, expiresAtMs });
      if (!current() || (target !== undefined && !isDeepStrictEqual(target, selection))) return null;
      const checked = () => current() && authority.requireCurrent();
      return await authority.withCurrent(() => work(Object.freeze({
        selection, localDeviceId: context.localDeviceId, rosterHead: peerRosterHead, route: context.route, requireCurrent: checked,
        targets: Object.freeze([Object.freeze({ peerDeviceId: targetDeviceId, pin, bootstrapRole, expiresAtMs,
          messageDeadlineMs: record.active.messageDeadlineMs,
          routeBinding: Object.freeze({ digest: record.digest, sendRevision: 1, receiveRevision: 1 }) })]),
        async verifyTargets(tx) {
          if (!checked() || !await authority.verifyPair(tx) ||
              !isDeepStrictEqual(await readAttempt(tx, key, null, clock()), attempt)) return false;
          const latest = await read(tx, record.digest);
          return latest?.active?.sendRevision === 1 && latest.active.receiveRevision === 1 &&
            latest.active.expiresAtMs === record.active.expiresAtMs && !latest.refreshOf &&
            isDeepStrictEqual(latest.direct, record.direct) && checked();
        },
      })));
    } catch (error) {
      if (!live() || error instanceof AlternateAuthorityLost) return null;
      throw error;
    }
  }

  function listSendTarget(input) {
    return withSendTarget(input, scope => input.storage.transaction(async tx =>
      await scope.verifyTargets(tx) ? scope.selection : null));
  }

  return Object.freeze({ list, request, advance, listSendTarget, withSendTarget });
}

module.exports = { createFriendsAlternateDeviceRequests };
