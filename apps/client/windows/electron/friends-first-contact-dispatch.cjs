'use strict';

const { createHash } = require('node:crypto');
const { signatureFrame } = require('../../../../shared/framing.mjs');
const { readVerifiedSignedContactCard } = require('./friends-contact-exchange.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { FriendsRelaySelections } = require('./friends-relay-selections.cjs');
const { queueFirstContactRequest } = require('./friends-first-contact-request.cjs');
const { readFirstContactIntentFromTransaction } = require('./friends-first-contact-intent.cjs');

const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const isTime = value => Number.isSafeInteger(value) && value > 0;
const admissionFields = ['peerDeviceId', 'issuedNotBeforeMs', 'expiresAtMs'];
const sameRoute = (left, right) => Boolean(left && right && ['relayId', 'generationId', 'origin', 'tlsFingerprint']
  .every(field => left[field] === right[field]));
const unavailable = () => new DispatchDenied('unavailable');

class DispatchDenied extends Error {
  constructor(status) { super('First contact is not available'); this.status = status; }
}

function isFriendCode(value) {
  if (typeof value !== 'string' || value.length !== 43) return false;
  const bytes = Buffer.from(value, 'base64url');
  try { return bytes.length === 32 && bytes.toString('base64url') === value; }
  finally { bytes.fill(0); }
}

function validScope(scope, requireCurrent) {
  return isId(scope?.profileId) && isId(scope?.localDeviceId) && typeof scope.storage?.transaction === 'function' &&
    typeof requireCurrent === 'function';
}

function retryId({ profileId, localDeviceId, peerProfileId, route, friendCode, temporaryRoom }) {
  const frame = signatureFrame('pawtalk-friends-first-contact-local-attempt-v1', profileId, localDeviceId, peerProfileId,
    route.relayId, route.generationId, friendCode,
    ...(temporaryRoom ? [temporaryRoom.serverId, temporaryRoom.endpointId, temporaryRoom.authorityId] : []));
  try { return createHash('sha256').update(frame).digest('hex'); }
  finally { frame.fill(0); }
}

function createFriendsFirstContactDispatch({ identity, resolveAdmission, readOwnDevice, inspectTemporaryRoute, now = Date.now,
  diagnose, enableV2 = false }) {
  if (typeof identity?.issuePrivateFriendRequest !== 'function' || typeof resolveAdmission !== 'function' || typeof now !== 'function' ||
      (readOwnDevice !== undefined && typeof readOwnDevice !== 'function') ||
      (inspectTemporaryRoute !== undefined && typeof inspectTemporaryRoute !== 'function') ||
      (diagnose !== undefined && typeof diagnose !== 'function')) {
    throw new TypeError('Trusted first-contact dispatch is required');
  }
  const drafts = new WeakMap();
  const running = new Set();

  function guard(scope, requireCurrent, signal) {
    let observed = 0;
    return (deadline = Infinity) => {
      const at = now();
      if (!isTime(at) || at < observed || signal?.aborted || scope.signal?.aborted || requireCurrent() !== true ||
          (scope.requireCurrent !== undefined && scope.requireCurrent() !== true)) throw unavailable();
      observed = at;
      if (at >= deadline) throw new DispatchDenied('expired');
      return at;
    };
  }

  function pairReader(scope, peerProfileId, peerRoot) {
    const pairs = new FriendsPairStore({ storage: scope.storage, localProfileId: scope.profileId });
    return async tx => {
      await tx.readInboxActivityHead({ profileId: scope.profileId });
      const snapshot = await pairs.readPairFromTransaction(tx, scope.profileId, peerProfileId);
      if (snapshot && (snapshot.peerRoot !== peerRoot || snapshot.pair.blocked)) throw unavailable();
      return snapshot?.pair ?? null;
    };
  }

  async function preview({ scope, text, friendCode, requireCurrent, serverId } = {}) {
    if (!validScope(scope, requireCurrent)) return { status: 'unavailable' };
    if (!isFriendCode(friendCode)) return { status: 'invalid-code' };
    const check = guard(scope, requireCurrent);
    try {
      const verified = readVerifiedSignedContactCard(text, check());
      if (verified.status !== 'verified-card') return { status: verified.status };
      const { profileId, localDeviceId, storage } = scope;
      const { profileId: peerProfileId, profileRoot: peerRoot, purpose, routes } = verified.identity;
      if (purpose !== 'friend-request' || profileId === peerProfileId) return { status: 'unavailable' };
      const readPair = pairReader(scope, peerProfileId, peerRoot);
      const current = () => Boolean(check(verified.expiresAtMs));
      let selection, route, temporaryRoom, pair;
      if (serverId !== undefined) {
        if (typeof serverId !== 'string' || !/^[a-f0-9]{32}$/.test(serverId) || routes.length !== 0 || !inspectTemporaryRoute) {
          return { status: 'unavailable' };
        }
        pair = await storage.transaction(readPair);
        current();
        const inspected = await inspectTemporaryRoute({ serverId, scope, requireCurrent: current });
        if (!inspected) return { status: 'unavailable' };
        ({ route } = inspected);
        temporaryRoom = Object.freeze({ serverId, endpointId: inspected.endpointId, authorityId: inspected.authorityId });
        if (![route?.relayId, route?.generationId, temporaryRoom.endpointId, temporaryRoom.authorityId].every(isId)) return { status: 'unavailable' };
      } else {
        if (routes.length === 0) return { status: 'unavailable' };
        const selections = new FriendsRelaySelections({ storage, localProfileId: profileId });
        selection = await selections.read({ localDeviceId, peerProfileId });
        current();
        route = selection.route;
        if (!routes.some(candidate => sameRoute(candidate, route))) return { status: 'selection-required' };
        const snapshot = await selections.withCurrent(selection, async () => ({ pair: await storage.transaction(readPair) }), current);
        if (!snapshot) return { status: 'selection-required' };
        pair = snapshot.pair;
      }
      current();
      const draft = Object.freeze({});
      drafts.set(draft, { profileId, localDeviceId, peerProfileId, peerRoot, friendCode, selection, route, temporaryRoom,
        peerCard: verified.card, expiresAtMs: verified.expiresAtMs, pairRevision: pair?.revision ?? 0 });
      return { status: 'ready', draft, peerProfileId, route, ...(temporaryRoom && { serverId }) };
    } catch (error) {
      return { status: error instanceof DispatchDenied && error.status === 'expired' ? 'card-expired' : 'unavailable' };
    }
  }

  async function queue({ scope, draft, requireCurrent, signal } = {}) {
    const attempt = drafts.get(draft);
    if (!attempt || !validScope(scope, requireCurrent) || scope.profileId !== attempt.profileId || scope.localDeviceId !== attempt.localDeviceId) {
      return { status: 'unavailable' };
    }
    const { profileId, localDeviceId, peerProfileId, peerRoot, friendCode, route, selection, temporaryRoom, peerCard, pairRevision } = attempt;
    const requestId = retryId(attempt);
    if (running.has(requestId) || running.size >= 32) return { status: 'unavailable' };
    running.add(requestId);
    const check = guard(scope, requireCurrent, signal);
    let deadline = attempt.expiresAtMs;
    let admission;
    let stage = 'initial';
    let remoteHandoffStarted = false;
    const requireLive = () => Boolean(check(deadline));
    const storage = scope.storage;
    const selections = selection && new FriendsRelaySelections({ storage, localProfileId: profileId });
    const readPair = pairReader(scope, peerProfileId, peerRoot);
    async function readCurrentPair(tx) {
      requireLive();
      const pair = await readPair(tx);
      if ((pair?.revision ?? 0) !== pairRevision) throw unavailable();
      requireLive();
      return pair;
    }
    const inCurrentSelection = work => selections ? selections.withCurrent(selection, work, requireLive) : requireLive() && work();

    async function confirmDevice() {
      requireLive();
      if (readOwnDevice && (await readOwnDevice(profileId, { signal }))?.deviceId !== localDeviceId) throw unavailable();
      requireLive();
    }

    async function alreadyQueued(tx, pair) {
      const saved = await readFirstContactIntentFromTransaction(tx, { localProfileId: profileId, requestId });
      if (saved) {
        const sameSelectedRoute = temporaryRoom ? saved.relayId === route.relayId && saved.generationId === route.generationId &&
          Object.entries(temporaryRoom).every(([key, value]) => saved.temporaryRoom?.[key] === value) :
          !saved.temporaryRoom && saved.peerCard.routes.some(candidate => sameRoute(candidate, route));
        if (saved.localDeviceId !== localDeviceId || saved.peerProfileId !== peerProfileId || saved.peerCard.profileRoot !== peerRoot ||
            saved.friendCode !== friendCode || !sameSelectedRoute) throw unavailable();
        check(Math.min(deadline, saved.peerCard.expiresAtMs, saved.proof.expiresAtMs, saved.admissionExpiresAtMs));
        return true;
      }
      return pair?.requests.some(record => record.requestId === requestId && record.senderProfileId === profileId &&
        record.recipientProfileId === peerProfileId) === true;
    }

    try {
      stage = 'device';
      await confirmDevice();
      stage = 'prior-intent';
      const preceding = await inCurrentSelection(() => storage.transaction(async tx => {
        const pair = await readCurrentPair(tx);
        if (await alreadyQueued(tx, pair)) return 'already-queued';
        if (pair && pair.friendSinceMs !== null) throw unavailable();
        return 'fresh';
      }));
      requireLive();
      if (preceding === 'already-queued') return { status: preceding, requestId };
      if (preceding !== 'fresh') throw unavailable();

      // The provider calls withCurrent at its synchronous handoff. Do
      // not retain the selection or protected writer while awaiting the reply.
      let resolving = true;
      let handoffStarted = false;
      let handoffAccepted = false;
      const withCurrent = async (start, withAuthority) => {
        if (!resolving || handoffStarted || typeof start !== 'function' ||
            (withAuthority === undefined ? temporaryRoom : typeof withAuthority !== 'function')) throw unavailable();
        const holdAuthority = withAuthority ?? (work => work(() => true));
        handoffStarted = true;
        await confirmDevice();
        const accepted = await inCurrentSelection(() => holdAuthority(requireAuthority => storage.transaction(async tx => {
          const pair = await readCurrentPair(tx);
          if (await alreadyQueued(tx, pair) || !resolving || requireAuthority() !== true) throw unavailable();
          requireLive();
          remoteHandoffStarted = true;
          start();
          return true;
        })));
        if (accepted !== true) throw unavailable();
        handoffAccepted = true;
      };
      try {
        stage = 'target-admission';
        admission = await resolveAdmission({ route, peerProfileId, peerRoot, profileId, localDeviceId, friendCode, requestId, storage,
          ...(temporaryRoom && { temporaryRoom }),
          signal: signal ?? scope.signal,
          requireCurrent: () => { try { return resolving && requireLive(); } catch { return false; } },
          requireQueueCurrent: () => { try { return requireLive(); } catch { return false; } }, withCurrent });
      } finally {
        resolving = false;
      }
      if (!handoffAccepted || !admission || typeof admission !== 'object' ||
          Reflect.ownKeys(admission).some(field => !admissionFields.includes(field) && field !== 'holdQueue' &&
            (!temporaryRoom || field !== 'release')) ||
          !admissionFields.every(field => Object.hasOwn(admission, field)) ||
          ((temporaryRoom || Object.hasOwn(admission, 'holdQueue')) && typeof admission.holdQueue !== 'function') ||
          (Object.hasOwn(admission, 'release') && typeof admission.release !== 'function')) throw unavailable();
      const { peerDeviceId, issuedNotBeforeMs, expiresAtMs: admissionExpiresAtMs } = admission ?? {};
      if (!isId(peerDeviceId) || !isTime(issuedNotBeforeMs) || !isTime(admissionExpiresAtMs) ||
          issuedNotBeforeMs >= admissionExpiresAtMs) throw unavailable();
      deadline = Math.min(deadline, admissionExpiresAtMs);
      stage = 'before-sign';
      const beforeSign = await inCurrentSelection(() => storage.transaction(async tx => {
        const pair = await readCurrentPair(tx);
        return await alreadyQueued(tx, pair) ? 'already-queued' : 'fresh';
      }));
      if (beforeSign === 'already-queued') return { status: beforeSign, requestId };
      if (beforeSign !== 'fresh') throw unavailable();
      const issuedAtMs = check(deadline);
      if (issuedNotBeforeMs > issuedAtMs) throw unavailable();
      stage = 'sign';
      const issued = enableV2 ? await (async () => {
        const root = await identity.get();
        return root?.profileId === profileId && typeof root.profileKey === 'string' ?
          { status: 'issued-request', proof: { version: 2, requestId,
            senderProfileId: profileId, senderRoot: root.profileKey,
            recipientProfileId: peerProfileId, decisionFloor: 'decision-epoch-v2',
            issuedAtMs, expiresAtMs: deadline } } : { status: 'identity-required' };
      })() : await identity.issuePrivateFriendRequest({ expectedProfileId: profileId, recipientProfileId: peerProfileId,
        requestId, issuedAtMs, expiresAtMs: deadline });
      if (issued?.status !== 'issued-request' || issued.proof?.requestId !== requestId || issued.proof.issuedAtMs !== issuedAtMs ||
          issued.proof.expiresAtMs !== deadline) throw unavailable();
      await confirmDevice();

      const holdQueue = admission.holdQueue ?? (work => work(() => true));
      stage = 'store-intent';
      const queued = await inCurrentSelection(() => holdQueue(requireAuthority => {
        const beforeCommit = () => {
          requireLive();
          if (requireAuthority() !== true) throw unavailable();
        };
        const guardedStorage = { transaction: work => storage.transaction(async tx => {
          const pair = await readCurrentPair(tx);
          if (await alreadyQueued(tx, pair)) return { status: 'already-saved', requestId };
          beforeCommit();
          const result = await work(tx);
          beforeCommit();
          return result;
        }, beforeCommit) };
        return queueFirstContactRequest({ storage: guardedStorage, now: () => check(deadline), intent: {
          localProfileId: profileId, localDeviceId, peerProfileId, peerDeviceId, relayId: route.relayId, generationId: route.generationId,
          friendCode, proof: issued.proof, peerCard, expectedPairRevision: pairRevision, admissionExpiresAtMs, issuedNotBeforeMs,
          ...(temporaryRoom && { temporaryRoom }),
        } });
      }));
      if (queued?.status === 'saved') return { status: 'queued', requestId };
      if (queued?.status === 'already-saved') return { status: 'already-queued', requestId };
      diagnose?.(`${stage}/${remoteHandoffStarted ? 'handoff' : 'local'}`, queued?.status ?? 'unknown');
      return { status: queued?.status === 'intent-expired' ? 'expired' : 'unavailable' };
    } catch (error) {
      diagnose?.(`${stage}/${remoteHandoffStarted ? 'handoff' : 'local'}`,
        error?.code ?? (error instanceof DispatchDenied ? error.status : 'error'));
      return { status: error instanceof DispatchDenied ? error.status : 'unavailable' };
    } finally {
      running.delete(requestId);
      if (temporaryRoom && typeof admission?.release === 'function') admission.release();
    }
  }

  return Object.freeze({ preview, queue });
}

module.exports = { createFriendsFirstContactDispatch };
