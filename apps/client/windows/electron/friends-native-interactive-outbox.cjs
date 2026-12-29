'use strict';

const { createDMInteractiveOutbox } = require('./dm-interactive-outgoing.cjs');
const { createDMSignalBinding, readDMLocalSignalRegistration } = require('./dm-signal-binding.cjs');
const { nativeInteractiveScope } = require('./friends-native-interactive-scope.cjs');
const { queueCurrentOwnInteractiveAuthorEventFromTransaction } = require('./friends-own-interactive-author-jobs.cjs');

const isId = value => typeof value === 'string' && value.length === 64 && !/[^0-9a-f]/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;
const unavailable = Object.freeze({ status: 'unavailable' });
const routeFields = ['origin', 'relayId', 'generationId', 'tlsFingerprint'];

class InteractiveAuthorityLost extends Error {}

function sameRoute(left, right) {
  return !!left && !!right && routeFields.every(field => left[field] === right[field]);
}

function readPinnedPeer(api, pin) {
  if (typeof pin !== 'string' || pin.length !== 44) return null;
  const bytes = Buffer.from(pin, 'base64url');
  if (bytes.length !== 33 || bytes[0] !== 5 || bytes.toString('base64url') !== pin) return null;
  try {
    const key = api.PublicKey.deserialize(bytes);
    return Buffer.from(key.serialize()).equals(bytes) ? key : null;
  } catch {
    return null;
  }
}

function createNativeFriendsInteractiveOutbox({ api, devices, acquireRoute, withRecipients, interactive, clock = Date.now }) {
  const { ttl, pageLimit, limits, supportsPeer } = interactive ?? {};
  if (typeof api?.PublicKey?.deserialize !== 'function' || typeof devices?.get !== 'function' ||
      typeof acquireRoute !== 'function' || (withRecipients !== undefined && typeof withRecipients !== 'function') ||
      typeof supportsPeer !== 'function' || typeof clock !== 'function' || !positive(ttl) ||
      !positive(pageLimit) || !positive(limits?.maxPendingEnvelopes) || pageLimit > limits.maxPendingEnvelopes) {
    throw new TypeError('Trusted Friends interactive outbox configuration is required');
  }
  // The history service passes this same private array through to the next
  // authoring call. A matching device string alone cannot retarget that call.
  const preflights = new WeakMap();

  async function getDeviceId({ profileId, signal }) {
    if (!isId(profileId) || signal?.aborted) return null;
    const local = await devices.get(profileId);
    return !signal?.aborted && local?.profileId === profileId && isId(local.deviceId) ? local.deviceId : null;
  }

  async function acquire({ profileId, deviceId, peerId, peerDeviceId, pairRevision, route, storage, signal, requireCurrent, localOnly }) {
    const live = () => !signal.aborted && requireCurrent() === true;
    if (!live()) return null;
    const lease = await acquireRoute({ profileId, peerId, peerDeviceId, route, storage, signal, requireCurrent: live, localOnly });
    if (!lease) return null;
    let released = false;
    function release() {
      if (released) return;
      released = true;
      return lease.release?.();
    }
    let transferred = false;
    try {
      const scope = nativeInteractiveScope(lease, true);
      const { context, expiresAtMs, pin, mailbox } = lease;
      const permission = scope?.permission;
      if (!permission || permission.localProfileId !== profileId || permission.peerProfileId !== peerId ||
          (deviceId !== undefined && permission.localDeviceId !== deviceId) ||
          (peerDeviceId !== undefined && permission.peerDeviceId !== peerDeviceId) || (route && !sameRoute(permission.route, route)) ||
          !positive(context.pairRevision) || !positive(context.selectionRevision) ||
          (pairRevision !== undefined && context.pairRevision !== pairRevision) || !positive(expiresAtMs) ||
          typeof lease.requireCurrent !== 'function' || typeof lease.withCurrent !== 'function' || (!localOnly && !mailbox)) return null;
      let observed = 0;
      function current() {
        if (released || !live() || lease.requireCurrent() !== true || supportsPeer(permission) !== true) return false;
        const now = clock();
        if (!positive(now) || now < observed || now >= expiresAtMs) return false;
        observed = now;
        return true;
      }
      if (!current()) return null;
      transferred = true;
      return { scope, context, expiresAtMs, pin, mailbox, current, release,
        continueExistingSession: lease.continueExistingSession === true && context.kind === undefined && context.direction === 'incoming',
        withCurrent: work => lease.withCurrent(() => current() ? work() : null) };
    } finally {
      if (!transferred) await release();
    }
  }

  function outbox(storage, profileId, deviceId, requireCurrent, scopeFor) {
    return createDMInteractiveOutbox({ storage, profileId, deviceId, limits, now: clock, requireCurrent,
      queueOwnOriginal: (tx, original) => queueCurrentOwnInteractiveAuthorEventFromTransaction(tx,
        { storage, profileId, deviceId, original, nowMs: clock() }),
      resolveObject: () => null,
      authorizePeer({ address }) {
        const scope = scopeFor?.(address);
        if (!scope) return null;
        const { originAuthorization, recipientAuthorization, permission } = scope;
        if (address.senderProfileId !== profileId || address.senderDeviceId !== deviceId ||
            address.recipientProfileId !== permission.peerProfileId || address.recipientDeviceId !== permission.peerDeviceId) return null;
        return { originAuthorization, recipientAuthorization, allowDefinitionV2: true };
      },
    });
  }

  // The at-origin record is committed alongside the ordinary peer E. The
  // own-device worker reads it under the same protected transaction used to
  // authorize capture/retry, without acquiring a new peer transport.
  function readLocalAuthoredSourceFromTransaction(tx, { storage, profileId, deviceId,
    peerId, objectId, eventId, requireCurrent }) {
    if (typeof requireCurrent !== 'function' || requireCurrent() !== true ||
        typeof storage?.transaction !== 'function' || ![profileId, deviceId, peerId, objectId, eventId].every(isId)) return null;
    return outbox(storage, profileId, deviceId, requireCurrent, () => null)
      .readLocalAuthoredSource(tx, { peerId, objectId, eventId });
  }

  function listLocalAuthoredSourcesFromTransaction(tx, { storage, profileId, deviceId,
    peerId, category, after, requireCurrent }) {
    if (typeof requireCurrent !== 'function' || requireCurrent() !== true ||
        typeof storage?.transaction !== 'function' || ![profileId, deviceId, peerId].every(isId)) return null;
    return outbox(storage, profileId, deviceId, requireCurrent, () => null)
      .listLocalAuthoredSourcesFromTransaction(tx, { peerId, category, after });
  }

  function withTargetSet({ storage, profileId, peerId, pairRevision, friendSinceMs, signal, requireCurrent }, work) {
    return withRecipients({ storage, profileId, peerId, expectedPairRevision: pairRevision, friendSinceMs, signal, requireCurrent },
      async recipients => {
        const { localDeviceId, rosterHead, route, targets, verifyTargets } = recipients;
        if (!isId(localDeviceId) || !isId(rosterHead) || !Array.isArray(targets) || !targets.length ||
            targets.length > 10 || typeof verifyTargets !== 'function') return null;
        const selectedRoute = Object.freeze(Object.fromEntries(routeFields.map(field => [field, route?.[field]])));
        const authorized = new Map();
        for (const target of targets) {
          if (!positive(target.expiresAtMs) || authorized.has(target.peerDeviceId)) return null;
          const scope = nativeInteractiveScope({ context: { localProfileId: profileId, localDeviceId, peerProfileId: peerId,
            peerDeviceId: target.peerDeviceId, route: selectedRoute }, routeBinding: target.routeBinding }, true);
          const publicKey = readPinnedPeer(api, target.pin);
          if (!scope || !publicKey) return null;
          authorized.set(target.peerDeviceId, { scope, publicKey, target });
        }
        const targetDeviceIds = Object.freeze([...authorized.keys()].sort());
        const nowMs = clock();
        if (!positive(nowMs) || !positive(nowMs + ttl)) return null;
        const deadline = Math.min(...targets.map(target => target.expiresAtMs));
        let observed = nowMs;
        const current = () => {
          const at = clock();
          if (!positive(at) || at < observed || at >= deadline || signal.aborted ||
              requireCurrent() !== true || recipients.requireCurrent() !== true) return false;
          observed = at;
          return [...authorized.values()].every(({ scope }) => supportsPeer(scope.permission) === true);
        };
        if (!current()) return null;
        const binding = JSON.stringify([localDeviceId, rosterHead, selectedRoute, targetDeviceIds.map(id => {
          const { scope, target } = authorized.get(id);
          return [id, target.pin, scope.permission.consentDigest, target.routeBinding.sendRevision, target.routeBinding.receiveRevision];
        })]);
        return work({ localDeviceId, targetDeviceIds, binding, deadline, expiresAtMs: Math.min(deadline, nowMs + ttl),
          current, verifyTargets, authorized });
      });
  }

  async function resolveActionTargets({ profileId, peerId, pairRevision, friendSinceMs, storage, signal, requireCurrent }) {
    if (![profileId, peerId].every(isId) || profileId === peerId || !positive(pairRevision) || !signal ||
        typeof requireCurrent !== 'function') return null;
    if (withRecipients) {
      if (!positive(friendSinceMs) || typeof storage?.transaction !== 'function') return null;
      return withTargetSet({ storage, profileId, peerId, pairRevision, friendSinceMs, signal, requireCurrent }, set =>
        storage.transaction(async tx => {
          if (!set.current() || !await set.verifyTargets(tx) || !set.current()) return null;
          const { targetDeviceIds, expiresAtMs } = set;
          preflights.set(targetDeviceIds, { localProfileId: profileId, localDeviceId: set.localDeviceId, peerProfileId: peerId,
            pairRevision, friendSinceMs, binding: set.binding, expiresAtMs, requireCurrent, signal, storage });
          return Object.freeze({ targetDeviceIds, expiresAtMs });
        }));
    }
    const route = await acquire({ profileId, peerId, pairRevision, signal, requireCurrent, localOnly: true });
    if (!route) return null;
    try {
      const { scope, context, pin } = route;
      const expiresAtMs = Math.min(route.expiresAtMs, clock() + ttl);
      if (!positive(expiresAtMs) || !route.current()) return null;
      const { localProfileId, localDeviceId, peerProfileId, peerDeviceId, route: selected, consentDigest } = scope.permission;
      const targetDeviceIds = Object.freeze([peerDeviceId]);
      const selectedRoute = Object.freeze(Object.fromEntries(routeFields.map(field => [field, selected[field]])));
      preflights.set(targetDeviceIds, { localProfileId, localDeviceId, peerProfileId, peerDeviceId, selectedRoute, consentDigest,
        routeRevision: scope.routeRevision, selectionRevision: context.selectionRevision, pairRevision: context.pairRevision,
        friendSinceMs: context.friendSinceMs, pin, expiresAtMs, requireCurrent, signal });
      return Object.freeze({ targetDeviceIds, expiresAtMs });
    } finally {
      await route.release();
    }
  }

  function openOutbox({ storage, profileId, deviceId, requireCurrent, signal }) {
    if (!signal || typeof requireCurrent !== 'function') throw new TypeError('Trusted Friends interactive outbox lease is required');
    const live = () => !signal.aborted && requireCurrent() === true;
    const discovery = outbox(storage, profileId, deviceId, live);

    async function authorTargetSet(method, input, target) {
      const { peerId, expectedPairRevision, expiresAtMs } = input;
      return await withTargetSet({ storage, profileId, peerId, pairRevision: expectedPairRevision, friendSinceMs: target.friendSinceMs,
        signal, requireCurrent: () => live() && input.requireCurrent() }, async set => {
        if (set.binding !== target.binding || set.localDeviceId !== deviceId || expiresAtMs > set.deadline ||
            !set.current() || clock() >= expiresAtMs) return unavailable;
        const local = { profileId, deviceId };
        const delivery = storage.delivery(tx => {
          let registration;
          return { async encryptMessage(address, plaintext, options) {
            const peer = set.authorized.get(address.recipientDeviceId);
            if (!peer || address.senderProfileId !== profileId || address.senderDeviceId !== deviceId ||
                address.recipientProfileId !== peerId || !set.current()) throw new InteractiveAuthorityLost();
            registration ??= readDMLocalSignalRegistration(tx, local);
            const bind = createDMSignalBinding({ api, local: { ...local, registrationId: await registration },
              peer: { profileId: peerId, deviceId: address.recipientDeviceId, publicKey: peer.publicKey },
              continueExistingSession: peer.target.continueExistingSession === true &&
                peer.target.bootstrapRole === undefined && peer.target.bootstrapOriginDigest === undefined });
            return bind(tx).encryptMessage(address, plaintext, options);
          } };
        });
        const guarded = { transaction: (work, beforeCommit) => delivery.transaction(async tx => {
          if (!set.current() || !await set.verifyTargets(tx) || !set.current()) throw new InteractiveAuthorityLost();
          return work(tx);
        }, () => {
          if (!set.current()) throw new InteractiveAuthorityLost();
          beforeCommit?.();
        }) };
        return outbox(guarded, profileId, deviceId, set.current, address =>
          set.current() ? set.authorized.get(address.recipientDeviceId)?.scope : null)[method](input);
      }) ?? unavailable;
    }

    async function author(method, input) {
      const target = preflights.get(input?.targetDeviceIds);
      if (!target) return unavailable;
      preflights.delete(input.targetDeviceIds);
      const { peerId, expectedPairRevision, expiresAtMs } = input;
      if (!live() || typeof storage.delivery !== 'function' || input.requireCurrent !== target.requireCurrent ||
          !target.requireCurrent() || target.signal !== signal || expiresAtMs !== target.expiresAtMs ||
          profileId !== target.localProfileId || deviceId !== target.localDeviceId ||
          peerId !== target.peerProfileId || expectedPairRevision !== target.pairRevision) return unavailable;

      if (withRecipients) {
        if (target.storage !== storage) return unavailable;
        try {
          return await authorTargetSet(method, input, target);
        } catch (error) {
          if (error instanceof InteractiveAuthorityLost) return unavailable;
          throw error;
        }
      }
      const route = await acquire({ profileId, deviceId, peerId, peerDeviceId: target.peerDeviceId,
        pairRevision: expectedPairRevision, route: target.selectedRoute, storage, signal,
        requireCurrent: () => live() && input.requireCurrent(), localOnly: true });
      if (!route) return unavailable;
      try {
        if (route.scope.permission.consentDigest !== target.consentDigest || route.scope.routeRevision !== target.routeRevision ||
            route.context.selectionRevision !== target.selectionRevision || route.context.friendSinceMs !== target.friendSinceMs ||
            route.pin !== target.pin || expiresAtMs > route.expiresAtMs) return unavailable;
        const publicKey = readPinnedPeer(api, route.pin);
        if (!publicKey) return unavailable;
        return await route.withCurrent(async () => {
          const local = { profileId, deviceId };
          const registrationId = await storage.transaction(tx => readDMLocalSignalRegistration(tx, local));
          if (!route.current() || clock() >= expiresAtMs) return unavailable;
          const bind = createDMSignalBinding({ api, local: { ...local, registrationId },
            peer: { profileId: peerId, deviceId: target.peerDeviceId, publicKey }, continueExistingSession: route.continueExistingSession });
          const delivery = storage.delivery(bind);
          const guarded = { transaction: (work, beforeCommit) => delivery.transaction(work, () => {
            if (!route.current()) throw new InteractiveAuthorityLost();
            beforeCommit?.();
          }) };
          return outbox(guarded, profileId, deviceId, route.current, () => route.current() ? route.scope : null)[method](input);
        }) ?? unavailable;
      } catch (error) {
        if (error instanceof InteractiveAuthorityLost) return unavailable;
        throw error;
      } finally {
        await route.release();
      }
    }

    return Object.freeze({ list: discovery.list, readPrepared: discovery.readPrepared,
      stageCreate: input => author('stageCreate', input), stageAction: input => author('stageAction', input) });
  }

  async function resolveRoute(input, signal, { storage, requireCurrent } = {}) {
    const { senderProfileId: profileId, senderDeviceId: deviceId, recipientProfileId: peerId, recipientDeviceId: peerDeviceId,
      envelopeId } = input ?? {};
    if (![profileId, deviceId, peerId, peerDeviceId, envelopeId].every(isId) || profileId === peerId || !signal ||
        typeof storage?.transaction !== 'function' || typeof requireCurrent !== 'function') return null;
    const address = Object.freeze({ senderProfileId: profileId, senderDeviceId: deviceId, recipientProfileId: peerId,
      recipientDeviceId: peerDeviceId, envelopeId });
    const route = await acquire({ profileId, deviceId, peerId, peerDeviceId, storage, signal, requireCurrent, localOnly: false });
    if (!route) return null;
    let transferred = false;
    try {
      const prepared = outbox(storage, profileId, deviceId, route.current, () => route.current() ? route.scope : null);
      const { relayId, generationId } = route.scope.permission.route;
      transferred = true;
      return Object.freeze({ address, mailbox: route.mailbox, relayId, generationId, routeRevision: route.scope.routeRevision,
        requireCurrent: route.current, withCurrent: route.withCurrent, release: route.release,
        async readPrepared(tx, suppliedAddress) {
          if (!route.current() || !Object.keys(address).every(field => suppliedAddress?.[field] === address[field])) return null;
          const result = await prepared.readPrepared(tx, address);
          return result && result.expiresAtMs <= route.expiresAtMs && route.current() ? result : null;
        },
      });
    } finally {
      if (!transferred) await route.release();
    }
  }

  return Object.freeze({ getDeviceId, openOutbox, resolveActionTargets, resolveRoute,
    readLocalAuthoredSourceFromTransaction, listLocalAuthoredSourcesFromTransaction, pageLimit });
}

module.exports = { createNativeFriendsInteractiveOutbox };
