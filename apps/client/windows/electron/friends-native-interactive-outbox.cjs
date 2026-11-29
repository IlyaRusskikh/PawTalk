'use strict';

const { createDMInteractiveOutbox } = require('./dm-interactive-outgoing.cjs');
const { createDMSignalBinding, readDMLocalSignalRegistration } = require('./dm-signal-binding.cjs');
const { nativeInteractiveScope } = require('./friends-native-interactive-scope.cjs');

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

function createNativeFriendsInteractiveOutbox({ api, devices, acquireRoute, interactive, clock = Date.now }) {
  const { ttl, pageLimit, limits, supportsPeer } = interactive ?? {};
  if (typeof api?.PublicKey?.deserialize !== 'function' || typeof devices?.get !== 'function' ||
      typeof acquireRoute !== 'function' || typeof supportsPeer !== 'function' || typeof clock !== 'function' || !positive(ttl) ||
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
        withCurrent: work => lease.withCurrent(() => current() ? work() : null) };
    } finally {
      if (!transferred) await release();
    }
  }

  function outbox(storage, profileId, deviceId, requireCurrent, route) {
    return createDMInteractiveOutbox({ storage, profileId, deviceId, limits, now: clock, requireCurrent,
      resolveObject: () => null,
      authorizePeer({ address }) {
        if (!route?.current()) return null;
        const { originAuthorization, recipientAuthorization, permission } = route.scope;
        if (address.senderProfileId !== profileId || address.senderDeviceId !== deviceId ||
            address.recipientProfileId !== permission.peerProfileId || address.recipientDeviceId !== permission.peerDeviceId) return null;
        return { originAuthorization, recipientAuthorization, allowDefinitionV2: true };
      },
    });
  }

  async function resolveActionTargets({ profileId, peerId, pairRevision, signal, requireCurrent }) {
    if (![profileId, peerId].every(isId) || profileId === peerId || !positive(pairRevision) || !signal ||
        typeof requireCurrent !== 'function') return null;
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

    async function author(method, input) {
      const target = preflights.get(input?.targetDeviceIds);
      if (!target) return unavailable;
      preflights.delete(input.targetDeviceIds);
      const { peerId, expectedPairRevision, expiresAtMs } = input;
      if (!live() || typeof storage.delivery !== 'function' || input.requireCurrent !== target.requireCurrent ||
          !target.requireCurrent() || target.signal !== signal || expiresAtMs !== target.expiresAtMs ||
          profileId !== target.localProfileId || deviceId !== target.localDeviceId ||
          peerId !== target.peerProfileId || expectedPairRevision !== target.pairRevision) return unavailable;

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
            peer: { profileId: peerId, deviceId: target.peerDeviceId, publicKey } });
          const delivery = storage.delivery(bind);
          const guarded = { transaction: (work, beforeCommit) => delivery.transaction(work, () => {
            if (!route.current()) throw new InteractiveAuthorityLost();
            beforeCommit?.();
          }) };
          return outbox(guarded, profileId, deviceId, route.current, route)[method](input);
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
      const prepared = outbox(storage, profileId, deviceId, route.current, route);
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

  return Object.freeze({ getDeviceId, openOutbox, resolveActionTargets, resolveRoute, pageLimit });
}

module.exports = { createNativeFriendsInteractiveOutbox };
