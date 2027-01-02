'use strict';

const { randomInt } = require('node:crypto');
const { planDMRetry } = require('../../../../shared/dm-retry.mjs');
const { readPrivateContactCardRoutes } = require('./friends-contact-card.cjs');
const { createDMOwnDeviceBootstrap } = require('./dm-own-device-bootstrap.cjs');
const { runApprovedOwnSharedPin } = require('./friends-own-shared-pin-provider.cjs');
const { dispatchFriendsOwnRelationship } = require('./friends-own-relationship-dispatch.cjs');
const { dispatchFriendsOwnSharedUnpin } = require('./friends-own-shared-unpin-dispatch.cjs');
const { dispatchFriendsOwnTransfer } = require('./friends-own-transfer-dispatch.cjs');
const { dispatchPersistentOwnDeviceContentControl } = require('./friends-persistent-own-device-content-control.cjs');
const { openOwnDeviceRelayMailbox } = require('./dm-own-device-relay-mailbox.cjs');
const { createFriendsOwnDeviceSyncAuthority, readOwnDeviceSyncAuthority } = require('./friends-own-device-sync-authority.cjs');
const { createAdmittedOwnDeviceSyncPermissionReader } = require('./friends-native-own-device-permission.cjs');
const { acquireNativeFriendsRequestRoute } = require('./friends-native-request-route.cjs');
const { FriendsRelayAdmissions } = require('./friends-relay-admissions.cjs');
const { prepareFriendsSignalPreKey, markFriendsSignalPreKeyPublished } = require('./friends-signal-prekey-pool.cjs');
const { dispatchFriendsOwnPresence } = require('./presence/friends-own-presence-dispatch.cjs');

const unavailable = Object.freeze({ status: 'unavailable' });
const awaitingPermission = Object.freeze({ status: 'awaiting-permission' });
const establishing = Object.freeze({ status: 'establishing' });
const ready = Object.freeze({ status: 'ready' });
const maxPendingPerPass = 8;
const ownPreKeySlot = 16; // First-contact pools use slots 0–15.
const contentPreKeySlot = 17;
const positive = value => Number.isSafeInteger(value) && value > 0;
const isId = value => typeof value === 'string' && value.length === 64 && !/[^a-f0-9]/.test(value);
const deadlineAfter = (now, span) => now + Math.min(span, Number.MAX_SAFE_INTEGER - now);

function ownDeviceBootstrapRetryCap(packetTTL) {
  // Leave time for the peer to receive, reply and confirm inside one packet window.
  return positive(packetTTL) ? Math.min(30000, Math.max(1000, Math.floor(packetTTL / 4))) : 30000;
}

// Main supplies the current independently selected route and both confirmed
// device IDs. Nothing here derives a selection from a roster or an admission.
async function createNativeFriendsOwnDeviceBootstrapWorker({ identity, devices, rosters, api, storage,
  selection, packetTTL, preKeyTTL, sharedPinPolicy, sharedUnpinPolicy, sharedUnpinProgress, presencePolicy, presenceProgress = {}, retainReadyChannels = false,
  interactiveAuthor, contentTransport = false, contentControl, signal: lifetime, clock = Date.now, openTLS } = {}) {
  const { profileId, deviceId, peerDeviceId, requireCurrent, withCurrent, temporary } = selection ?? {};
  const route = temporary ? null : readPrivateContactCardRoutes([selection?.route])?.[0];
  if ((!route && !temporary) || ![profileId, deviceId, peerDeviceId].every(isId) || deviceId === peerDeviceId ||
      typeof contentTransport !== 'boolean' || (contentTransport && (temporary || sharedPinPolicy || sharedUnpinPolicy ||
        sharedUnpinProgress || presencePolicy || interactiveAuthor)) ||
      (contentControl !== undefined && (!contentTransport || !Array.isArray(contentControl.deviceKeys) ||
        contentControl.deviceKeys.length !== 2 || typeof contentControl.requireCurrent !== 'function' ||
        !contentControl.progress)) ||
      (temporary ? selection.route !== undefined || ![temporary.relayId, temporary.generationId].every(isId) ||
        typeof temporary.acquireCapability !== 'function' || !!sharedPinPolicy || !!sharedUnpinPolicy || !!presencePolicy : !isId(route.generationId)) ||
      typeof requireCurrent !== 'function' || typeof withCurrent !== 'function' || !positive(packetTTL) || !positive(preKeyTTL) ||
      typeof identity?.get !== 'function' || typeof devices?.get !== 'function' ||
      typeof devices?.signSignalPreKeyPublication !== 'function' || typeof storage?.transaction !== 'function' ||
      typeof clock !== 'function' || !(lifetime instanceof AbortSignal)) return null;
  const controller = new AbortController();
  const signal = AbortSignal.any([controller.signal, lifetime]);
  const live = () => !signal.aborted && requireCurrent() === true;
  const keepPresenceChannels = retainReadyChannels || typeof presencePolicy?.openPublisherExchange === 'function';
  const relationship = temporary?.temporaryRoom && temporary.relationshipProgress;
  const withCurrentRoute = action => withCurrent(() => live() ? action() : null);
  if (!live() || (await identity.get())?.profileId !== profileId ||
      (await devices.get(profileId))?.deviceId !== deviceId || !live()) return null;
  const admissions = route && new FriendsRelayAdmissions({ storage, profileId, clock });
  const [initiator, responder] = [deviceId, peerDeviceId].sort();
  const localInitiates = deviceId === initiator;
  const forwardRole = localInitiates ? 'sender' : 'recipient';
  const reverseRole = localInitiates ? 'recipient' : 'sender';

  function resolver(role, senderDeviceId, recipientDeviceId) {
    if (temporary) return async () => {
      const capability = await temporary.acquireCapability(role, { signal });
      const { context } = capability ?? {};
      if (!live() || !readOwnDeviceSyncAuthority(capability)?.temporaryTransport || capability.role !== role ||
          capability.deviceId !== deviceId || context.profileId !== profileId ||
          context.senderDeviceId !== senderDeviceId || context.recipientDeviceId !== recipientDeviceId ||
          context.temporaryRoom?.relayId !== temporary.relayId || context.temporaryRoom?.generationId !== temporary.generationId) return null;
      return capability;
    };
    const readPermission = createAdmittedOwnDeviceSyncPermissionReader({ identity, devices, rosters, api, storage, admissions,
      profileId, deviceId, role, senderDeviceId, recipientDeviceId, route, requireCurrent: live, withCurrentRoute,
      openTLS, clock, content: contentTransport });
    const authority = createFriendsOwnDeviceSyncAuthority({ identity, devices, rosters, api, readPermission,
      clock, content: contentTransport });
    return () => authority.acquire({ profileId, role, signal, requireCurrent: live });
  }
  const readForward = resolver(forwardRole, initiator, responder);
  const readReverse = resolver(reverseRole, responder, initiator);
  let active;
  let running;
  let closing = false;
  let timer;
  let status = awaitingPermission;
  let failures = 0;

  function closeChannels(session) {
    if (!session) return;
    const { outbound, inbound } = session;
    session.outbound = undefined;
    session.inbound = undefined;
    try { outbound?.close(); } finally { inbound?.close(); }
  }

  function disconnect() {
    const previous = active;
    active = undefined;
    closeChannels(previous);
  }

  async function connect() {
    // Both lookups may publish our current Signal identity while waiting for
    // the other device. Unavailable proof never opens an application socket.
    // On a temporary room the sender lookup publishes this device's proof.
    // Do it first on both devices, even on the lexicographic responder.
    const reverseFirst = temporary && !localInitiates;
    const first = await (reverseFirst ? readReverse : readForward)();
    const second = await (reverseFirst ? readForward : readReverse)();
    const [forward, reverse] = reverseFirst ? [second, first] : [first, second];
    if (!forward || !reverse || !live()) return null;
    const engine = createDMOwnDeviceBootstrap({ api, storage, forward, reverse, clock });
    active = { engine, forward, reverse, cursor: null, references: [] };
    return active;
  }

  async function connectChannels(session) {
    if (session.outbound?.requireCurrent() && session.inbound?.requireCurrent()) return true;
    closeChannels(session);
    const { forward, reverse } = session;
    let outbound;
    let inbound;
    try {
      outbound = await openOwnDeviceRelayMailbox({ capability: localInitiates ? forward : reverse, devices, openTLS, signal, clock,
        content: contentTransport });
      inbound = await openOwnDeviceRelayMailbox({ capability: localInitiates ? reverse : forward, devices, openTLS, signal, clock,
        content: contentTransport });
      if (!live() || active !== session || !(localInitiates ? outbound : inbound).supportsPreKey) return false;
      session.outbound = outbound;
      session.inbound = inbound;
      return true;
    } finally {
      if (!session.outbound) {
        try { outbound?.close(); } finally { inbound?.close(); }
      }
    }
  }

  async function finishReady(session) {
    try {
      async function openTransport(capability) {
        if (!live() || session !== active) return null;
        const field = capability.role === 'sender' ? 'outbound' : 'inbound';
        if (session[field]?.requireCurrent()) return session[field];
        session[field]?.close();
        session[field] = await openOwnDeviceRelayMailbox({ capability, devices, openTLS, signal, clock, content: contentTransport });
        return live() && session === active ? session[field] : null;
      }
      if (relationship) {
        const root = await identity.get();
        if (root?.profileId === profileId && live() && session === active) {
          try {
            await dispatchFriendsOwnRelationship({ api, storage, localRoot: root.profileKey,
              sender: localInitiates ? session.forward : session.reverse, recipient: localInitiates ? session.reverse : session.forward,
              room: temporary.temporaryRoom, openTransport, requireCurrent: () => live() && session === active,
              signal, progress: relationship, packetTTL, clock, onRelationshipClosed: temporary.onRelationshipClosed });
          } catch (error) {
            if (error?.code === 'DM_RELAY_MAILBOX_DENIED') {
              // Reacquire current server permission without erasing any ratchet or proof.
              disconnect();
              return awaitingPermission;
            }
            closeChannels(session);
          }
        }
      }
      if (['text-history', 'thumbnail', 'poll', 'checklist'].includes(temporary?.transferChoice?.category)) {
        const progress = temporary.relationshipProgress.textTransfer ??= {};
        try {
          await dispatchFriendsOwnTransfer({ api, storage,
            sender: localInitiates ? session.forward : session.reverse,
            recipient: localInitiates ? session.reverse : session.forward,
            choice: temporary.transferChoice, openTransport,
            requireCurrent: () => live() && session === active, signal, progress, packetTTL, clock,
            interactiveAuthor });
        } catch (error) {
          if (error?.code === 'DM_RELAY_MAILBOX_DENIED') {
            disconnect();
            return awaitingPermission;
          }
        }
      }
      if (contentControl && live()) {
        try {
          await dispatchPersistentOwnDeviceContentControl({ api, storage,
            sender: localInitiates ? session.forward : session.reverse,
            recipient: localInitiates ? session.reverse : session.forward,
            profileId, localDeviceId: deviceId, deviceKeys: contentControl.deviceKeys,
            requireCurrent: terms => live() && session === active && contentControl.requireCurrent(terms),
            openTransport, signal, progress: contentControl.progress,
            interactiveAuthor: contentControl.interactiveAuthor, packetTTL, clock });
        } catch (error) {
          if (error?.code === 'DM_RELAY_MAILBOX_DENIED') {
            disconnect();
            return awaitingPermission;
          }
        }
      }
      if (presencePolicy && typeof presencePolicy.openPresence === 'function') {
        try {
          await dispatchFriendsOwnPresence({ api, storage, provider: presencePolicy, forward: session.forward, reverse: session.reverse,
            signal, requireCurrent: () => live() && session === active, openTransport, progress: presenceProgress, clock, packetTTL,
            onPublisherConnectionError: () => closeChannels(session) });
        } catch { /* Optional presence work must not restart own-device setup. */ }
      }
      if (sharedPinPolicy && typeof sharedPinPolicy.readApproved === 'function') {
        for (const capability of [session.forward, session.reverse]) {
          if (!live() || session !== active) break;
          try {
            const result = await runApprovedOwnSharedPin({ api, storage, capability, signal, clock,
              readApproved: sharedPinPolicy.readApproved, openTransport: () => openTransport(capability) });
            if (live() && session === active && result.status !== 'unavailable') {
              await sharedPinPolicy.onResult?.({ context: capability.context, role: capability.role, result });
            }
          } catch { /* An optional scoped application operation cannot restart own-device setup. */ }
        }
      }
      if (sharedUnpinProgress && typeof sharedUnpinPolicy?.authorizeEpisode === 'function') {
        try {
          await dispatchFriendsOwnSharedUnpin({ api, storage,
            sender: localInitiates ? session.forward : session.reverse, recipient: localInitiates ? session.reverse : session.forward,
            signal, requireCurrent: () => live() && session === active, openTransport, progress: sharedUnpinProgress, packetTTL, clock,
            authorizeEpisode: sharedUnpinPolicy.authorizeEpisode });
        } catch (error) {
          if (error?.code === 'DM_RELAY_MAILBOX_DENIED') {
            disconnect();
            return awaitingPermission;
          }
        }
      }
      return ready;
    } finally {
      if (!keepPresenceChannels && !relationship) closeChannels(session);
    }
  }

  async function publishPreKey({ inbound, rosterHead, expiresAtMs, authority, withGrant, pool }) {
    const pending = await withGrant(requireLive => {
      const nowMs = clock();
      return prepareFriendsSignalPreKey({ api, storage, profileId, deviceId, ...pool, rosterHead,
        expiresAtMs: Math.min(expiresAtMs, deadlineAfter(nowMs, preKeyTTL)), nowMs,
        requireCurrent: requireLive, slot: contentTransport ? contentPreKeySlot : ownPreKeySlot });
    });
    if (!pending) return false;
    if (pending.published) return true;
    const { fields } = pending;
    const remains = current => current() && clock() < fields.expiresAtMs;
    const proof = await devices.signSignalPreKeyPublication(fields,
      work => withGrant(current => remains(current) ? work(current) : null));
    if (!proof) return false;
    await inbound.publishSignalPreKey(proof, { signal, withSend: start => authority.withCurrent(() => {
      if (live() && clock() < fields.expiresAtMs) start();
    }) });
    return await withGrant(current => markFriendsSignalPreKeyPublished({ storage, ...pool, fields,
      slot: contentTransport ? contentPreKeySlot : ownPreKeySlot,
      requireCurrent: () => remains(current) })) === true;
  }

  async function publish({ forward, inbound }) {
    const { rosterHead, expiresAtMs } = forward.context;
    const authority = readOwnDeviceSyncAuthority(forward);
    if (temporary) {
      const pool = authority.temporaryTransport?.preKeyScope;
      if (!pool) return false;
      const withGrant = work => authority.withCurrent(() => work(() => live() && authority.holdsCurrent()));
      return publishPreKey({ inbound, rosterHead, expiresAtMs, authority, withGrant, pool });
    }
    const lease = await acquireNativeFriendsRequestRoute({ identity, devices, rosters, storage, route,
      profileId, localDeviceId: deviceId, receive: true, requireCurrent: live, signal, clock });
    if (!lease) return false;
    try {
      if (lease.rosterHead !== rosterHead || !authority.current()) return false;
      const withGrant = work => withCurrentRoute(() => lease.withAuthority(current => {
        const valid = () => live() && current() && authority.current();
        return valid() ? work(valid) : null;
      }));
      return await publishPreKey({ inbound, rosterHead, expiresAtMs: Math.min(expiresAtMs, lease.expiresAtMs),
        authority, withGrant, pool: { route, authorityId: lease.authorityId } });
    } finally {
      lease.release();
    }
  }

  async function advance() {
    if (!live()) return unavailable;
    try {
      if (await withCurrentRoute(() => true) !== true) {
        disconnect();
        return unavailable;
      }
      if (active && (!readOwnDeviceSyncAuthority(active.forward).current() ||
          !readOwnDeviceSyncAuthority(active.reverse).current())) disconnect();
      const session = active ?? await connect();
      if (!session) return live() ? awaitingPermission : unavailable;
      const { engine, forward } = session;
      let plan = await engine.plan({ signal });
      if (plan.status === 'ready' && !plan.reference) {
        return await finishReady(session);
      }
      if (plan.status === 'expired') {
        closeChannels(session);
        return unavailable;
      }
      if (!await connectChannels(session)) return unavailable;
      const { outbound, inbound } = session;
      if (plan.stage || (localInitiates && plan.status === 'unavailable')) {
        const at = clock();
        const expiresAtMs = plan.expiresAtMs ?? Math.min(deadlineAfter(at, packetTTL), outbound.context.expiresAtMs,
          inbound.context.expiresAtMs);
        const staged = await engine.stage({ transport: outbound, expiresAtMs, signal });
        if (staged.status === 'unavailable' && !plan.send) return unavailable;
        plan = await engine.plan({ signal });
      }
      if (plan.send) await engine.sendPending({ transport: outbound, signal });
      if (!live()) return unavailable;
      if (plan.reference) await engine.receive({ reference: plan.reference, transport: inbound, signal });
      else if (plan.discover) {
        if (!session.references.length) {
          // A prekey pool refusal does not discard an already queued packet.
          if (plan.publish && session.cursor === null) await publish({ forward, inbound }).catch(() => false);
          const { items, nextCursor } = await inbound.pending(session.cursor, { signal });
          session.references = [...items];
          session.cursor = nextCursor;
        }
        for (const reference of session.references.splice(0, maxPendingPerPass)) {
          if (!live()) return unavailable;
          await engine.receive({ reference, transport: inbound, signal });
          const currentPlan = await engine.plan({ signal });
          if (!currentPlan.discover) {
            session.references = [];
            session.cursor = null;
            break;
          }
        }
      }
      let observed = await engine.plan({ signal });
      // Discovery may have just staged a confirmation. Submit that durable
      // packet before yielding, even if the inbound ACK reply was lost.
      if (!localInitiates && observed.send && !plan.send && live()) {
        await engine.sendPending({ transport: outbound, signal });
        observed = await engine.plan({ signal });
      }
      if (!live()) return unavailable;
      if (observed.status === 'ready' && !observed.reference) {
        return await finishReady(session);
      }
      return observed.status === 'expired' || observed.status === 'unavailable' ? unavailable : establishing;
    } catch {
      disconnect();
      return live() ? establishing : unavailable;
    }
  }

  function poll() {
    if (closing || !live()) return Promise.resolve(unavailable);
    if (!running) running = advance().then(next => (status = live() ? next : unavailable)).finally(() => { running = undefined; });
    return running;
  }

  function wake() {
    if (closing || !live() || timer !== undefined) return;
    timer = setTimeout(async () => {
      timer = undefined;
      const state = await poll();
      if (!live() || state === ready || state === unavailable) return;
      const maxDelayMs = ownDeviceBootstrapRetryCap(packetTTL);
      const policy = planDMRetry({ failedAttemptIndex: failures, maxAttempts: 6, baseDelayMs: Math.min(5000, maxDelayMs), maxDelayMs,
        nowMs: 0, expiresAtMs: 30001, random: randomInt(1_000_000) / 1_000_000, retryable: true });
      failures = Math.min(4, failures + 1);
      if (timer === undefined) timer = setTimeout(() => { timer = undefined; wake(); }, policy.delayMs);
      timer?.unref();
    }, 0);
    timer.unref();
  }

  async function close() {
    closing = true;
    clearTimeout(timer);
    timer = undefined;
    try {
      // Do not abort an accepted protected operation merely to free its
      // transport slot. Polling is fenced above; let the current pass finish.
      await running;
      if (active) {
        const { outbound, inbound } = active;
        active.outbound = undefined;
        active.inbound = undefined;
        await Promise.allSettled([outbound, inbound].filter(Boolean).map(mailbox =>
          typeof mailbox.release === 'function' ? mailbox.release() : mailbox.close()));
      }
    } finally {
      controller.abort();
      disconnect();
    }
  }

  return Object.freeze({ poll, wake, close, status: () => live() ? status : unavailable });
}

module.exports = { createNativeFriendsOwnDeviceBootstrapWorker, ownDeviceBootstrapRetryCap };
