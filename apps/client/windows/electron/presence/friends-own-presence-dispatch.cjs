'use strict';

const { createDMOwnDeviceSync } = require('../dm-own-device-sync.cjs');
const { maximumRosterChainProofs } = require('../../../../../shared/dm-roster-checkpoint.mjs');

// The mailbox carries opaque references. Trying the wrong kind rolls back
// the Signal decrypt and never acknowledges the other application message.
const scanLimit = 8;

function inboxScope(context, authorityId = null) {
  const { route, routeRevision, rosterHead, expiresAtMs, senderDeviceId, recipientDeviceId } = context;
  return JSON.stringify([route.origin, route.relayId, route.generationId, route.tlsFingerprint, routeRevision,
    rosterHead, expiresAtMs, senderDeviceId, recipientDeviceId, authorityId]);
}

async function scan({ inbound, inbox, current, scope, progress, signal }) {
  if (progress.scope !== scope || progress.transport !== inbound) {
    progress.scope = scope;
    progress.transport = inbound;
    progress.cursor = null;
    progress.references = [];
  }
  if (progress.references.length === 0) {
    if (!current()) return;
    const page = await inbound.pending(progress.cursor, { signal });
    progress.references = [...page.items];
    progress.cursor = page.nextCursor;
  }
  for (const reference of progress.references.splice(0, scanLimit)) {
    if (!current()) break;
    await inbox.receive({ reference, transport: inbound, signal });
  }
}

async function scanPublisher({ inbound, inbox, current, progress, signal }) {
  if (progress.transport !== inbound) {
    progress.transport = inbound;
    progress.cursor = null;
  }
  const deferred = [];
  // The Relay pages by opaque envelope ID, which is unrelated to ancestry order.
  for (let scanned = 0; scanned < 4 && current(); scanned++) {
    const page = await inbound.pending(progress.cursor, { signal });
    progress.cursor = page.nextCursor;
    for (const reference of page.items) {
      if (!current()) return;
      const result = await inbox.receive({ reference, transport: inbound, signal });
      if (result.status === 'awaiting-publisher-page') deferred.push({ reference, page: result.page });
    }
    if (progress.cursor === null) break;
  }
  for (const { reference } of deferred.sort((left, right) => left.page - right.page)) {
    if (!current()) break;
    await inbox.receive({ reference, transport: inbound, signal });
  }
}

async function dispatchPublisherExchange({ api, storage, provider, forward, reverse, signal, requireCurrent, openTransport, progress, clock, packetTTL }) {
  const { profileId } = forward.context;
  const current = () => !signal.aborted && requireCurrent();
  const exchange = await provider.openPublisherExchange({ profileId, deviceId: forward.deviceId, signal, requireCurrent: current });
  if (!exchange || !current() || exchange.rosterHead !== forward.context.rosterHead ||
      exchange.rosterHead !== reverse.context.rosterHead) return;
  const send = forward.role === 'sender' ? forward : reverse;
  const receive = forward.role === 'recipient' ? forward : reverse;
  const engine = capability => createDMOwnDeviceSync({ api, storage, capability, clock,
    presenceChange: { kind: 'publisher', requireCurrent: current, profileKey: exchange.profileKey, roster: exchange.roster } });
  const outbox = engine(send);
  let outbound;
  for (let sent = 0; sent < maximumRosterChainProofs && current(); sent++) {
    const page = await outbox.planPublisherHandoff({ packetTTL });
    if (!page || !current()) break;
    outbound ??= await openTransport(send);
    if (!outbound || !current()) break;
    const staged = await outbox.stagePublisherHandoff(page, { packetTTL });
    if (staged.status !== 'staged' && staged.status !== 'already-staged') break;
    const result = await outbox.sendPending({ transport: outbound, signal });
    if (result.status !== 'relay-accepted') break;
  }
  if (!current()) return;
  const inbound = await openTransport(receive);
  if (inbound && current()) await scanPublisher({ inbound, inbox: engine(receive), current, progress, signal });
}

async function dispatchFriendsOwnPresence({ api, storage, provider, forward, reverse, signal, requireCurrent, openTransport, progress,
  clock = Date.now, packetTTL, onPublisherConnectionError }) {
  const { profileId } = forward.context;
  const deviceId = forward.deviceId;
  if (typeof provider.openPublisherExchange === 'function') {
    try {
      await dispatchPublisherExchange({ api, storage, provider, forward, reverse, signal, requireCurrent, openTransport,
        progress: progress.publisher ??= {}, clock, packetTTL });
    } catch (error) {
      if (['DM_RELAY_MAILBOX_CLOSED', 'DM_RELAY_MAILBOX_DENIED', 'DM_RELAY_MAILBOX_PROTOCOL'].includes(error?.code)) {
        onPublisherConnectionError?.();
      }
      throw error;
    }
  }
  const opened = await provider.openPresence({ storage, profileId, deviceId, signal, requireCurrent });
  if (!opened?.current() || signal.aborted) return;
  const { policy } = opened;
  const writer = policy.authorization.writerDeviceId;
  const { senderDeviceId, recipientDeviceId } = forward.context;
  if (senderDeviceId !== writer && recipientDeviceId !== writer) return;
  const actor = writer === deviceId;
  const peer = senderDeviceId === deviceId ? recipientDeviceId : senderDeviceId;
  const current = () => !signal.aborted && requireCurrent() && opened.current();
  const send = forward.role === 'sender' ? forward : reverse;
  const receive = forward.role === 'recipient' ? forward : reverse;
  const engine = (capability, kind) => createDMOwnDeviceSync({ api, storage, capability, clock,
    presenceChange: { kind, policy, requireCurrent: current, ...(kind === 'activity' && { limits: provider.activityReports,
      ...(actor && typeof provider.onActivityCommitted === 'function' && {
        onActivityCommitted: () => provider.onActivityCommitted(profileId),
      }),
    }) } });

  const inspect = await policy.readPending({ requesterId: actor ? peer : deviceId, requireCurrent: current });
  if (current() && inspect.status === (actor ? 'confirmed' : 'pending')) {
    const expiresAtMs = Math.min(inspect.expiresAtMs, send.context.expiresAtMs);
    if (expiresAtMs > clock()) {
      const transport = await openTransport(send);
      if (transport && current()) {
        const outbox = engine(send, actor ? 'confirmation' : 'request');
        const result = await outbox.stagePresenceChange({ operationId: inspect.request.requestId, expiresAtMs });
        if (result.status === 'staged' || result.status === 'already-staged') {
          await outbox.sendPending({ transport, signal });
        }
      }
    }
  }
  // Keep listening while the request is retained after local confirmation:
  // the recipient can have committed before its acknowledgement was sent.
  if (current() && (actor || ['pending', 'confirmed'].includes(inspect.status))) {
    const inbound = await openTransport(receive);
    if (inbound && current()) {
      const inbox = engine(receive, actor ? 'request' : 'confirmation');
      // Keep the cursor between ready polls so unrelated opaque envelopes ahead
      // of a presence message cannot indefinitely block this bounded scan.
      await scan({ inbound, inbox, current, scope: inboxScope(receive.context, policy.authorization.authorizationId), progress, signal });
    }
  }

  // This lane is explicitly enabled by the trusted owner. Its cursor is
  // independent of policy confirmation and publisher handoff.
  if (!provider.activityReports || !current()) return;
  if (actor) {
    const inbound = await openTransport(receive);
    if (inbound && current()) await scan({ inbound, inbox: engine(receive, 'activity'), current,
      scope: inboxScope(receive.context, policy.authorization.authorizationId), progress: progress.activity ??= {}, signal });
  } else {
    const outbox = engine(send, 'activity');
    const plan = await outbox.planPresenceActivity();
    if (plan && current()) {
      const transport = await openTransport(send);
      if (transport && current()) {
        const pending = await outbox.sendPending({ transport, signal });
        if (!current() || pending.status === 'retry' || pending.status === 'relay-accepted') return;
        const result = await outbox.stagePresenceChange(plan);
        if (result.status === 'staged' || result.status === 'already-staged') await outbox.sendPending({ transport, signal });
      }
    }
  }
}

module.exports = { dispatchFriendsOwnPresence };
