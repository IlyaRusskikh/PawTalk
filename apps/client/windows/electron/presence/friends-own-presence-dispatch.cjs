'use strict';

const { createDMOwnDeviceSync } = require('../dm-own-device-sync.cjs');

// The mailbox carries opaque references. Trying the wrong kind rolls back
// the Signal decrypt and never acknowledges the other application message.
const scanLimit = 8;

async function dispatchFriendsOwnPresence({ api, storage, provider, forward, reverse, signal, requireCurrent, openTransport, progress,
  clock = Date.now }) {
  const { profileId } = forward.context;
  const deviceId = forward.deviceId;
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
    presenceChange: { kind, policy, requireCurrent: current } });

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
  if (!current() || (!actor && !['pending', 'confirmed'].includes(inspect.status))) return;
  const inbound = await openTransport(receive);
  if (!inbound || !current()) return;
  const inbox = engine(receive, actor ? 'request' : 'confirmation');
  // Keep the cursor between ready polls so unrelated opaque envelopes ahead
  // of a presence message cannot indefinitely block this bounded scan.
  const { route, routeRevision, rosterHead, expiresAtMs } = receive.context;
  const scope = JSON.stringify([route.origin, route.relayId, route.generationId, route.tlsFingerprint, routeRevision,
    rosterHead, expiresAtMs, receive.context.senderDeviceId, receive.context.recipientDeviceId, policy.authorization.authorizationId]);
  if (progress.scope !== scope) {
    progress.scope = scope;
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

module.exports = { dispatchFriendsOwnPresence };
