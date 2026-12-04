'use strict';

const { createDMOwnDeviceSync } = require('./dm-own-device-sync.cjs');
const { readOwnDeviceSyncAuthority } = require('./friends-own-device-sync-authority.cjs');
const { friendsProfileIdForRoot } = require('./friends-root-public.cjs');
const { listTemporaryConsentsFromTransaction, readCurrentTemporaryConsentFromTransaction } = require('./friends-temporary-consent.cjs');

const sendPerPass = 3;
const roomFields = ['serverId', 'authorityId', 'relayId', 'generationId'];
const sameRoom = (left, right) => left && right && roomFields.every(field => left[field] === right[field]);

function eligible(entry, context, room, localDeviceId, nowMs) {
  return entry.active?.expiresAtMs > nowMs && !entry.revoked && entry.job.localDeviceId === localDeviceId &&
    entry.rosterHeads?.localRosterHead === context.rosterHead && sameRoom(entry.binding, room);
}

async function dispatchFriendsOwnRelationship({ api, storage, localRoot, sender, recipient, room, openTransport,
  requireCurrent, signal, progress, clock = Date.now, packetTTL }) {
  const outbound = readOwnDeviceSyncAuthority(sender);
  const inbound = readOwnDeviceSyncAuthority(recipient);
  if (!room?.authorityId || outbound?.temporaryTransport?.preKeyScope?.authorityId !== room.authorityId ||
      inbound?.temporaryTransport?.preKeyScope?.authorityId !== room.authorityId || sender.role !== 'sender' || recipient.role !== 'recipient' ||
      sender.deviceId !== recipient.deviceId || friendsProfileIdForRoot(localRoot) !== sender.context.profileId ||
      recipient.context.profileId !== sender.context.profileId || recipient.context.rosterHead !== sender.context.rosterHead ||
      recipient.context.senderDeviceId !== sender.context.recipientDeviceId || recipient.context.recipientDeviceId !== sender.context.senderDeviceId ||
      ![sender, recipient].every(capability => capability.context.temporaryRoom.relayId === room.relayId &&
        capability.context.temporaryRoom.generationId === room.generationId)) return;
  const current = () => !signal.aborted && requireCurrent() === true && outbound.current() && inbound.current();
  if (!current()) return;
  const { context, deviceId } = sender;
  const { profileId } = context;
  const entries = await outbound.withCurrent(() => storage.transaction(tx => current()
    ? listTemporaryConsentsFromTransaction(tx, { localProfileId: profileId, nowMs: clock() }) : []));
  const peers = new Map();
  for (const entry of entries ?? []) {
    if (!eligible(entry, context, room, deviceId, clock())) continue;
    const { peerProfileId } = entry.job;
    peers.set(peerProfileId, [...(peers.get(peerProfileId) ?? []), entry]);
  }
  const peerIds = [...peers.keys()].sort();
  const split = peerIds.findIndex(peer => peer > progress.sendAfter);
  const order = split > 0 ? peerIds.slice(split).concat(peerIds.slice(0, split)) : peerIds;
  let send;
  for (const peerId of order.slice(0, sendPerPass)) {
    if (!current()) return;
    progress.sendAfter = peerId;
    const candidates = peers.get(peerId);
    const peerRoot = candidates[0].job.peerRoot;
    async function verifyRoute(tx) {
      const nowMs = clock();
      for (const entry of candidates) {
        if (entry.job.peerRoot !== peerRoot || !current() || !eligible(entry, context, room, deviceId, nowMs)) continue;
        if (await readCurrentTemporaryConsentFromTransaction(tx, { storage, localProfileId: profileId, entry, nowMs })) return current();
      }
      return false;
    }
    const expiresAtMs = Math.min(clock() + packetTTL, context.expiresAtMs, ...candidates.map(entry => entry.active.expiresAtMs));
    const engine = createDMOwnDeviceSync({ api, storage, capability: sender, clock,
      relationship: { peerId, peerRoot, localRoot, requireCurrent: current, verifyRoute } });
    const plan = await engine.planRelationship({ expiresAtMs });
    if (plan.status === 'stage') {
      const result = await engine.stageRelationship(plan);
      if (!['staged', 'already-staged'].includes(result.status)) continue;
    } else if (plan.status !== 'queued') continue;
    if (!current()) return;
    send ??= await openTransport(sender);
    if (send) await engine.sendPending({ transport: send, signal });
  }

  if (!current()) return;
  const transport = await openTransport(recipient);
  if (!transport || !current()) return;
  const engine = createDMOwnDeviceSync({ api, storage, capability: recipient, clock, relationship: { localRoot, requireCurrent: current } });
  const cursor = progress.receiveTransport === transport ? progress.receiveCursor ?? null : null;
  const { items, nextCursor } = await transport.pending(cursor, { signal });
  for (const reference of items) {
    if (!current()) return;
    await engine.receive({ reference, transport, signal });
  }
  progress.receiveTransport = transport;
  progress.receiveCursor = nextCursor !== cursor ? nextCursor : null;
}

module.exports = { dispatchFriendsOwnRelationship };
