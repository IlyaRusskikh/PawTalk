'use strict';

const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { readAuthenticatedDirectMailboxRoute, readAuthenticatedDirectMailboxStorage } = require('./dm-relay-mailbox.cjs');
const { recordOutgoingAcceptance } = require('./dm-outgoing-history.cjs');
const { createRelayOutboxWorker } = require('./dm-relay-outbox-worker.cjs');

const isId = value => typeof value === 'string' && /^[0-9a-f]{64}(?![\s\S])/.test(value);
const positive = value => Number.isSafeInteger(value) && value > 0;

class OutgoingAuthorityLost extends Error {}
class OutgoingAlreadyDelivered extends Error {}

function requireWorkerScope(storage, outbox, local, resolveRoute, mayProceed, pageLimit, now) {
  if (typeof storage?.transaction !== 'function' || typeof outbox?.readPrepared !== 'function' ||
      typeof outbox?.list !== 'function' || !isId(local?.profileId) || !isId(local?.deviceId) ||
      [resolveRoute, mayProceed, now].some(method => typeof method !== 'function') || !positive(pageLimit)) {
    throw new TypeError('Trusted interactive Relay outbox authority is required');
  }
}

// A route lease is for the full addressed transfer and its verified Relay
// generation. The mailbox separately authenticates the local device and scope.
async function submitStagedRelayDMInteractive({ storage, outbox, route, address, expiresAtMs, mayProceed, signal, now = Date.now }) {
  const target = copyDMAddress(address);
  if (typeof storage?.transaction !== 'function' || typeof outbox?.readPrepared !== 'function' ||
      [route?.requireCurrent, route?.withCurrent, mayProceed, now].some(method => typeof method !== 'function') ||
      !Object.values(target).every(isId) || !positive(expiresAtMs) || target.senderProfileId === target.recipientProfileId) {
    throw new TypeError('Trusted addressed interactive Relay send required');
  }
  const { mailbox, relayId, generationId, routeRevision } = route;
  if (routeRevision !== undefined && (!positive(routeRevision) || typeof route.readPrepared !== 'function')) {
    throw new TypeError('Interactive route revision requires a scoped prepared reader');
  }
  const readPrepared = route.readPrepared?.bind(route) ?? outbox.readPrepared.bind(outbox);
  let observed = 0;
  function check() {
    signal?.throwIfAborted();
    const time = now();
    if (!positive(time) || time < observed || time >= expiresAtMs || mayProceed() !== true || route.requireCurrent() !== true ||
        Object.entries(target).some(([field, id]) => route.address?.[field] !== id)) throw new OutgoingAuthorityLost();
    observed = time;
    const selected = readAuthenticatedDirectMailboxRoute(mailbox, target.senderProfileId, target.senderDeviceId, 'send');
    if (selected.relayId !== relayId || selected.generationId !== generationId) throw new OutgoingAuthorityLost();
  }
  const protectedWrite = work => route.withCurrent(() => storage.transaction(async tx => {
    check();
    const prepared = await readPrepared(tx, target);
    check();
    return work(tx, prepared);
  }));
  try {
    check();
    const prepared = await protectedWrite((tx, packet) => packet);
    check();
    if (!prepared || prepared.expiresAtMs !== expiresAtMs) return { status: 'unavailable' };
    function received(packet) {
      if (packet.receiptDigest === null) return false;
      if (!isId(packet.receiptDigest)) throw new Error('Invalid committed interactive receipt');
      return true;
    }
    if (received(prepared)) return { status: 'delivered' };
    if (!Buffer.isBuffer(prepared.ciphertext)) throw new Error('Invalid committed interactive ciphertext');
    const ciphertext = Buffer.from(prepared.ciphertext);
    function requireExact(current) {
      if (!Buffer.isBuffer(current?.ciphertext) || current.expiresAtMs !== expiresAtMs ||
          !current.ciphertext.equals(ciphertext)) throw new OutgoingAuthorityLost();
    }
    const storageClass = readAuthenticatedDirectMailboxStorage(mailbox, target.senderProfileId, target.senderDeviceId);
    const sequence = await mailbox.submit({ recipientId: target.recipientProfileId, recipientDeviceId: target.recipientDeviceId,
      envelopeId: target.envelopeId, expiresAtMs, ciphertext, ...(routeRevision !== undefined && { routeRevision }) },
    { signal, async withSend(start) {
      const started = await protectedWrite((tx, current) => {
        requireExact(current);
        if (received(current)) throw new OutgoingAlreadyDelivered();
        check();
        start();
        return true;
      });
      if (started !== true) throw new OutgoingAuthorityLost();
    } });
    const accepted = await protectedWrite(async (tx, current) => {
      requireExact(current);
      await recordOutgoingAcceptance(tx, target, storageClass);
      check();
      return true;
    });
    if (accepted !== true) throw new OutgoingAuthorityLost();
    return { status: 'relay-accepted', sequence, ...(storageClass && { storageClass }) };
  } catch (error) {
    if (error instanceof OutgoingAlreadyDelivered) return { status: 'delivered' };
    if (error instanceof OutgoingAuthorityLost || error?.code === 'DM_RELAY_MAILBOX_DENIED') return { status: 'authority-expired' };
    if (error?.code === 'DM_RELAY_MAILBOX_CLOSED' && !signal?.aborted) return { status: 'retry' };
    throw error;
  }
}

async function processRelayInteractiveOutboxPage({ storage, outbox, local, pageLimit, cursor = null, resolveRoute, mayProceed,
  shouldAttempt = () => true, onAccepted, signal, now = Date.now }) {
  requireWorkerScope(storage, outbox, local, resolveRoute, mayProceed, pageLimit, now);
  function check() {
    signal?.throwIfAborted();
    if (mayProceed() !== true) throw new OutgoingAuthorityLost();
  }
  check();
  const { items, nextCursor } = await outbox.list({ limit: pageLimit, cursor });
  check();
  const summary = { accepted: 0, delivered: 0, deferred: 0, failed: 0, nextCursor };
  for (const { address, expiresAtMs } of items) {
    let route;
    try {
      if (address.senderProfileId !== local.profileId || address.senderDeviceId !== local.deviceId) throw new OutgoingAuthorityLost();
      if (!shouldAttempt(address)) continue;
      route = await resolveRoute({ ...address }, signal);
      check();
      if (!route) {
        summary.deferred++;
        continue;
      }
      const result = await submitStagedRelayDMInteractive({ storage, outbox, route, address, expiresAtMs, mayProceed, signal, now });
      check();
      if (result.status === 'relay-accepted') {
        summary.accepted++;
        onAccepted?.(address, expiresAtMs);
      } else if (result.status === 'delivered') summary.delivered++;
      else summary.deferred++;
    } catch {
      check();
      summary.failed++;
    } finally {
      await route?.release?.();
    }
  }
  return summary;
}

function createRelayInteractiveOutboxWorker({ outbox, pageLimit, ...options }) {
  requireWorkerScope(options.storage, outbox, options.local, options.resolveRoute, options.mayProceed, pageLimit, options.now ?? Date.now);
  return createRelayOutboxWorker({ ...options, processPage: scope => processRelayInteractiveOutboxPage({ ...scope, outbox, pageLimit }) });
}

module.exports = { submitStagedRelayDMInteractive, processRelayInteractiveOutboxPage, createRelayInteractiveOutboxWorker };
