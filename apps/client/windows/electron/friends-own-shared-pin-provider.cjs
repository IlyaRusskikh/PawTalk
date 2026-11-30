'use strict';

const { createDMOwnDeviceSync } = require('./dm-own-device-sync.cjs');
const { readOwnDeviceSyncAuthority } = require('./friends-own-device-sync-authority.cjs');

const unavailable = Object.freeze({ status: 'unavailable' });
const id = value => typeof value === 'string' && /^[a-f0-9]{64}$/.test(value);
const requestId = value => typeof value === 'string' && /^[a-f0-9]{32}$/.test(value);
const exact = (value, names) => value && typeof value === 'object' && Reflect.ownKeys(value).length === names.length &&
  names.every(name => Object.hasOwn(value, name));

// Used only with an explicitly approved local application operation. A ready
// own-device Signal session is necessary but does not schedule an operation.
async function runApprovedOwnSharedPin({ api, storage, capability, signal, readApproved, openTransport, clock = Date.now }) {
  const authority = readOwnDeviceSyncAuthority(capability);
  if (!authority || !signal || typeof readApproved !== 'function' || typeof openTransport !== 'function' ||
      signal.aborted || !authority.current()) return unavailable;
  const { context, role, deviceId } = capability;
  const local = Object.freeze({ context, role, deviceId, signal });
  const approval = await readApproved(local);
  const operationField = role === 'sender' ? 'operationId' : 'envelopeId';
  if (!exact(approval, ['scope', operationField, 'expiresAtMs'])) return unavailable;
  const { scope, expiresAtMs, [operationField]: operation } = approval;
  if (!Number.isSafeInteger(expiresAtMs) || expiresAtMs <= clock() || expiresAtMs > context.expiresAtMs ||
      !(role === 'sender' ? requestId(operation) : id(operation))) return unavailable;
  if (!exact(scope, ['peerId', 'friendSinceMs', 'pairRevision', 'episodeId', 'authorProfileId', 'messageId', 'eventId', 'requireCurrent']) ||
      typeof scope.requireCurrent !== 'function') return unavailable;
  const { requireCurrent } = scope;
  const approvedScope = Object.freeze({ ...scope, requireCurrent: exactScope => !signal.aborted && clock() < expiresAtMs &&
    requireCurrent(exactScope) === true });
  const engine = createDMOwnDeviceSync({ api, storage, capability, sharedPin: approvedScope, clock });
  if (!await engine.checkSharedPin()) return unavailable;
  if (role === 'sender') {
    const operationId = operation;
    const staged = await engine.stageSharedPin({ operationId, expiresAtMs });
    if (!['staged', 'already-staged'].includes(staged.status)) return staged;
    const known = await engine.readSharedPinSubmission(operationId);
    if (known.status !== 'queued') return known;
    const transport = await openTransport();
    if (!transport) return unavailable;
    const submitted = await engine.sendPending({ transport, signal });
    return submitted.status === 'relay-accepted' ? engine.readSharedPinSubmission(operationId) : submitted;
  }
  const transport = await openTransport();
  if (!transport) return unavailable;
  return engine.receive({ signal, transport, reference: { routeRevision: context.routeRevision, expiresAtMs,
    address: { senderProfileId: context.profileId, senderDeviceId: context.senderDeviceId,
      recipientProfileId: context.profileId, recipientDeviceId: context.recipientDeviceId, envelopeId: operation } } });
}

module.exports = { runApprovedOwnSharedPin };
