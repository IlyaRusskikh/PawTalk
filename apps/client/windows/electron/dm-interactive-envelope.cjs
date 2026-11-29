'use strict';

const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { normalizeFriendsCausalEvent } = require('./friends-causal-interactive.cjs');

const envelopeVersion = 1;
const definitionEnvelopeVersion = 2;
const envelopeKind = 'friends-interactive';
const packetCeiling = 64 * 1024;
const identifier = /^[a-f0-9]{64}(?![\s\S])/;
const invalid = () => Object.assign(new Error('Friends interactive envelope binding or format mismatch'), { code: 'DM_INTERACTIVE_ENVELOPE_INVALID' });
const hasFields = (value, fields) => value !== null && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const isId = value => typeof value === 'string' && identifier.test(value);
const deviceRef = (deviceId, authorization) => `${deviceId}:${authorization}`;

function readBindings(input) {
  if (!hasFields(input, ['originAuthorization', 'recipientAuthorization', 'maxPayloadBytes'])) throw invalid();
  const { originAuthorization, recipientAuthorization, maxPayloadBytes } = input;
  if (!isId(originAuthorization) || !isId(recipientAuthorization) || !Number.isSafeInteger(maxPayloadBytes) ||
      maxPayloadBytes < 1 || maxPayloadBytes > packetCeiling) throw invalid();
  return { originAuthorization, recipientAuthorization, maxPayloadBytes };
}

function readInteractiveBody(address, input, originAuthorization) {
  const fields = ['objectId', 'rootMessageId', 'rootEventId', 'authorProfileId', 'writerSequence', 'previousWriterEventId', 'event'];
  if (Object.hasOwn(input ?? {}, 'definition')) fields.push('definition');
  if (!hasFields(input, fields)) {
    throw invalid();
  }
  const { objectId, rootMessageId, rootEventId, authorProfileId, writerSequence, previousWriterEventId } = input;
  const { senderProfileId, recipientProfileId, senderDeviceId } = address;
  if (![objectId, rootMessageId, rootEventId].every(isId) || senderProfileId === recipientProfileId ||
      ![senderProfileId, recipientProfileId].includes(authorProfileId) || !Number.isSafeInteger(writerSequence) || writerSequence < 1 ||
      !isId(input.event?.id) || input.event.actorProfileId !== senderProfileId) throw invalid();
  let event;
  try {
    event = normalizeFriendsCausalEvent(input.event, { rootEventId, authorProfileId,
      peerProfileId: authorProfileId === senderProfileId ? recipientProfileId : senderProfileId });
  } catch {
    throw invalid();
  }
  if (!hasFields(input.event, Object.keys(event)) || !event.parents.every(isId) || event.parents.includes(event.id) ||
      (event.items && input.event.items.some(item => !hasFields(item, ['itemId', 'text'])))) throw invalid();
  if ((writerSequence === 1 && previousWriterEventId !== null) ||
      (writerSequence > 1 && (!isId(previousWriterEventId) || !event.parents.includes(previousWriterEventId)))) throw invalid();
  if (event.id === rootEventId && writerSequence !== 1) throw invalid();
  if (event.type === 'poll.create') {
    const reference = event.closeDeviceRef.split(':');
    if (reference.length !== 2 || !reference.every(isId)) throw invalid();
  }
  if (event.type === 'poll.close' && event.deviceRef !== deviceRef(senderDeviceId, originAuthorization)) throw invalid();
  const body = { objectId, rootMessageId, rootEventId, authorProfileId, writerSequence, previousWriterEventId, event };
  return fields.includes('definition') ? { ...body, definition: readDMInteractiveRootDefinition(event, input.definition) } : body;
}

function readDMInteractiveRootDefinition(event, definition) {
  const title = definition?.title;
  if (typeof title !== 'string' || !title.trim()) throw invalid();
  if (event?.type === 'checklist.create' && hasFields(definition, ['title'])) return { title };
  if (event?.type !== 'poll.create' || !hasFields(definition, ['title', 'labels', 'showInterim']) ||
      typeof definition.showInterim !== 'boolean' || !Array.isArray(definition.labels) || definition.labels.length !== event.options.length) throw invalid();
  const labels = event.options.map((optionId, index) => {
    const value = definition.labels[index];
    if (!hasFields(value, ['optionId', 'label']) || value.optionId !== optionId || typeof value.label !== 'string' || !value.label.trim()) throw invalid();
    return { optionId, label: value.label };
  });
  return { title, labels, showInterim: definition.showInterim };
}

function canonicalEnvelope(address, binding, body) {
  const { originAuthorization, recipientAuthorization, maxPayloadBytes } = binding;
  const version = body.definition ? definitionEnvelopeVersion : envelopeVersion;
  const bytes = Buffer.from(JSON.stringify({ version, kind: envelopeKind, ...address,
    originAuthorization, recipientAuthorization, body }), 'utf8');
  if (bytes.length > maxPayloadBytes) {
    bytes.fill(0);
    throw invalid();
  }
  return bytes;
}

function encodeDMInteractiveEnvelope(inputAddress, input, expected) {
  const address = copyDMAddress(inputAddress);
  if (!Object.values(address).every(isId)) throw invalid();
  const binding = readBindings(expected);
  return canonicalEnvelope(address, binding, readInteractiveBody(address, input, binding.originAuthorization));
}

// Byte equality rejects extra, duplicate and noncanonical fields, and compares
// the device authorization claims with the independently verified binding.
function decodeDMInteractiveEnvelope(inputAddress, bytes, expected) {
  const binding = readBindings(expected);
  if (!Buffer.isBuffer(bytes) || bytes.length === 0 || bytes.length > binding.maxPayloadBytes) throw invalid();
  const address = copyDMAddress(inputAddress);
  if (!Object.values(address).every(isId)) throw invalid();
  let input;
  try { input = JSON.parse(bytes.toString('utf8')); } catch { throw invalid(); }
  const body = readInteractiveBody(address, input?.body, binding.originAuthorization);
  const canonical = canonicalEnvelope(address, binding, body);
  try {
    if (!bytes.equals(canonical)) throw invalid();
    return body;
  } finally {
    canonical.fill(0);
  }
}

module.exports = { encodeDMInteractiveEnvelope, decodeDMInteractiveEnvelope, readDMInteractiveRootDefinition, interactiveDeviceRef: deviceRef };
