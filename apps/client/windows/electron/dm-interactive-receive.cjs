'use strict';

const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { decodeDMInteractiveEnvelope } = require('./dm-interactive-envelope.cjs');
const { createFriendsInteractiveJournal } = require('./friends-interactive-journal.cjs');
const { admitFriendsInteractiveDefinition, resolveAdmittedFriendsInteractiveObject, digestDMInteractiveDefinition,
  hasDMInteractiveWriterFork } = require('./friends-interactive-history.cjs');

const admissionNamespace = 'friends-interactive-admission';
const maxStateBytes = 1024 * 1024;
const scopeFields = ['profileId', 'peerId', 'objectId', 'rootMessageId', 'rootEventId', 'authorProfileId'];
const idPattern = /^[a-f0-9]{64}(?![\s\S])/;
const isId = value => typeof value === 'string' && idPattern.test(value);
const invalid = () => Object.assign(new Error('Invalid protected Friends interactive admission'), { code: 'DM_INTERACTIVE_ADMISSION_INVALID' });
const full = () => Object.assign(new Error('Friends interactive admission budget is exhausted'), { code: 'DM_INTERACTIVE_ADMISSION_CAPACITY' });
const isScope = value => value !== null && typeof value === 'object' && Reflect.ownKeys(value).length === scopeFields.length &&
  scopeFields.every(field => Object.hasOwn(value, field) && isId(value[field]));
const sameScope = (left, right) => isScope(left) && isScope(right) && scopeFields.every(field => left[field] === right[field]);
const objectKey = ({ profileId, peerId, objectId }) => `${profileId}.${peerId}.${objectId}`;
const compare = (left, right) => left < right ? -1 : Number(left > right);

function sameWriter(left, right) {
  return left.deviceId === right.deviceId && left.authorization === right.authorization;
}

function sameOrigin(left, right) {
  return sameWriter(left, right) && left.sequence === right.sequence && left.previousId === right.previousId;
}

function writerConflict(claim, previous) {
  if (claim.eventId === previous.eventId) return !sameOrigin(claim, previous);
  const same = sameWriter(claim, previous);
  if (claim.previousId === previous.eventId) return !same || claim.sequence - 1 !== previous.sequence;
  if (previous.previousId === claim.eventId) return !same || previous.sequence - 1 !== claim.sequence;
  return same && Math.abs(claim.sequence - previous.sequence) <= 1;
}

function readRecord(bytes, maximum) {
  try {
    if (!Buffer.isBuffer(bytes) || bytes.length > maximum) throw invalid();
    const record = JSON.parse(bytes.toString('utf8'));
    if (!record || record.version !== 1) throw invalid();
    return record;
  } catch {
    throw invalid();
  }
}

async function getRecord(tx, namespace, key, maximum) {
  const bytes = await tx.getState(namespace, key);
  if (bytes === null) return null;
  try {
    return readRecord(bytes, maximum);
  } finally {
    if (Buffer.isBuffer(bytes)) bytes.fill(0);
  }
}

async function putRecord(tx, namespace, key, record, maximum) {
  const bytes = Buffer.from(JSON.stringify(record), 'utf8');
  try {
    if (bytes.length > maximum) throw full();
    await tx.putState(namespace, key, bytes);
  } finally {
    bytes.fill(0);
  }
}

// The discovered-envelope dispatcher supplies the same transaction that
// authenticated the plaintext with the pinned Signal identities. `authorizePeer`
// verifies current authorization for both physical devices. `resolveObject`
// returns the verified protected definition, never one synthesized from the
// ciphertext claim. The supplied storage owns protected projection reads.
function createDMInteractiveReceiver({ profileId, storage, limits, requireCurrent, authorizePeer, resolveObject }) {
  const { maxPayloadBytes, maxEnvelopeRecords, maxAdmissionBytes, journal: journalLimits } = limits ?? {};
  if (!isId(profileId) || typeof storage?.transaction !== 'function' ||
      [requireCurrent, authorizePeer, resolveObject].some(fn => typeof fn !== 'function') ||
      !Number.isSafeInteger(maxPayloadBytes) || maxPayloadBytes < 1 || maxPayloadBytes > 64 * 1024 ||
      !Number.isSafeInteger(maxEnvelopeRecords) || maxEnvelopeRecords < 1 ||
      !Number.isSafeInteger(maxAdmissionBytes) || maxAdmissionBytes < 1 || maxAdmissionBytes > maxStateBytes) throw invalid();

  const verifiedEvents = new WeakMap();
  const journal = createFriendsInteractiveJournal({ profileId, limits: journalLimits, requireCurrent,
    verifyEvent: ({ tx, evidence }) => {
      const proof = verifiedEvents.get(evidence);
      return proof?.tx === tx ? proof.content : null;
    } });

  function check(scope) {
    if (requireCurrent(scope) !== true) throw invalid();
  }

  const checkedObject = (tx, scope, event) => checkDMInteractiveObject({ tx, scope, event, check,
    resolveObject: query => resolveAdmittedFriendsInteractiveObject(query, resolveObject, journal.read) });

  async function state(tx, scope, definitionDigest) {
    const previous = await getRecord(tx, admissionNamespace, objectKey(scope), maxAdmissionBytes);
    if (previous === null) return { version: 1, scope, definitionDigest, fault: 0, envelopes: 0, claims: [] };
    if (!sameScope(scope, previous.scope) || previous.definitionDigest !== definitionDigest || ![0, 1].includes(previous.fault) ||
        !Number.isSafeInteger(previous.envelopes) ||
        previous.envelopes < 1 || previous.envelopes > maxEnvelopeRecords || !Array.isArray(previous.claims) ||
        previous.claims.length > previous.envelopes || previous.claims.some(claim => !isId(claim?.eventId) || !isId(claim.deviceId) ||
          !isId(claim.authorization) || !Number.isSafeInteger(claim.sequence) || claim.sequence < 1 ||
          (claim.sequence === 1 ? claim.previousId !== null : !isId(claim.previousId)))) throw invalid();
    return previous;
  }

  const writerFork = () => ({ status: 'history-conflict', reason: 'writer-chain' });

  async function read(input) {
    if (input?.profileId !== profileId || !isScope(input)) throw invalid();
    const scope = Object.freeze(Object.fromEntries(scopeFields.map(field => [field, input[field]])));
    return storage.transaction(async tx => {
      const definitionDigest = await checkedObject(tx, scope);
      const current = await state(tx, scope, definitionDigest);
      // The underlying read also checks the transaction's bound local profile.
      const projection = await journal.read(tx, scope);
      return current.fault ? writerFork() : projection;
    });
  }

  async function verifiedAddress(tx, inputAddress, packetDigest) {
    const address = copyDMAddress(inputAddress);
    if (address.recipientProfileId !== profileId || !Object.values(address).every(isId) ||
        !isId(packetDigest)) throw invalid();
    const peer = { profileId, peerId: address.senderProfileId };
    check(peer);
    await tx.readInboxActivityHead({ profileId });
    const binding = await authorizePeer({ tx, address });
    if (!isId(binding?.originAuthorization) || !isId(binding?.recipientAuthorization)) throw invalid();
    check(peer);
    return { address, peer, originAuthorization: binding.originAuthorization, recipientAuthorization: binding.recipientAuthorization };
  }

  async function retry(tx, inputAddress, record, packetDigest) {
    const { peer, originAuthorization, recipientAuthorization } = await verifiedAddress(tx, inputAddress, packetDigest);
    const saved = readRecord(record, maxAdmissionBytes);
    if (saved.packetDigest !== packetDigest || saved.originAuthorization !== originAuthorization ||
        saved.recipientAuthorization !== recipientAuthorization || saved.scope?.profileId !== profileId ||
        saved.scope?.peerId !== peer.peerId) throw invalid();
    const definitionDigest = await checkedObject(tx, saved.scope);
    const current = await state(tx, saved.scope, definitionDigest);
    const projection = await journal.read(tx, saved.scope);
    if (!current.envelopes || projection === null) throw invalid();
    return { duplicate: true, projection: current.fault ? writerFork() : projection };
  }

  async function stage(tx, inputAddress, plaintext, packetDigest, reportNewMessage = false) {
    const { address, peer, originAuthorization, recipientAuthorization } = await verifiedAddress(tx, inputAddress, packetDigest);
    const body = decodeDMInteractiveEnvelope(address, plaintext, { originAuthorization, recipientAuthorization, maxPayloadBytes });
    const { objectId, rootMessageId, rootEventId, authorProfileId, event, writerSequence, previousWriterEventId } = body;
    const scope = Object.freeze({ ...peer, objectId, rootMessageId, rootEventId, authorProfileId });
    check(scope);
    await admitFriendsInteractiveDefinition(tx, scope, body, () => journal.read(tx, scope));
    const definitionDigest = await checkedObject(tx, scope, event);
    const current = await state(tx, scope, definitionDigest);
    if (current.envelopes >= maxEnvelopeRecords) throw full();
    const claim = { eventId: event.id, deviceId: address.senderDeviceId, authorization: originAuthorization,
      sequence: writerSequence, previousId: previousWriterEventId };
    const fault = current.fault || Number(current.claims.some(savedClaim => writerConflict(claim, savedClaim)));
    let projection;
    let journalStatus;
    if (fault) {
      projection = writerFork();
    } else {
      const proof = {};
      verifiedEvents.set(proof, { tx, content: { scope, event } });
      try {
        const admitted = await journal.append(tx, scope, proof);
        journalStatus = admitted.status;
        projection = admitted.projection;
      } finally {
        verifiedEvents.delete(proof);
      }
    }
    const claims = fault || projection.status === 'capacity-incomplete' || current.claims.some(savedClaim => savedClaim.eventId === event.id)
      ? current.claims : [...current.claims, claim].sort((left, right) => compare(left.eventId, right.eventId));
    const journalIncomplete = projection.status === 'capacity-incomplete';
    const historyRoot = !!body.definition && !fault && !journalIncomplete;
    await putRecord(tx, admissionNamespace, objectKey(scope), { ...current, fault, claims,
      ...(journalIncomplete && { journalIncomplete }), envelopes: current.envelopes + 1 }, maxAdmissionBytes);
    const marker = Buffer.from(JSON.stringify({ version: 1, scope, packetDigest, originAuthorization, recipientAuthorization,
      ...(historyRoot && { historyRoot }) }), 'utf8');
    try {
      if (marker.length > maxAdmissionBytes) throw full();
      await tx.reserveIncomingInteractive(address, marker);
    } finally {
      marker.fill(0);
    }
    let historyChanged;
    if (historyRoot) {
      historyChanged = await tx.publishIncomingInteractiveHistory(address, { messageId: rootMessageId, text: body.definition.title });
    } else if (journalStatus === 'appended' || (fault && !current.fault) || (journalIncomplete && !current.journalIncomplete)) {
      historyChanged = await tx.markInteractiveHistoryChanged?.({ profileId, peerId: scope.peerId, messageId: rootMessageId,
        direction: authorProfileId === profileId ? 'outgoing' : 'incoming' });
    }
    check(scope);
    return { duplicate: false, projection, ...(historyChanged && { historyChanged: true }),
      ...(reportNewMessage && historyRoot && historyChanged === true && {
        notification: { messageId: rootMessageId, kind: 'interactive' },
      }) };
  }

  return Object.freeze({ stage, retry, read });
}

// The receiver and outbox check the same protected root and item definition.
async function checkDMInteractiveObject({ tx, scope, event, resolveObject, check }) {
  check(scope);
  const { profileId, peerId, objectId } = scope;
  const definition = await resolveObject({ tx, profileId, peerId, objectId, itemId: event?.itemId });
  check(scope);
  if (!sameScope(scope, definition?.scope) || (definition.kind !== 'poll' && definition.kind !== 'checklist') ||
      (event && !event.type.startsWith(`${definition.kind}.`))) throw invalid();
  if (definition.kind === 'poll') {
    if (!Array.isArray(definition.options) || !definition.options.every(option => typeof option === 'string') ||
        typeof definition.closeDeviceRef !== 'string' ||
        (event?.type === 'poll.create' && (JSON.stringify(event.options) !== JSON.stringify(definition.options) ||
          event.closeDeviceRef !== definition.closeDeviceRef)) ||
        (event?.type === 'poll.close' && event.deviceRef !== definition.closeDeviceRef) ||
        (event?.type === 'poll.vote' && event.choiceId !== null && !definition.options.includes(event.choiceId))) throw invalid();
    return digestDMInteractiveDefinition(definition);
  }
  if (!Array.isArray(definition.items) || definition.items.some(item => typeof item?.itemId !== 'string' ||
      typeof item?.text !== 'string')) throw invalid();
  const items = definition.items.map(({ itemId, text }) => ({ itemId, text }));
  if (event?.type === 'checklist.create' && JSON.stringify(event.items) !== JSON.stringify(items)) throw invalid();
  if (event?.itemId && event.type !== 'checklist.add' && !items.some(item => item.itemId === event.itemId) &&
      (!isId(definition.itemBirthEventId) || !event.parents.includes(definition.itemBirthEventId))) throw invalid();
  return digestDMInteractiveDefinition({ kind: definition.kind, items });
}

module.exports = { createDMInteractiveReceiver, checkDMInteractiveObject, hasDMInteractiveWriterFork };
