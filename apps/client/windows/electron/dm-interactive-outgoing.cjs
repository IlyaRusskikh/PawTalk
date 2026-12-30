'use strict';
const { withOrdinaryPriority } = require('./friends-typing-priority-scheduler.cjs');

const { createHash, randomBytes } = require('node:crypto');
const { copyDMAddress } = require('./dm-message-delivery.cjs');
const { encodeDMInteractiveEnvelope, decodeDMInteractiveEnvelope, interactiveDeviceRef } = require('./dm-interactive-envelope.cjs');
const { checkDMInteractiveObject, hasDMInteractiveWriterFork } = require('./dm-interactive-receive.cjs');
const { admitFriendsInteractiveDefinition, resolveAdmittedFriendsInteractiveObject,
  resolveFriendsInteractiveAction, readFriendsLocalInteractiveEventsFromTimeline } = require('./friends-interactive-history.cjs');
const { createFriendsInteractiveJournal } = require('./friends-interactive-journal.cjs');
const { FriendsPairStore } = require('./friends-pair-store.cjs');
const { acceptedFriendsEpisode } = require('./friends-accepted-episode.cjs');

const envelopes = 'dm-interactive-out-envelope';
const targets = 'dm-interactive-out-target';
const authored = 'dm-interactive-out-authored';
const originals = 'dm-interactive-out-original';
const originalIndex = 'dm-int-original-index-v1';
const originalCoverage = 'dm-int-original-coverage-v1';
const originalEra = 'dm-int-index-era-v1';
const writers = 'dm-interactive-out-writer';
const queue = 'dm-interactive-out-queue';
const creations = 'dm-interactive-out-creation';
const stateCeiling = 1024 * 1024;
const isId = value => typeof value === 'string' && /^[0-9a-f]{64}(?![\s\S])/.test(value);
const isQueueEntry = value => typeof value === 'string' && /^[0-9a-f]{192}(?![\s\S])/.test(value);
const positive = number => Number.isSafeInteger(number) && number > 0;
const invalid = () => Object.assign(new Error('Invalid protected Friends interactive outbox'), { code: 'DM_INTERACTIVE_OUTBOX_INVALID' });
const unindexed = () => Object.assign(new Error('Older interactive originals have no complete index'),
  { code: 'DM_OWN_INTERACTIVE_BACKFILL_LEGACY' });
const digest = value => createHash('sha256').update(value).digest('hex');
const queueEntry = address => address.recipientProfileId + address.recipientDeviceId + address.envelopeId;
const exact = (value, fields) => value !== null && typeof value === 'object' && !Array.isArray(value) &&
  Reflect.ownKeys(value).length === fields.length && fields.every(field => Object.hasOwn(value, field));
const actionId = (value, kind) => typeof value === 'string' && value.startsWith(`${kind}-`) && isId(value.slice(kind.length + 1));
const createId = () => randomBytes(32).toString('hex');
const validText = (value, maximum = 300) => typeof value === 'string' && value.length <= maximum * 2 &&
  value.trim().length > 0 && Array.from(value).length <= maximum;

function copyAction(action) {
  if (action?.kind === 'vote' && exact(action, ['kind', 'choiceId']) &&
      (action.choiceId === null || actionId(action.choiceId, 'option'))) return { kind: 'vote', choiceId: action.choiceId };
  if (action?.kind === 'mark' && exact(action, ['kind', 'itemId', 'checked']) &&
      actionId(action.itemId, 'item') && typeof action.checked === 'boolean') {
    return { kind: 'mark', itemId: action.itemId, checked: action.checked };
  }
  if (action?.kind === 'close' && exact(action, ['kind'])) return { kind: 'close' };
  if (action?.kind === 'add' && exact(action, ['kind', 'text']) && validText(action.text)) return { kind: 'add', text: action.text };
  if (action?.kind === 'rename' && exact(action, ['kind', 'itemId', 'text']) &&
      actionId(action.itemId, 'item') && validText(action.text)) return { kind: 'rename', itemId: action.itemId, text: action.text };
  if (action?.kind === 'remove' && exact(action, ['kind', 'itemId']) && actionId(action.itemId, 'item')) {
    return { kind: 'remove', itemId: action.itemId };
  }
  throw invalid();
}

function copyCreation(input) {
  if (!validText(input?.title)) throw invalid();
  const { kind, title } = input;
  if (kind === 'poll' && exact(input, ['kind', 'title', 'options', 'showInterim']) && typeof input.showInterim === 'boolean' &&
      Array.isArray(input.options) && input.options.length >= 2 && input.options.length <= 10) {
    const options = Array.from(input.options);
    if (options.every(option => validText(option, 100))) return { kind, title, options, showInterim: input.showInterim };
  }
  if (kind === 'checklist' && exact(input, ['kind', 'title', 'items']) && Array.isArray(input.items) &&
      input.items.length >= 1 && input.items.length <= 100) {
    const items = Array.from(input.items);
    if (items.every(item => validText(item))) return { kind, title, items };
  }
  throw invalid();
}

function createRoot(creation, profileId, closeDeviceRef) {
  const id = createId();
  const common = { id, parents: [], actorProfileId: profileId };
  const definition = { title: creation.title };
  if (creation.kind === 'poll') {
    const options = creation.options.map(createId);
    const labels = creation.options.map((label, index) => ({ optionId: options[index], label }));
    return { event: { ...common, type: 'poll.create', options, closeDeviceRef },
      definition: { ...definition, labels, showInterim: creation.showInterim } };
  }
  return { event: { ...common, type: 'checklist.create', items: creation.items.map(text => ({ itemId: createId(), text })) }, definition };
}

class OutgoingUnavailable extends Error {}

async function readRecord(tx, namespace, key) {
  const record = await tx.getState(namespace, key);
  if (record === null) return null;
  try {
    if (!Buffer.isBuffer(record) || record.length > stateCeiling) throw invalid();
    const value = JSON.parse(record.toString('utf8'));
    if (!value || value.version !== 1 || !record.equals(Buffer.from(JSON.stringify(value), 'utf8'))) throw invalid();
    return value;
  } catch {
    throw invalid();
  } finally {
    if (Buffer.isBuffer(record)) record.fill(0);
  }
}

async function writeRecord(tx, namespace, key, value, insert = false) {
  const record = Buffer.from(JSON.stringify({ version: 1, ...value }), 'utf8');
  try {
    if (record.length > stateCeiling) throw invalid();
    if (insert) await tx.insertState(namespace, key, record);
    else await tx.putState(namespace, key, record);
  } finally {
    record.fill(0);
  }
}

function createDMInteractiveOutbox({ storage, profileId, deviceId, limits, requireCurrent, authorizePeer, resolveObject,
  queueOwnOriginal, now = Date.now, ordinaryPriority }) {
  const { maxPayloadBytes, maxPendingEnvelopes, journal: journalLimits } = limits ?? {};
  if (![profileId, deviceId].every(isId) || typeof storage?.transaction !== 'function' ||
      [requireCurrent, authorizePeer, resolveObject, now].some(fn => typeof fn !== 'function') ||
      (queueOwnOriginal !== undefined && typeof queueOwnOriginal !== 'function') ||
      !positive(maxPayloadBytes) || maxPayloadBytes > 64 * 1024 ||
      !positive(maxPendingEnvelopes) || maxPendingEnvelopes > Math.floor((stateCeiling - 64) / 195)) throw invalid();
  const owner = { senderProfileId: profileId, senderDeviceId: deviceId };
  const ownerKey = `${profileId}.${deviceId}`;
  const pairs = new FriendsPairStore({ storage, localProfileId: profileId });
  const verifiedEvents = new WeakMap();
  const journal = createFriendsInteractiveJournal({ profileId, limits: journalLimits, requireCurrent: () => requireCurrent(),
    verifyEvent: ({ tx, evidence }) => {
      const proof = verifiedEvents.get(evidence);
      return proof?.tx === tx ? proof.content : null;
    } });

  function addressFrom(input) {
    const address = copyDMAddress(input);
    if (!Object.values(address).every(isId) || address.senderProfileId !== profileId ||
        address.senderDeviceId !== deviceId || address.recipientProfileId === profileId) throw invalid();
    return address;
  }

  function clock(additionalCurrent = requireCurrent) {
    let observed = 0;
    return (deadline = Infinity) => {
      const time = now();
      if (!positive(time) || time < observed || time >= deadline || requireCurrent() !== true ||
          (additionalCurrent !== requireCurrent && additionalCurrent() !== true)) throw new OutgoingUnavailable();
      observed = time;
      return time;
    };
  }

  async function readWriterHead(tx, scope, authorization) {
    const head = await readRecord(tx, writers, `${profileId}.${scope.peerId}.${scope.objectId}.${deviceId}.${authorization}`);
    if (head !== null && (!positive(head.sequence) || !isId(head.eventId))) throw invalid();
    return head;
  }

  async function pairRevision(tx, address, time) {
    const pair = (await pairs.readPairFromTransaction(tx, profileId, address.recipientProfileId))?.pair;
    return pair && !pair.blocked && pair.friendSinceMs !== null && pair.changedAtMs <= time ? pair.revision : null;
  }

  async function verifyTarget(tx, address, check) {
    check();
    const authorization = await authorizePeer({ tx, address });
    check();
    if (!isId(authorization?.originAuthorization) || !isId(authorization?.recipientAuthorization)) throw new OutgoingUnavailable();
    return { originAuthorization: authorization.originAuthorization, recipientAuthorization: authorization.recipientAuthorization,
      allowDefinitionV2: authorization.allowDefinitionV2 === true };
  }

  async function findPrepared(tx, address) {
    const marker = await readRecord(tx, envelopes, `${ownerKey}.${queueEntry(address)}`);
    if (!marker) return null;
    if (!isId(marker.packetDigest) || !isId(marker.plaintextDigest) || !positive(marker.expiresAtMs) || !positive(marker.pairRevision) ||
        ![marker.definitionDigest, marker.originAuthorization, marker.recipientAuthorization].every(isId)) throw invalid();
    const packet = await tx.getOutgoing(address);
    if (!Buffer.isBuffer(packet?.ciphertext) || digest(packet.ciphertext) !== marker.packetDigest) throw invalid();
    return { marker, packet };
  }

  async function readQueue(tx) {
    const stored = await readRecord(tx, queue, ownerKey);
    const entries = stored ? stored.entries : [];
    if (!Array.isArray(entries) || entries.length > maxPendingEnvelopes || entries.some((entry, index) => !isQueueEntry(entry) ||
        entry.startsWith(profileId) || (index > 0 && entry <= entries[index - 1]))) throw invalid();
    return entries;
  }

  function entryAddress(entry) {
    return { ...owner, recipientProfileId: entry.slice(0, 64), recipientDeviceId: entry.slice(64, 128), envelopeId: entry.slice(128) };
  }

  async function queueEnvelope(tx, address, time) {
    let entries = await readQueue(tx);
    const entry = queueEntry(address);
    if (entries.includes(entry)) throw invalid();
    if (entries.length === maxPendingEnvelopes) {
      const retained = [];
      for (const item of entries) {
        const prepared = await findPrepared(tx, entryAddress(item));
        if (!prepared) throw invalid();
        if (prepared.marker.expiresAtMs > time && prepared.packet.receiptDigest === null) retained.push(item);
      }
      entries = retained;
      if (entries.length === maxPendingEnvelopes) throw new OutgoingUnavailable();
    }
    await writeRecord(tx, queue, ownerKey, { entries: [...entries, entry].sort() });
  }

  async function recordEvent(tx, scope, body, authorization, definitionDigest, pairRevision, friendSinceMs, episodeId) {
    const object = `${profileId}.${scope.peerId}.${scope.objectId}`;
    const writerKey = `${object}.${deviceId}.${authorization.originAuthorization}`;
    const eventKey = `${object}.${body.event.id}`;
    const eventDigest = digest(JSON.stringify(body));
    const known = await readRecord(tx, authored, eventKey);
    const author = { eventDigest, deviceId, originAuthorization: authorization.originAuthorization, definitionDigest };
    if (known && Object.entries(author).some(([key, value]) => known[key] !== value)) throw new OutgoingUnavailable();
    if (!known) {
      const before = await journal.read(tx, scope);
      if (before?.status === 'history-conflict' || before?.status === 'capacity-incomplete' ||
          before?.status === 'closed' || before?.status === 'closing-pending') throw new OutgoingUnavailable();
      const head = await readWriterHead(tx, scope, authorization.originAuthorization);
      if (body.writerSequence !== (head?.sequence ?? 0) + 1 || body.previousWriterEventId !== (head?.eventId ?? null)) {
        throw new OutgoingUnavailable();
      }
    }
    const proof = {};
    verifiedEvents.set(proof, { tx, content: { scope, event: body.event } });
    let result;
    try {
      result = await journal.append(tx, scope, proof);
    } finally {
      verifiedEvents.delete(proof);
    }
    if (result.status !== (known ? 'replayed' : 'appended') ||
        result.projection.status === 'history-conflict' || result.projection.status === 'capacity-incomplete' ||
        result.projection.pendingIds?.includes(body.event.id)) throw new OutgoingUnavailable();
    if (!known) {
      await writeRecord(tx, authored, eventKey, author, true);
      // Retain the exact locally authored body and writer chain with its
      // protected author record. A later own-device category may read this
      // source, but this record alone grants no transfer authority.
      await writeRecord(tx, originals, eventKey, { scope, body, pairRevision, friendSinceMs, ...author }, true);
      const coverageKey = `${profileId}.${deviceId}.${scope.peerId}`;
      if (await readRecord(tx, originalCoverage, coverageKey) === null) {
        const era = await readRecord(tx, originalEra, profileId);
        const timeline = typeof tx.readConversationTimelineHead === 'function'
          ? await tx.readConversationTimelineHead({ profileId, peerId: scope.peerId }) : null;
        await writeRecord(tx, originalCoverage, coverageKey,
          { status: era?.status === 'new-store' || timeline?.head === 0 ? 'complete' : 'unindexed' }, true);
      }
      const indexHeadKey = `${profileId}.${deviceId}.head`;
      const indexed = await readRecord(tx, originalIndex, indexHeadKey);
      const previousIndex = indexed?.head ?? 0;
      if (!Number.isSafeInteger(previousIndex) || previousIndex < 0 || previousIndex >= Number.MAX_SAFE_INTEGER - 1) throw invalid();
      const nextIndex = previousIndex + 1;
      await writeRecord(tx, originalIndex, `${profileId}.${deviceId}.${String(nextIndex).padStart(16, '0')}`,
        { peerId: scope.peerId, objectId: scope.objectId, eventId: body.event.id,
          category: body.event.type.startsWith('poll.') ? 'poll' : 'checklist' }, true);
      await writeRecord(tx, originalIndex, indexHeadKey, { head: nextIndex });
      if (queueOwnOriginal) await queueOwnOriginal(tx, { scope, body, episodeId, pairRevision, friendSinceMs,
        originAuthorization: authorization.originAuthorization, definitionDigest, eventDigest });
      await writeRecord(tx, writers, writerKey, { sequence: body.writerSequence, eventId: body.event.id });
    }
    return !known;
  }

  async function readLocalAuthoredSource(tx, { peerId, objectId, eventId } = {}) {
    if (![peerId, objectId, eventId].every(isId) || peerId === profileId) throw invalid();
    const check = clock();
    check();
    await tx.readInboxActivityHead({ profileId });
    const pair = (await pairs.readPairFromTransaction(tx, profileId, peerId))?.pair;
    if (!pair || pair.blocked || !positive(pair.friendSinceMs) || pair.changedAtMs > check()) return null;
    const key = `${profileId}.${peerId}.${objectId}.${eventId}`;
    const source = await readRecord(tx, originals, key);
    if (source === null) return null; // Never manufacture provenance for older rows.
    const author = await readRecord(tx, authored, key);
    const expectedScope = source.scope;
    const body = source.body;
    if (!exact(source, ['version', 'scope', 'body', 'pairRevision', 'friendSinceMs', 'eventDigest', 'deviceId',
      'originAuthorization', 'definitionDigest']) ||
        !positive(source.pairRevision) || !positive(source.friendSinceMs) ||
        pair.friendSinceMs !== source.friendSinceMs || pair.revision < source.pairRevision ||
        !exact(expectedScope, ['profileId', 'peerId', 'objectId', 'rootMessageId', 'rootEventId', 'authorProfileId']) ||
        expectedScope.profileId !== profileId || expectedScope.peerId !== peerId || expectedScope.objectId !== objectId ||
        ![profileId, peerId].includes(expectedScope.authorProfileId) || ![expectedScope.rootMessageId, expectedScope.rootEventId,
          source.originAuthorization, source.definitionDigest].every(isId) || source.deviceId !== deviceId ||
        body?.objectId !== objectId || body.rootMessageId !== expectedScope.rootMessageId ||
        body.rootEventId !== expectedScope.rootEventId || body.authorProfileId !== expectedScope.authorProfileId ||
        body.event?.id !== eventId || body.event.actorProfileId !== profileId ||
        (expectedScope.authorProfileId === peerId &&
          (eventId === expectedScope.rootEventId ||
            !['poll.vote', 'checklist.mark'].includes(body.event.type) || body.definition !== undefined)) ||
        digest(JSON.stringify(body)) !== source.eventDigest || !author ||
        Object.entries(author).some(([field, value]) => source[field] !== value)) throw invalid();
    // Peer-root actions require the original incoming row. Legacy local v1
    // sources may have no admitted visible definition, so keep their existing
    // source contract and let the bounded backfill apply its visibility gate.
    if (typeof tx.readConversationInteractiveItem === 'function' &&
        (expectedScope.authorProfileId === peerId || body.definition !== undefined)) {
      const direction = expectedScope.authorProfileId === profileId ? 'outgoing' : 'incoming';
      const root = await tx.readConversationInteractiveItem({ profileId, peerId,
        messageId: expectedScope.rootMessageId, direction, nowMs: check() });
      if (root === null) return null;
      const visible = await readFriendsLocalInteractiveEventsFromTimeline(tx,
        { profileId, peerId, row: { ...root, direction }, limits: journalLimits, requireCurrent,
          allowPeerRoot: direction === 'incoming' });
      if (!visible || visible.scope.objectId !== objectId ||
          !visible.events.some(event => event.id === eventId)) throw invalid();
    }
    check();
    return { scope: expectedScope, body, pairRevision: source.pairRevision, friendSinceMs: source.friendSinceMs,
      deviceId, originAuthorization: source.originAuthorization,
      definitionDigest: source.definitionDigest, eventDigest: source.eventDigest };
  }

  async function listLocalAuthoredSourcesFromTransaction(tx, { peerId, category, limit = 8, after = 0 } = {}) {
    if (!isId(peerId) || peerId === profileId || !['poll', 'checklist'].includes(category) ||
        !Number.isSafeInteger(limit) || limit < 1 || limit > 8 ||
        !Number.isSafeInteger(after) || after < 0 ||
        typeof tx.readOutgoingHistory !== 'function') throw invalid();
    const sources = [];
    const pair = (await pairs.readPairFromTransaction(tx, profileId, peerId))?.pair;
    if (!pair || pair.blocked) throw invalid();
    const coverage = await readRecord(tx, originalCoverage, `${profileId}.${deviceId}.${peerId}`);
    if (coverage !== null && (coverage.status !== 'complete' ||
        !exact(coverage, ['version', 'status']))) throw unindexed();
    if (coverage === null && typeof tx.readConversationTimelineHead === 'function') {
      const era = await readRecord(tx, originalEra, profileId);
      const timeline = await tx.readConversationTimelineHead({ profileId, peerId });
      if (era?.status !== 'new-store' && timeline.head !== 0) throw unindexed();
    }
    const indexed = await readRecord(tx, originalIndex, `${profileId}.${deviceId}.head`);
    const head = indexed?.head ?? 0;
    if (!Number.isSafeInteger(head) || head < 0 || after > head) throw invalid();
    let cursor = after;
    // A page is bounded even if all records belong to another dialogue or
    // category. Newly authored sources append after the saved cursor.
    while (cursor < head && cursor - after < 128 && sources.length < limit) {
      clock()();
      cursor++;
      const entry = await readRecord(tx, originalIndex,
        `${profileId}.${deviceId}.${String(cursor).padStart(16, '0')}`);
      if (!entry || ![entry.peerId, entry.objectId, entry.eventId].every(isId) ||
          !['poll', 'checklist'].includes(entry.category)) throw invalid();
      if (entry.peerId !== peerId || entry.category !== category) continue;
      const source = await readLocalAuthoredSource(tx,
        { peerId, objectId: entry.objectId, eventId: entry.eventId });
      if (source === null) continue; // A local deletion must not be resurrected by the index.
      if (source.body.event.type.startsWith(`${category}.`) !== true) throw invalid();
      const direction = source.scope.authorProfileId === profileId ? 'outgoing' : 'incoming';
      const root = await tx.readConversationInteractiveItem({ profileId, peerId,
        messageId: source.scope.rootMessageId, direction, nowMs: clock()() });
      if (root === null) continue;
      const visible = await readFriendsLocalInteractiveEventsFromTimeline(tx,
        { profileId, peerId, row: { ...root, direction }, limits: journalLimits, requireCurrent,
          allowPeerRoot: direction === 'incoming' });
      if (!visible || visible.scope.objectId !== source.scope.objectId ||
          !visible.events.some(event => event.id === entry.eventId)) throw invalid();
      sources.push({ index: cursor, source });
    }
    return { sources, cursor, hasMore: cursor < head };
  }

  async function stageInTransaction({ tx, address, bodyInput, expiresAtMs, revision, target, check, action = false }) {
    const { allowDefinitionV2, ...authorization } = target;
    const requiresDefinitionV2 = action || Object.hasOwn(bodyInput ?? {}, 'definition');
    if (requiresDefinitionV2 && !allowDefinitionV2) throw new OutgoingUnavailable();
    const bindings = { ...authorization, maxPayloadBytes };
    const plaintext = encodeDMInteractiveEnvelope(address, bodyInput, bindings);
    try {
      const body = decodeDMInteractiveEnvelope(address, plaintext, bindings);
      const scope = { profileId, peerId: address.recipientProfileId, objectId: body.objectId,
        rootMessageId: body.rootMessageId, rootEventId: body.rootEventId, authorProfileId: body.authorProfileId };
      const currentPair = (await pairs.readPairFromTransaction(tx, profileId, scope.peerId))?.pair;
      if (currentPair?.revision !== revision || !positive(currentPair.friendSinceMs) || currentPair.blocked) {
        throw new OutgoingUnavailable();
      }
      await admitFriendsInteractiveDefinition(tx, scope, body, () => journal.read(tx, scope));
      const resolve = query => resolveAdmittedFriendsInteractiveObject(query, resolveObject, journal.read);
      const definitionDigest = await checkDMInteractiveObject({ tx, scope, event: body.event, resolveObject: resolve, check: () => check(expiresAtMs) });
      if (await hasDMInteractiveWriterFork(tx, scope, definitionDigest)) throw new OutgoingUnavailable();
      const marker = { scope, plaintextDigest: digest(plaintext), definitionDigest, expiresAtMs, pairRevision: revision,
        ...authorization, ...(requiresDefinitionV2 && { requiresDefinitionV2 }) };
      const physicalKey = `${ownerKey}.${queueEntry(address)}`;
      const targetKey = `${ownerKey}.${scope.peerId}.${address.recipientDeviceId}.${scope.objectId}.${body.event.id}`;
      const prior = await findPrepared(tx, address);
      const bound = await readRecord(tx, targets, targetKey);
      if (prior || bound || await tx.getOutgoing(address)) {
        if (!prior || bound?.envelopeId !== address.envelopeId || Object.entries(marker).some(([key, value]) =>
          JSON.stringify(prior.marker[key]) !== JSON.stringify(value))) throw new OutgoingUnavailable();
        check(expiresAtMs);
        return { status: 'already-staged' };
      }
      if (typeof tx.encryptMessage !== 'function') throw new OutgoingUnavailable();
      const freshEvent = await recordEvent(tx, scope, body, authorization, definitionDigest, revision,
        currentPair.friendSinceMs, acceptedFriendsEpisode(currentPair, profileId, scope.peerId));
      const sentAtMs = check(expiresAtMs);
      await queueEnvelope(tx, address, sentAtMs);
      const ciphertext = await tx.encryptMessage(address, plaintext, { requireWhisper: true });
      await tx.saveOutgoing(address, ciphertext);
      await writeRecord(tx, envelopes, physicalKey, { ...marker, packetDigest: digest(ciphertext) }, true);
      await writeRecord(tx, targets, targetKey, { envelopeId: address.envelopeId }, true);
      let historyChanged;
      if (body.definition) {
        historyChanged = await tx.saveOutgoingInteractiveHistory(address, { messageId: body.rootMessageId,
          text: body.definition.title, sentAtMs, expiresAtMs });
      } else if (freshEvent) {
        historyChanged = await tx.markInteractiveHistoryChanged?.({ profileId, peerId: scope.peerId, messageId: body.rootMessageId,
          direction: body.authorProfileId === profileId ? 'outgoing' : 'incoming' });
      }
      check(expiresAtMs);
      return { status: 'staged', ...(historyChanged && { historyChanged: true }) };
    } finally {
      plaintext.fill(0);
    }
  }

  async function stage({ address: input, body: inputBody, expiresAtMs }) {
    if (!positive(expiresAtMs)) throw invalid();
    const address = addressFrom(input);
    const check = clock();
    const bodyInput = structuredClone(inputBody);
    try {
      return await withOrdinaryPriority(ordinaryPriority, () => storage.transaction(async tx => {
        check(expiresAtMs);
        await tx.readInboxActivityHead({ profileId });
        const revision = await pairRevision(tx, address, check(expiresAtMs));
        if (revision === null) throw new OutgoingUnavailable();
        const target = await verifyTarget(tx, address, () => check(expiresAtMs));
        return stageInTransaction({ tx, address, bodyInput, expiresAtMs, revision, target, check });
      }));
    } catch (error) {
      if (error instanceof OutgoingUnavailable) return { status: 'unavailable' };
      throw error;
    }
  }

  async function runAuthoring(input, write) {
    const { targetDeviceIds, peerId, expiresAtMs, expectedPairRevision, requireCurrent: current } = input;
    if (!Array.isArray(targetDeviceIds) || targetDeviceIds.length === 0 || targetDeviceIds.length > 10 ||
        !isId(peerId) || !positive(expiresAtMs) || !positive(expectedPairRevision) || typeof current !== 'function') throw invalid();
    const devices = Array.from(targetDeviceIds);
    if (!devices.every(isId) || new Set(devices).size !== devices.length) throw invalid();
    const check = clock(current);
    const requireLive = () => check(expiresAtMs);
    try {
      return await withOrdinaryPriority(ordinaryPriority, () => storage.transaction(async tx => {
        requireLive();
        await tx.readInboxActivityHead({ profileId });
        const revision = await pairRevision(tx, { recipientProfileId: peerId }, requireLive());
        if (revision !== expectedPairRevision) throw new OutgoingUnavailable();
        return write({ tx, peerId, devices, expiresAtMs, revision, check, requireLive });
      }, requireLive));
    } catch (error) {
      if (error instanceof OutgoingUnavailable || error?.code === 'DM_INTERACTIVE_ENVELOPE_INVALID' ||
          error?.code === 'FRIENDS_INTERACTIVE_CAPACITY') return { status: 'unavailable' };
      throw error;
    }
  }

  async function authorizeFanout({ tx, peerId, devices, requireLive }) {
    const recipients = [];
    for (const recipientDeviceId of devices) {
      const address = addressFrom({ ...owner, recipientProfileId: peerId, recipientDeviceId, envelopeId: createId() });
      recipients.push({ address, target: await verifyTarget(tx, address, requireLive) });
    }
    const { originAuthorization } = recipients[0].target;
    if (recipients.some(({ target }) => !target.allowDefinitionV2 || target.originAuthorization !== originAuthorization)) {
      throw new OutgoingUnavailable();
    }
    return { originAuthorization, recipients };
  }

  async function stageFanout({ tx, expiresAtMs, revision, check }, recipients, bodyInput) {
    let historyChanged = false;
    for (const { address, target } of recipients) {
      const staged = await stageInTransaction({ tx, address, bodyInput, expiresAtMs, revision, target, check, action: true });
      if (staged.status !== 'staged') throw new OutgoingUnavailable();
      historyChanged ||= staged.historyChanged === true;
    }
    if (!historyChanged) throw new OutgoingUnavailable();
    return { status: 'staged', historyChanged: true };
  }

  async function stageAction(input) {
    if (!exact(input, ['targetDeviceIds', 'peerId', 'messageId', 'direction', 'action', 'expiresAtMs', 'expectedPairRevision', 'requireCurrent'])) throw invalid();
    const { messageId, direction } = input;
    if (!isId(messageId) || !['incoming', 'outgoing'].includes(direction)) throw invalid();
    const action = copyAction(input.action);
    return runAuthoring(input, async context => {
      const { tx, peerId, requireLive } = context;
      const resolved = await resolveFriendsInteractiveAction(tx, { profileId, peerId, messageId, direction,
        nowMs: requireLive(), action, readJournal: journal.read, check: requireLive });
      if (!resolved) throw new OutgoingUnavailable();
      const { originAuthorization, recipients } = await authorizeFanout(context);
      const { scope, parents, fields } = resolved;
      if (action.kind === 'close' && fields.deviceRef !== interactiveDeviceRef(deviceId, originAuthorization)) throw new OutgoingUnavailable();
      const head = await readWriterHead(tx, scope, originAuthorization);
      const writerSequence = (head?.sequence ?? 0) + 1;
      const previousWriterEventId = head?.eventId ?? null;
      const event = { id: createId(), parents: [...new Set(head ? [...parents, head.eventId] : parents)].sort(),
        actorProfileId: profileId, ...fields, ...(action.kind === 'add' && { itemId: createId() }) };
      const body = { objectId: scope.objectId, rootMessageId: scope.rootMessageId, rootEventId: scope.rootEventId,
        authorProfileId: scope.authorProfileId, writerSequence, previousWriterEventId, event };
      return stageFanout(context, recipients, body);
    });
  }

  async function stageCreate(input) {
    if (!exact(input, ['targetDeviceIds', 'peerId', 'creation', 'operationId', 'expiresAtMs', 'expectedPairRevision', 'requireCurrent']) ||
        typeof input.operationId !== 'string' || !/^[a-f0-9]{32}(?![\s\S])/.test(input.operationId)) throw invalid();
    const { operationId, peerId } = input;
    const creation = copyCreation(input.creation);
    const key = `${profileId}.${operationId}`;
    const binding = { peerId, deviceId, contentDigest: digest(JSON.stringify(creation)) };
    return runAuthoring(input, async context => {
      const { tx, requireLive } = context;
      const prior = await readRecord(tx, creations, key);
      requireLive();
      if (prior !== null) {
        if (Object.entries(binding).some(([field, value]) => prior[field] !== value)) throw new OutgoingUnavailable();
        return { status: 'already-staged' };
      }
      const { originAuthorization, recipients } = await authorizeFanout(context);
      const { event, definition } = createRoot(creation, profileId, interactiveDeviceRef(deviceId, originAuthorization));
      const body = { objectId: createId(), rootMessageId: createId(), rootEventId: event.id, authorProfileId: profileId,
        writerSequence: 1, previousWriterEventId: null, event, definition };
      const staged = await stageFanout(context, recipients, body);
      await writeRecord(tx, creations, key, binding, true);
      requireLive();
      return staged;
    });
  }

  // This uses a supplied transaction so the current protected route can
  // recheck authorization and ciphertext at the actual HTTPS handoff.
  async function readPrepared(tx, input) {
    const address = addressFrom(input);
    const check = clock();
    try {
      check();
      await tx.readInboxActivityHead({ profileId });
      const prepared = await findPrepared(tx, address);
      if (!prepared) return null;
      const { marker, packet } = prepared;
      const expiresAtMs = marker.expiresAtMs;
      const revision = await pairRevision(tx, address, check(expiresAtMs));
      if (revision !== marker.pairRevision || marker.scope?.profileId !== profileId ||
          marker.scope.peerId !== address.recipientProfileId) return null;
      const { allowDefinitionV2, ...authorization } = await verifyTarget(tx, address, () => check(expiresAtMs));
      if (marker.requiresDefinitionV2 && !allowDefinitionV2) return null;
      if (Object.entries(authorization).some(([key, value]) => marker[key] !== value)) return null;
      const resolve = query => resolveAdmittedFriendsInteractiveObject(query, resolveObject, journal.read);
      if (await checkDMInteractiveObject({ tx, scope: marker.scope, resolveObject: resolve, check: () => check(expiresAtMs) }) !== marker.definitionDigest ||
          await hasDMInteractiveWriterFork(tx, marker.scope, marker.definitionDigest)) return null;
      check(expiresAtMs);
      return { ...packet, expiresAtMs };
    } catch (error) {
      if (error instanceof OutgoingUnavailable || error?.code === 'DM_INTERACTIVE_ADMISSION_INVALID') return null;
      throw error;
    }
  }

  async function list({ limit, cursor = null }) {
    if (!positive(limit) || limit > maxPendingEnvelopes || (cursor !== null && !isQueueEntry(cursor))) throw invalid();
    return storage.transaction(async tx => {
      const check = clock();
      check();
      await tx.readInboxActivityHead({ profileId });
      const remaining = (await readQueue(tx)).filter(entry => cursor === null || entry > cursor);
      const page = remaining.slice(0, limit);
      const items = [];
      for (const entry of page) {
        const address = entryAddress(entry);
        const prepared = await findPrepared(tx, address);
        if (!prepared) throw invalid();
        // Discovery carries no send authority. readPrepared verifies the
        // currently authorized device, pair and object before handing off.
        if (prepared.packet.receiptDigest === null && prepared.marker.expiresAtMs > check()) {
          items.push({ address, expiresAtMs: prepared.marker.expiresAtMs });
        }
      }
      check();
      return { items, nextCursor: remaining.length > limit ? page.at(-1) : null };
    });
  }

  async function hasPendingFromTransaction(tx) {
    const check = clock();
    check();
    await tx.readInboxActivityHead({ profileId });
    for (const entry of await readQueue(tx)) {
      const prepared = await findPrepared(tx, entryAddress(entry));
      if (!prepared) throw invalid();
      if (prepared.packet.receiptDigest === null && prepared.marker.expiresAtMs > check()) return true;
    }
    check();
    return false;
  }

  return Object.freeze({ stage, stageAction, stageCreate, readPrepared, readLocalAuthoredSource,
    listLocalAuthoredSourcesFromTransaction,
    list, hasPendingFromTransaction });
}

async function initializeOriginalIndexEra(storage, profileId) {
  if (!isId(profileId) || typeof storage?.transaction !== 'function') throw invalid();
  await storage.transaction(async tx => {
    await tx.readInboxActivityHead({ profileId });
    const existing = await readRecord(tx, originalEra, profileId);
    if (existing?.status === 'new-store') return;
    if (existing !== null) throw invalid();
    await writeRecord(tx, originalEra, profileId, { status: 'new-store' }, true);
  });
}

module.exports = { createDMInteractiveOutbox, initializeOriginalIndexEra };
