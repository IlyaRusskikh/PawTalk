'use strict';

const { createHash } = require('node:crypto');
const { normalizeFriendsCausalEvent } = require('./friends-causal-interactive.cjs');
const { readDMInteractiveRootDefinition } = require('./dm-interactive-envelope.cjs');
const { createFriendsInteractiveJournal } = require('./friends-interactive-journal.cjs');

const definitions = 'friends-interactive-definition';
const locators = 'friends-interactive-history';
const admissions = 'friends-interactive-admission';
const ownAuthorFaults = 'friends-own-interactive-faults';
const maxStateBytes = 1024 * 1024;
const scopeFields = ['profileId', 'peerId', 'objectId', 'rootMessageId', 'rootEventId', 'authorProfileId'];
const isId = value => typeof value === 'string' && /^[0-9a-f]{64}(?![\s\S])/.test(value);
const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
const invalid = () => Object.assign(new Error('Invalid protected Friends interactive definition'), { code: 'DM_INTERACTIVE_ADMISSION_INVALID' });

function sameScope(left, right) {
  return isObject(left) && isObject(right) && Reflect.ownKeys(right).length === scopeFields.length &&
    scopeFields.every(field => Object.hasOwn(right, field) && isId(left[field]) && left[field] === right[field]);
}

function readScope(value) {
  if (!sameScope(value, value) || value.profileId === value.peerId ||
      ![value.profileId, value.peerId].includes(value.authorProfileId)) throw invalid();
  return Object.fromEntries(scopeFields.map(field => [field, value[field]]));
}

function objectKey({ profileId, peerId, objectId }) {
  if (![profileId, peerId, objectId].every(isId) || profileId === peerId) throw invalid();
  return `${profileId}.${peerId}.${objectId}`;
}

function historyKey({ profileId, peerId, messageId, direction }) {
  if (![profileId, peerId, messageId].every(isId) || profileId === peerId ||
      (direction !== 'incoming' && direction !== 'outgoing')) throw invalid();
  return `${profileId}.${peerId}.${direction}.${messageId}`;
}

function recordLocator(scope) {
  return historyKey({ ...scope, messageId: scope.rootMessageId,
    direction: scope.profileId === scope.authorProfileId ? 'outgoing' : 'incoming' });
}

async function readRecord(tx, namespace, key) {
  const bytes = await tx.getState(namespace, key);
  if (bytes === null) return null;
  try {
    if (!Buffer.isBuffer(bytes) || bytes.length > maxStateBytes) throw invalid();
    const parsed = JSON.parse(bytes.toString('utf8'));
    if (!isObject(parsed) || parsed.version !== 1 || JSON.stringify(parsed) !== bytes.toString('utf8')) throw invalid();
    return parsed;
  } catch {
    throw invalid();
  } finally {
    if (Buffer.isBuffer(bytes)) bytes.fill(0);
  }
}

async function insertRecord(tx, namespace, key, record) {
  const bytes = Buffer.from(JSON.stringify(record), 'utf8');
  try {
    if (bytes.length > maxStateBytes) throw invalid();
    await tx.insertState(namespace, key, bytes);
  } finally {
    bytes.fill(0);
  }
}

function makeRecord(inputScope, inputRoot, inputDefinition) {
  const scope = readScope(inputScope);
  const { profileId, peerId, authorProfileId, rootEventId } = scope;
  const root = normalizeFriendsCausalEvent(inputRoot, { rootEventId, authorProfileId,
    peerProfileId: authorProfileId === profileId ? peerId : profileId });
  const definition = readDMInteractiveRootDefinition(root, inputDefinition);
  return { version: 1, scope, root, definition };
}

async function storedDefinition(tx, query) {
  const key = objectKey(query);
  const saved = await readRecord(tx, definitions, key);
  if (!saved) return null;
  const record = makeRecord(saved.scope, saved.root, saved.definition);
  if (objectKey(record.scope) !== key || JSON.stringify(record) !== JSON.stringify(saved)) throw invalid();
  return record;
}

function objectDefinition({ scope, root }) {
  return root.type === 'poll.create' ? { scope, kind: 'poll', options: root.options, closeDeviceRef: root.closeDeviceRef } :
    { scope, kind: 'checklist', items: root.items };
}

function digestDMInteractiveDefinition(definition) {
  const { kind } = definition;
  const body = kind === 'poll' ? { kind, options: definition.options, closeDeviceRef: definition.closeDeviceRef } :
    { kind, items: definition.items };
  return createHash('sha256').update(JSON.stringify(body)).digest('hex');
}

async function resolveAdmittedFriendsInteractiveObject(input, resolveLegacy, readJournal) {
  const { tx, itemId } = input;
  const record = await storedDefinition(tx, input);
  if (record === null) return resolveLegacy(input);
  const definition = objectDefinition(record);
  // Use the admitted journal for live additions. For a missing or retired
  // item the provider can supply independent proof of its original birth.
  if (definition.kind === 'checklist' && itemId !== undefined && !definition.items.some(item => item.itemId === itemId)) {
    const projection = await readJournal(tx, record.scope);
    const item = projection?.status === 'ready' && projection.items.find(item => item.itemId === itemId);
    if (isId(item?.birthEventId)) return { ...definition, itemBirthEventId: item.birthEventId };
    const known = await resolveLegacy(input);
    if (sameScope(record.scope, known?.scope) && known.kind === 'checklist' && isId(known.itemBirthEventId)) {
      return { ...definition, itemBirthEventId: known.itemBirthEventId };
    }
  }
  return definition;
}

// The caller supplies an exact root body already authenticated by Signal or
// authorized for local sealing. This is part of its existing writer, not a
// separate definition-only receipt or visible history insertion.
async function admitFriendsInteractiveDefinition(tx, scope, body, readJournal) {
  if (['objectId', 'rootMessageId', 'rootEventId', 'authorProfileId'].some(field => body[field] !== scope[field])) throw invalid();
  if (body.event.id !== scope.rootEventId) return;
  const previous = await storedDefinition(tx, scope);
  if (!body.definition) {
    if (previous !== null) throw invalid();
    return;
  }
  const record = makeRecord(scope, body.event, body.definition);
  const locatorKey = recordLocator(scope);
  const marker = { version: 1, objectId: scope.objectId, rootEventId: scope.rootEventId };
  const locator = await readRecord(tx, locators, locatorKey);
  if (previous || locator) {
    if (!previous || !locator || JSON.stringify(previous) !== JSON.stringify(record) ||
        JSON.stringify(locator) !== JSON.stringify(marker)) throw invalid();
    return;
  }
  const existing = await readJournal();
  if (existing && existing.status !== 'pending-root') throw invalid();
  await insertRecord(tx, definitions, objectKey(scope), record);
  await insertRecord(tx, locators, locatorKey, marker);
}

async function hasDMInteractiveWriterFork(tx, scope, definitionDigest) {
  const saved = await readRecord(tx, admissions, objectKey(scope));
  if (saved === null) return false;
  if (!sameScope(scope, saved.scope) || saved.definitionDigest !== definitionDigest || ![0, 1].includes(saved.fault)) throw invalid();
  return saved.fault === 1;
}

function actionId(scope, kind, internalId) {
  const identity = JSON.stringify(['friends-interactive-action-v1', ...scopeFields.map(field => scope[field]), kind, internalId]);
  return `${kind}-${createHash('sha256').update(identity).digest('hex')}`;
}

function pollSnapshot(record, projection, viewer) {
  const { status } = projection;
  const options = record.definition.labels.map(({ label, optionId }) => ({ id: actionId(record.scope, 'option', optionId), label }));
  const optionIds = new Map(record.definition.labels.map(({ optionId }, index) => [optionId, options[index].id]));
  const ballot = projection.ballots.find(entry => entry.profileId === viewer);
  let own;
  if (ballot?.status === 'conflict') own = { status: 'conflict' };
  if (ballot?.status === 'value') {
    const choiceId = optionIds.get(ballot.value);
    if (ballot.value !== null && choiceId === undefined) throw invalid();
    own = choiceId === undefined ? { status: 'withdrawn' } : { status: 'choice', choiceId };
  }
  const snapshot = { kind: 'poll', status, options, ...(own && { own }),
    ...(status === 'open' && projection.pendingIds.length > 0 && { partial: true }) };
  if (status === 'closed' || record.definition.showInterim) {
    const { votingProfiles, conflictingProfiles, options: tally } = projection.tally;
    if (tally.length !== options.length || tally.some(({ choiceId }) => !optionIds.has(choiceId))) throw invalid();
    snapshot.tally = { votingProfiles, conflictingProfiles,
      options: tally.map(({ choiceId, votes }) => ({ choiceId: optionIds.get(choiceId), votes })) };
  }
  return snapshot;
}

async function readVisibleDefinition(tx, { profileId, peerId, row, check }) {
  if (!row || typeof row.text !== 'string' || row.attachment) return null;
  const { messageId, direction = 'incoming' } = row;
  const key = historyKey({ profileId, peerId, messageId, direction });
  check();
  await tx.readInboxActivityHead({ profileId });
  const marker = await readRecord(tx, locators, key);
  check();
  if (!marker) return null;
  const record = await storedDefinition(tx, { profileId, peerId, objectId: marker.objectId });
  if (!record || recordLocator(record.scope) !== key || record.scope.rootEventId !== marker.rootEventId) throw invalid();
  return record.definition.title === row.text ? record : null;
}

async function readFriendsLocalInteractiveEventsFromTimeline(tx, { profileId, peerId, row, limits, requireCurrent,
  allowPeerRoot = false }) {
  if (typeof requireCurrent !== 'function') throw invalid();
  const check = () => { if (requireCurrent() !== true) throw invalid(); };
  const record = await readVisibleDefinition(tx, { profileId, peerId, row, check });
  if (!record || (record.scope.authorProfileId !== profileId &&
      !(allowPeerRoot && row.direction === 'incoming' && record.scope.authorProfileId === peerId))) return null;
  const category = record.root.type === 'poll.create' ? 'poll'
    : record.root.type === 'checklist.create' ? 'checklist' : null;
  if (!category) throw invalid();
  const journal = createFriendsInteractiveJournal({ profileId, limits, requireCurrent,
    verifyEvent() { throw invalid(); } });
  const events = await journal.readAuthenticatedEvents(tx, record.scope);
  check();
  return events ? { scope: record.scope, category, events } : null;
}

// Input row is the already-authorized directional timeline row in this same
// transaction. A deleted row is never materialized from a surviving journal.
async function readFriendsInteractiveHistorySnapshot(tx, { profileId, peerId, row, limits, requireCurrent, localDeviceId }) {
  if (typeof requireCurrent !== 'function') throw invalid();
  const check = () => { if (requireCurrent() !== true) throw invalid(); };
  const record = await readVisibleDefinition(tx, { profileId, peerId, row, check });
  if (record === null) return null;
  const definition = objectDefinition(record);
  const { kind } = definition;
  const journal = createFriendsInteractiveJournal({ profileId, limits, requireCurrent: () => requireCurrent(),
    verifyEvent() { throw invalid(); } });
  const ownFault = await readRecord(tx, ownAuthorFaults, objectKey(record.scope));
  if (ownFault && (JSON.stringify(ownFault) !== JSON.stringify({ version: 1, fault: true }))) throw invalid();
  const fork = ownFault !== null || await hasDMInteractiveWriterFork(tx, record.scope, digestDMInteractiveDefinition(definition));
  const projection = await journal.read(tx, record.scope, { checklistDisplayOrder: true });
  check();
  if (fork || projection?.status === 'history-conflict') return { kind, status: 'history-conflict' };
  if (projection === null || projection.status === 'pending-root') return { kind, status: 'pending' };
  if (projection.status === 'capacity-incomplete') return { kind, status: projection.status };
  if (kind !== projection.kind) throw invalid();
  const locallyAuthored = record.scope.authorProfileId === profileId;
  const complete = projection.pendingIds.length === 0;
  if (kind === 'poll') {
    if (projection.status === 'closing-pending') return { kind, status: projection.status };
    const canClose = locallyAuthored && complete && projection.status === 'open' && isId(localDeviceId) &&
      record.root.closeDeviceRef.split(':', 1)[0] === localDeviceId;
    return { ...pollSnapshot(record, projection, profileId), ...(canClose && { canClose: true }) };
  }
  if (projection.status !== 'ready') throw invalid();
  const items = projection.items.map(({ itemId, label, mark }) => ({ id: actionId(record.scope, 'item', itemId),
    label: label.status === 'value' ? { status: 'value', text: label.value } : { status: 'conflict', texts: label.values },
    mark: mark.status === 'conflict' ? 'conflict' : mark.value === true ? 'checked' : 'unchecked' }));
  return { kind, status: 'ready', items, ...(!complete && { partial: true }), ...(locallyAuthored && complete && { canEdit: true }) };
}

async function resolveFriendsInteractiveAction(tx, { profileId, peerId, messageId, direction, nowMs, action, readJournal, check }) {
  check();
  const row = await tx.readConversationInteractiveItem?.({ profileId, peerId, messageId, direction, nowMs });
  check();
  if (row?.messageId !== messageId || (row.direction ?? 'incoming') !== direction) return null;
  const record = await readVisibleDefinition(tx, { profileId, peerId, row, check });
  if (record === null) return null;
  const { scope } = record;
  const projection = await readJournal(tx, scope);
  check();
  if (projection?.pendingIds?.length) return null;
  if (action.kind === 'vote' && projection?.kind === 'poll' && projection.status === 'open') {
    const choiceId = action.choiceId === null ? null : record.root.options.find(id => actionId(scope, 'option', id) === action.choiceId);
    if (choiceId === undefined) return null;
    const ballot = projection.ballots.find(entry => entry.profileId === profileId);
    return { scope, parents: [scope.rootEventId, ...ballot.heads], fields: { type: 'poll.vote', choiceId } };
  }
  const locallyAuthored = scope.authorProfileId === profileId;
  if (action.kind === 'close' && locallyAuthored && projection?.kind === 'poll' && projection.status === 'open') {
    return { scope, parents: [scope.rootEventId, ...projection.ballots.flatMap(ballot => ballot.heads)],
      fields: { type: 'poll.close', deviceRef: record.root.closeDeviceRef } };
  }
  if (projection?.kind !== 'checklist' || projection.status !== 'ready' || (!locallyAuthored && action.kind !== 'mark')) return null;
  if (action.kind === 'add' && projection.items.length < 100) {
    return { scope, parents: [scope.rootEventId], fields: { type: 'checklist.add', text: action.text } };
  }
  const item = projection.items.find(entry => actionId(scope, 'item', entry.itemId) === action.itemId);
  if (!item) return null;
  const { itemId, birthEventId, label, mark } = item;
  if (action.kind === 'mark') return { scope, parents: [birthEventId, ...mark.heads], fields: { type: 'checklist.mark', itemId, checked: action.checked } };
  if (action.kind === 'rename') return { scope, parents: [birthEventId, ...label.heads], fields: { type: 'checklist.rename', itemId, text: action.text } };
  if (action.kind === 'remove') return { scope, parents: [birthEventId, ...label.heads, ...mark.heads], fields: { type: 'checklist.remove', itemId } };
  return null;
}

module.exports = { admitFriendsInteractiveDefinition, resolveAdmittedFriendsInteractiveObject, digestDMInteractiveDefinition,
  hasDMInteractiveWriterFork, readFriendsInteractiveHistorySnapshot, resolveFriendsInteractiveAction,
  readFriendsLocalInteractiveEventsFromTimeline };
