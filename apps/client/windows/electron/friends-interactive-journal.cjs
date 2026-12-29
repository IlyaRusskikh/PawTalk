'use strict';

const { normalizeFriendsCausalEvent, projectFriendsCausalObject, orderFriendsChecklistItems } = require('./friends-causal-interactive.cjs');

const namespace = 'friends-interactive-journal';
const version = 1;
// DMTransactionalState's technical maximum for a generic state value.
const storageValueCeiling = 1024 * 1024;
const idPattern = /^[0-9a-f]{64}(?![\s\S])/;
const scopeFields = ['profileId', 'peerId', 'objectId', 'rootMessageId', 'rootEventId', 'authorProfileId'];

function error(code, message) {
  return Object.assign(new Error(message), { code });
}

const unauthorized = () => error('FRIENDS_INTERACTIVE_UNAUTHORIZED', 'Friends interactive operation is not authorized');
const invalidRecord = () => error('FRIENDS_INTERACTIVE_JOURNAL_INVALID', 'Invalid protected Friends interactive journal');
const capacity = () => error('FRIENDS_INTERACTIVE_CAPACITY', 'Friends interactive journal limit exceeded');

function exactFields(record, fields) {
  return record !== null && typeof record === 'object' && !Array.isArray(record) &&
    Reflect.ownKeys(record).length === fields.length && fields.every(field => Object.hasOwn(record, field));
}

function boundScope(input, localProfileId) {
  if (!exactFields(input, scopeFields)) throw unauthorized();
  const scope = Object.fromEntries(scopeFields.map(field => [field, input[field]]));
  if (Object.values(scope).some(id => typeof id !== 'string' || !idPattern.test(id)) ||
      scope.profileId !== localProfileId || scope.peerId === scope.profileId ||
      (scope.authorProfileId !== scope.profileId && scope.authorProfileId !== scope.peerId)) throw unauthorized();
  return Object.freeze(scope);
}

function projectionScope(scope) {
  const { profileId, peerId, rootEventId, authorProfileId } = scope;
  return { rootEventId, authorProfileId, peerProfileId: profileId === authorProfileId ? peerId : profileId };
}

function recordKey(scope) {
  return [scope.profileId, scope.peerId, scope.objectId].join('.');
}

function makeRecord(scope, events, capacityIncomplete = false) {
  return { version, scope, events, projection: projectFriendsCausalObject(projectionScope(scope), events), capacityIncomplete };
}

function encode(record) {
  return Buffer.from(JSON.stringify(record), 'utf8');
}

function exposedProjection(record) {
  return record.capacityIncomplete ? { status: 'capacity-incomplete' } : record.projection;
}

// Check a cheap lower bound before allocating a JSON string. Exact escaped
// byte length is checked below. Normalized values have a fixed shallow shape.
function requireTextBudget(normalized, budget) {
  function count(value) {
    if (typeof value === 'string') {
      budget -= value.length;
      if (budget < 0) throw capacity();
    } else if (value !== null && typeof value === 'object') {
      for (const child of Object.values(value)) count(child);
    }
  }
  count(normalized);
}

function canonicalEvent(input, scope, maxEventBytes) {
  if (!input || typeof input !== 'object' || !Array.isArray(input.parents)) throw invalidRecord();
  for (const value of [input.parents, input.options, input.items]) {
    if (Array.isArray(value) && value.length > maxEventBytes) throw capacity();
  }
  const normalized = normalizeFriendsCausalEvent(input, projectionScope(scope));
  if (!exactFields(input, Object.keys(normalized)) || (normalized.items && input.items.some(item => !exactFields(item, ['itemId', 'text'])))) {
    throw invalidRecord();
  }
  requireTextBudget(normalized, maxEventBytes);
  const serialized = JSON.stringify(normalized);
  if (Buffer.byteLength(serialized, 'utf8') > maxEventBytes) throw capacity();
  return { normalized, serialized };
}

function validateFriendsInteractiveJournalLimits(limits) {
  const fields = ['maxEventBytes', 'maxEvents', 'maxJournalBytes'];
  if (!exactFields(limits, fields) || fields.some(field => !Number.isSafeInteger(limits[field]) || limits[field] <= 0) ||
      limits.maxJournalBytes > storageValueCeiling || limits.maxEventBytes > limits.maxJournalBytes) {
    throw new TypeError('Explicit Friends interactive journal limits required');
  }
  return { ...limits };
}

function compare(left, right) {
  return left < right ? -1 : Number(left > right);
}

function byJournalOrder(left, right) {
  return compare(left.normalized.id, right.normalized.id) || compare(left.serialized, right.serialized);
}

// verifyEvent runs inside the protected transaction and returns null or the
// independently authenticated {scope, event}. Admission of writers, incarnation
// and object/revision authority precedes this API, including for queued events
// that are missing causal parents. Evidence itself is never journaled.
function createFriendsInteractiveJournal({ profileId, limits: rawLimits, requireCurrent, verifyEvent }) {
  if (typeof profileId !== 'string' || !idPattern.test(profileId) || typeof requireCurrent !== 'function' ||
      typeof verifyEvent !== 'function') throw new TypeError('Friends interactive journal authority is required');
  const limits = validateFriendsInteractiveJournalLimits(rawLimits);

  function check(scope) {
    if (requireCurrent(scope) !== true) throw unauthorized();
  }

  async function requireOwner(tx, scope) {
    check(scope);
    // Generic state operations do not bind an owner. Reuse the native
    // transaction's scoped owner check; the activity value is irrelevant.
    await tx.readInboxActivityHead({ profileId });
    check(scope);
  }

  async function load(tx, scope) {
    const bytes = await tx.getState(namespace, recordKey(scope));
    check(scope);
    if (bytes === null) return null;
    try {
      if (!Buffer.isBuffer(bytes) || bytes.length > limits.maxJournalBytes) throw invalidRecord();
      const record = JSON.parse(bytes.toString('utf8'));
      const storedScope = boundScope(record.scope, profileId);
      if (scopeFields.some(field => scope[field] !== storedScope[field]) || !Array.isArray(record.events) ||
          record.events.length > limits.maxEvents || typeof record.capacityIncomplete !== 'boolean') throw invalidRecord();
      const entries = record.events.map(event => canonicalEvent(event, scope, limits.maxEventBytes));
      if (entries.some((entry, index) => index > 0 && byJournalOrder(entries[index - 1], entry) >= 0)) throw invalidRecord();
      const current = makeRecord(scope, entries.map(entry => entry.normalized), record.capacityIncomplete);
      if (!bytes.equals(encode(current))) throw invalidRecord();
      return current;
    } catch {
      throw invalidRecord();
    } finally {
      if (Buffer.isBuffer(bytes)) bytes.fill(0);
    }
  }

  async function save(tx, scope, bytes) {
    try {
      check(scope);
      await tx.putState(namespace, recordKey(scope), bytes);
      check(scope);
    } finally {
      bytes.fill(0);
    }
  }

  async function read(tx, requestedScope, { checklistDisplayOrder = false } = {}) {
    const scope = boundScope(requestedScope, profileId);
    await requireOwner(tx, scope);
    const current = await load(tx, scope);
    if (current === null) return null;
    const projection = exposedProjection(current);
    if (!checklistDisplayOrder || projection.kind !== 'checklist' || projection.status !== 'ready') return projection;
    // The persisted projection remains canonical for existing journals.
    return { ...projection, items: orderFriendsChecklistItems(scope.rootEventId, current.events, projection.items) };
  }

  async function readAuthenticatedEvents(tx, requestedScope) {
    const scope = boundScope(requestedScope, profileId);
    await requireOwner(tx, scope);
    const current = await load(tx, scope);
    if (current?.capacityIncomplete) throw capacity();
    return current?.events ?? null;
  }

  async function append(tx, requestedScope, evidence) {
    const scope = boundScope(requestedScope, profileId);
    await requireOwner(tx, scope);
    const verified = await verifyEvent({ tx, evidence, scope });
    check(scope);
    if (!exactFields(verified, ['scope', 'event'])) throw unauthorized();
    const authenticated = boundScope(verified.scope, profileId);
    if (scopeFields.some(field => authenticated[field] !== scope[field])) throw unauthorized();
    const candidate = canonicalEvent(verified.event, scope, limits.maxEventBytes);
    const previous = await load(tx, scope) ?? makeRecord(scope, []);
    const entries = previous.events.map(event => ({ normalized: event, serialized: JSON.stringify(event) }));
    if (entries.some(entry => entry.serialized === candidate.serialized)) {
      return { status: 'replayed', projection: exposedProjection(previous) };
    }
    if (previous.capacityIncomplete) return { status: 'capacity', projection: exposedProjection(previous) };

    // Validate before marking overflow so an invalid operation cannot make a
    // complete local projection appear incomplete.
    const events = [...entries, candidate].sort(byJournalOrder).map(entry => entry.normalized);
    const next = makeRecord(scope, events);
    const bytes = encode(next);
    if (events.length > limits.maxEvents || bytes.length > limits.maxJournalBytes) {
      bytes.fill(0);
      const incomplete = { ...previous, capacityIncomplete: true };
      const marker = encode(incomplete);
      if (marker.length > limits.maxJournalBytes) {
        marker.fill(0);
        throw capacity();
      }
      await save(tx, scope, marker);
      return { status: 'capacity', projection: exposedProjection(incomplete) };
    }
    await save(tx, scope, bytes);
    return { status: 'appended', projection: exposedProjection(next) };
  }

  return Object.freeze({ append, read, readAuthenticatedEvents });
}

module.exports = { createFriendsInteractiveJournal, validateFriendsInteractiveJournalLimits };
