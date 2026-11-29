'use strict';

const pollTypes = new Set(['poll.create', 'poll.vote', 'poll.close']);
const checklistTypes = new Set(['checklist.create', 'checklist.add', 'checklist.rename', 'checklist.remove', 'checklist.mark']);

function invalid() {
  return new TypeError('Invalid normalized Friends interactive event');
}

function identifier(value) {
  if (typeof value !== 'string' || value.length === 0) throw invalid();
  return value;
}

function label(value) {
  if (typeof value !== 'string') throw invalid();
  return value;
}

function uniqueIds(values) {
  if (!Array.isArray(values)) throw invalid();
  const ids = Array.from(values, identifier);
  if (new Set(ids).size !== ids.length) throw invalid();
  return ids;
}

function normalizeFriendsCausalEvent(event, { rootEventId, authorProfileId, peerProfileId }) {
  const { id, parents, actorProfileId, type } = event ?? {};
  if ((!pollTypes.has(type) && !checklistTypes.has(type)) ||
      (actorProfileId !== authorProfileId && actorProfileId !== peerProfileId)) throw invalid();
  const links = uniqueIds(parents).sort();
  const root = type === 'poll.create' || type === 'checklist.create';
  if (root !== (id === rootEventId) || root !== (links.length === 0)) throw invalid();
  if (type !== 'poll.vote' && type !== 'checklist.mark' && actorProfileId !== authorProfileId) throw invalid();
  const common = { id: identifier(id), parents: links, actorProfileId, type };
  switch (type) {
    case 'poll.create': {
      const options = uniqueIds(event.options);
      if (options.length < 2 || options.length > 10) throw invalid();
      return { ...common, options, closeDeviceRef: identifier(event.closeDeviceRef) };
    }
    case 'poll.vote':
      return { ...common, choiceId: event.choiceId === null ? null : identifier(event.choiceId) };
    case 'poll.close':
      return { ...common, deviceRef: identifier(event.deviceRef) };
    case 'checklist.create': {
      if (!Array.isArray(event.items)) throw invalid();
      const items = Array.from(event.items, item => ({ itemId: identifier(item?.itemId), text: label(item?.text) }));
      uniqueIds(items.map(item => item.itemId));
      return { ...common, items };
    }
    case 'checklist.add':
    case 'checklist.rename':
      return { ...common, itemId: identifier(event.itemId), text: label(event.text) };
    case 'checklist.remove':
      return { ...common, itemId: identifier(event.itemId) };
    case 'checklist.mark':
      if (typeof event.checked !== 'boolean') throw invalid();
      return { ...common, itemId: identifier(event.itemId), checked: event.checked };
    default:
      throw invalid();
  }
}

function buildGraph(events) {
  const missing = new Set();
  const incoming = new Map();
  const children = new Map();
  const order = [];
  const ready = new Set();
  for (const { id, parents } of events.values()) {
    let count = 0;
    for (const parent of parents) {
      if (!events.has(parent)) {
        missing.add(parent);
        continue;
      }
      const successors = children.get(parent) ?? [];
      successors.push(id);
      children.set(parent, successors);
      count++;
    }
    incoming.set(id, count);
    if (count === 0) order.push(id);
  }
  // Missing parents do not participate in local cycle detection. Readiness
  // still requires all parents, so a gap never gives an event a new root.
  for (let index = 0; index < order.length; index++) {
    const id = order[index];
    if (events.get(id).parents.every(parent => ready.has(parent))) ready.add(id);
    for (const child of children.get(id) ?? []) {
      const remaining = incoming.get(child) - 1;
      incoming.set(child, remaining);
      if (remaining === 0) order.push(child);
    }
  }
  const pendingIds = [...events.keys()].filter(id => !ready.has(id)).sort();
  return { ready, pendingIds, missingIds: [...missing].sort(), cycle: order.length !== events.size };
}

function ancestors(parents, events) {
  const visited = new Set();
  const stack = [...parents];
  while (stack.length > 0) {
    const id = stack.pop();
    if (visited.has(id)) continue;
    visited.add(id);
    for (const parent of events.get(id).parents) stack.push(parent);
  }
  return visited;
}

function compare(left, right) {
  if (left === right) return 0;
  if (left === null || (right !== null && left < right)) return -1;
  return 1;
}

function register(writes, events) {
  if (writes.length === 0) return { status: 'none', heads: [] };
  const dominated = writes.length === 1 ? new Set() : ancestors(writes.flatMap(write => write.parents), events);
  const heads = writes.filter(write => !dominated.has(write.id)).sort((left, right) => compare(left.id, right.id));
  const values = [...new Set(heads.map(head => head.value))].sort(compare);
  const headIds = heads.map(head => head.id);
  return values.length === 1 ? { status: 'value', value: values[0], heads: headIds } :
    { status: 'conflict', values, heads: headIds };
}

function pollProjection(root, ready, events, actorIds) {
  const optionIds = new Set(root.options);
  const closes = [];
  for (const event of events.values()) {
    if (!pollTypes.has(event.type)) throw invalid();
    if (event.type === 'poll.vote' && event.choiceId !== null && !optionIds.has(event.choiceId)) throw invalid();
    if (event.type === 'poll.close') {
      if (event.deviceRef !== root.closeDeviceRef) throw invalid();
      closes.push(event);
    }
  }
  if (closes.length > 1) return { status: 'history-conflict', reason: 'multiple-closes' };
  const close = closes[0];
  if (close && !ready.has(close.id)) return { kind: 'poll', status: 'closing-pending', closeEventId: close.id };

  // The normalized close's parents name the complete cut. Additional known
  // events outside it cannot change the result, including later withdrawals.
  const selected = close ? ancestors(close.parents, events) : ready;
  const writes = new Map(actorIds.map(profileId => [profileId, []]));
  for (const id of selected) {
    const event = events.get(id);
    if (event.type === 'poll.vote') writes.get(event.actorProfileId).push({ id, parents: event.parents, value: event.choiceId });
  }
  const ballots = actorIds.map(profileId => ({ profileId, ...register(writes.get(profileId), events) }));
  const counts = new Map(root.options.map(choiceId => [choiceId, 0]));
  let conflictingProfiles = 0;
  let votingProfiles = 0;
  for (const ballot of ballots) {
    if (ballot.status === 'conflict') conflictingProfiles++;
    if (ballot.status !== 'value' || ballot.value === null) continue;
    counts.set(ballot.value, counts.get(ballot.value) + 1);
    votingProfiles++;
  }
  return { kind: 'poll', status: close ? 'closed' : 'open', ...(close && { closeEventId: close.id }), ballots,
    tally: { options: [...counts].map(([choiceId, votes]) => ({ choiceId, votes })), votingProfiles, conflictingProfiles } };
}

function append(map, key, item) {
  const entries = map.get(key) ?? [];
  entries.push(item);
  map.set(key, entries);
}

function checklistProjection(root, ready, events) {
  if ([...events.values()].some(event => !checklistTypes.has(event.type))) throw invalid();
  const births = new Map(root.items.map(({ itemId, text }) => [itemId, [{ id: root.id, parents: [], value: text }]]));
  const labels = new Map();
  const marks = new Map();
  const tombstones = new Set();
  for (const id of ready) {
    const event = events.get(id);
    if (event.type === 'checklist.add') append(births, event.itemId, { id, parents: event.parents, value: event.text });
  }
  for (const id of ready) {
    const event = events.get(id);
    if (event.type === 'checklist.create' || event.type === 'checklist.add') continue;
    const born = births.get(event.itemId);
    if (!born) throw invalid();
    if (!born.some(birth => birth.id === root.id || event.parents.includes(birth.id))) {
      const observed = ancestors(event.parents, events);
      if (!born.some(birth => observed.has(birth.id))) throw invalid();
    }
    if (event.type === 'checklist.remove') tombstones.add(event.itemId);
    if (event.type === 'checklist.rename') append(labels, event.itemId, { id, parents: event.parents, value: event.text });
    if (event.type === 'checklist.mark') append(marks, event.itemId, { id, parents: event.parents, value: event.checked });
  }
  const items = [];
  // Canonical projection order by ID carries no UI placement semantics.
  for (const itemId of [...births.keys()].sort()) {
    if (tombstones.has(itemId)) continue;
    const born = births.get(itemId);
    if (born.length !== 1) return { status: 'history-conflict', reason: 'duplicate-birth' };
    items.push({ itemId, birthEventId: born[0].id, label: register([...born, ...(labels.get(itemId) ?? [])], events),
      mark: register(marks.get(itemId) ?? [], events) });
  }
  return { kind: 'checklist', status: 'ready', items, tombstones: [...tombstones].sort() };
}

function orderFriendsChecklistItems(rootId, events, items) {
  const byId = new Map([...events].sort((left, right) => compare(left.id, right.id)).map(event => [event.id, event]));
  const additions = [...buildGraph(byId).ready].map(id => byId.get(id)).filter(event => event.type === 'checklist.add');
  const visible = new Map(items.map(item => [item.itemId, item]));
  return [...byId.get(rootId).items, ...additions].map(({ itemId }) => visible.get(itemId)).filter(Boolean);
}

// One already-authenticated object's normalized immutable journal. The caller
// handles object/device binding, writer-chain admission, restore, and display
// permissions. This is an in-memory projection; IDs are not a wire format.
function projectFriendsCausalObject({ rootEventId, authorProfileId, peerProfileId }, input) {
  for (const id of [rootEventId, authorProfileId, peerProfileId]) identifier(id);
  if (authorProfileId === peerProfileId || !Array.isArray(input)) throw invalid();
  const events = new Map();
  for (const raw of input) {
    const event = normalizeFriendsCausalEvent(raw, { rootEventId, authorProfileId, peerProfileId });
    const previous = events.get(event.id);
    if (previous && JSON.stringify(previous) !== JSON.stringify(event)) return { status: 'history-conflict', reason: 'event-id' };
    events.set(event.id, event);
  }
  const { cycle, pendingIds, missingIds, ready } = buildGraph(events);
  const coverage = { pendingIds, missingIds };
  if (cycle) return { status: 'history-conflict', reason: 'cycle', ...coverage };
  const root = events.get(rootEventId);
  if (!root) return { status: 'pending-root', ...coverage };
  const projection = root.type === 'poll.create' ? pollProjection(root, ready, events, [authorProfileId, peerProfileId]) :
    checklistProjection(root, ready, events);
  return { ...projection, ...coverage };
}

module.exports = { projectFriendsCausalObject, normalizeFriendsCausalEvent, orderFriendsChecklistItems };
