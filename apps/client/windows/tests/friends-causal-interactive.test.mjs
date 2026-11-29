import assert from 'node:assert/strict';
import test from 'node:test';
import model from '../electron/friends-causal-interactive.cjs';

const { projectFriendsCausalObject, orderFriendsChecklistItems } = model;
const scope = { rootEventId: 'root', authorProfileId: 'a', peerProfileId: 'b' };
const poll = { id: 'root', parents: [], actorProfileId: 'a', type: 'poll.create', options: ['x', 'y', 'z'], closeDeviceRef: 'designated-a1' };
const checklist = { id: 'root', parents: [], actorProfileId: 'a', type: 'checklist.create', items: [{ itemId: 'item', text: 'Buy milk' }] };

const vote = (id, choiceId, parents = ['root'], actorProfileId = 'b') => ({ id, parents, type: 'poll.vote', actorProfileId, choiceId });
const close = (id, parents, deviceRef = poll.closeDeviceRef) => ({ id, parents, type: 'poll.close', actorProfileId: 'a', deviceRef });
const edit = (id, type, itemId, data = {}, parents = ['root']) => ({ id, parents, type: `checklist.${type}`, actorProfileId: 'a', itemId, ...data });
const mark = (id, itemId, checked, parents = ['root'], actorProfileId = 'b') => ({
  id, parents, type: 'checklist.mark', actorProfileId, itemId, checked,
});
const project = (...events) => projectFriendsCausalObject(scope, events);
const ballot = (result, profileId = 'b') => result.ballots.find(value => value.profileId === profileId);

function* permutations(events) {
  if (events.length === 0) {
    yield [];
    return;
  }
  for (const choice of events) {
    for (const remaining of permutations(events.filter(event => event !== choice))) yield [choice, ...remaining];
  }
}

function converges(events) {
  const expected = project(...events);
  for (const order of permutations(events)) {
    assert.deepEqual(project(...order), expected);
    const prefix = [];
    for (const event of order) {
      prefix.push(event);
      assert.deepEqual(project(...prefix, { ...event, parents: [...event.parents].reverse() }), project(...prefix));
    }
  }
  return expected;
}

test('checklist display keeps the authored order and places causal additions after their predecessors', () => {
  const root = { ...checklist, items: [{ itemId: 'last-by-id', text: 'First' }, { itemId: 'first-by-id', text: 'Second' }] };
  const firstAdd = edit('z-event', 'add', 'third', { text: 'Third' });
  const secondAdd = edit('a-event', 'add', 'fourth', { text: 'Fourth' }, [firstAdd.id]);
  const arrivals = [secondAdd, root, firstAdd];
  const { items } = project(...arrivals);
  assert.deepEqual(items.map(item => item.itemId), ['first-by-id', 'fourth', 'last-by-id', 'third']);
  for (const sequence of permutations(arrivals)) {
    assert.deepEqual(orderFriendsChecklistItems(root.id, sequence, items).map(item => item.itemId),
      ['last-by-id', 'first-by-id', 'third', 'fourth']);
  }
});

test('concurrent equal choices count once and keep separate causal heads', () => {
  assert.throws(() => project({ ...poll, options: ['x'] }), TypeError);
  assert.throws(() => project({ ...poll, options: Array.from({ length: 11 }, (_, index) => String(index)) }), TypeError);
  const result = converges([poll, vote('first', 'x'), vote('second', 'x'), vote('author', 'y', ['root'], 'a')]);
  assert.deepEqual(ballot(result), { profileId: 'b', status: 'value', value: 'x', heads: ['first', 'second'] });
  assert.deepEqual(result.tally, {
    options: [{ choiceId: 'x', votes: 1 }, { choiceId: 'y', votes: 1 }, { choiceId: 'z', votes: 0 }],
    votingProfiles: 2, conflictingProfiles: 0,
  });
});

test('withdrawal dominates its ancestors and conflicts with an unseen concurrent choice', () => {
  const x = vote('x', 'x');
  const y = vote('y', 'y');
  const withdraw = vote('withdraw', null, ['x']);
  assert.deepEqual(ballot(project(poll, x, withdraw, x)), { profileId: 'b', status: 'value', value: null, heads: ['withdraw'] });
  const conflict = converges([poll, x, y, withdraw]);
  assert.deepEqual(ballot(conflict), { profileId: 'b', status: 'conflict', values: [null, 'y'], heads: ['withdraw', 'y'] });
  assert.equal(conflict.tally.votingProfiles, 0);
  assert.equal(conflict.tally.conflictingProfiles, 1);

  const resolution = vote('resolve', 'y', ['withdraw', 'y']);
  assert.equal(ballot(converges([poll, x, withdraw, y, resolution])).value, 'y');
  const late = vote('late', 'z');
  assert.deepEqual(ballot(converges([poll, x, withdraw, y, resolution, late])), {
    profileId: 'b', status: 'conflict', values: ['y', 'z'], heads: ['late', 'resolve'],
  });
});

test('a close waits for its dependency cut and freezes it across later delivery', () => {
  const selected = vote('in-cut', 'x');
  const anchor = vote('author-anchor', 'y', [selected.id], 'a');
  const closeEvent = close('close', [anchor.id]);
  const withdraw = vote('late-withdrawal', null, [selected.id]);
  const afterClose = vote('known-closed', 'z', [closeEvent.id]);
  const pending = project(poll, anchor, closeEvent);
  assert.deepEqual(pending, { kind: 'poll', status: 'closing-pending', closeEventId: 'close',
    pendingIds: ['author-anchor', 'close'], missingIds: ['in-cut'] });
  const result = converges([poll, selected, anchor, closeEvent, withdraw, afterClose]);
  assert.equal(result.status, 'closed');
  assert.equal(result.closeEventId, closeEvent.id);
  assert.equal(ballot(result).value, 'x');
  assert.deepEqual(result.tally, project(poll, selected, anchor, closeEvent).tally);
  const missingOutside = project(poll, selected, anchor, closeEvent, vote('unknown-branch', 'z', ['missing']));
  assert.equal(missingOutside.status, 'closed');
  assert.deepEqual(missingOutside.tally, result.tally);
  assert.deepEqual(missingOutside.pendingIds, ['unknown-branch']);
});

test('a cut can freeze a conflict without assigning it or accepting a later resolution', () => {
  const x = vote('x', 'x');
  const y = vote('y', 'y');
  const closeEvent = close('close', ['x', 'y']);
  const later = vote('resolved-later', 'x', ['close']);
  const result = converges([poll, closeEvent, x, y, later]);
  assert.equal(result.status, 'closed');
  assert.deepEqual(ballot(result), { profileId: 'b', status: 'conflict', values: ['x', 'y'], heads: ['x', 'y'] });
  assert.equal(result.tally.conflictingProfiles, 1);
  assert.equal(result.tally.votingProfiles, 0);
});

test('only the designated author-device incarnation can close, with no competing winner', () => {
  const closeEvent = close('close', ['root']);
  assert.throws(() => project(poll, close('wrong-device', ['root'], 'replacement-a2')), TypeError);
  assert.throws(() => project(poll, { ...closeEvent, actorProfileId: 'b' }), TypeError);
  assert.equal(project(poll, closeEvent, closeEvent).status, 'closed');
  assert.deepEqual(converges([poll, closeEvent, close('second-close', ['root'])]), {
    status: 'history-conflict', reason: 'multiple-closes', pendingIds: [], missingIds: [],
  });
  assert.equal(project(poll, closeEvent, close('second-close', ['close'])).status, 'history-conflict');
});

test('exposes missing branches and fails closed on cycles, event ID forks, and invalid choice', () => {
  const pending = vote('known-vote', 'x', ['missing-parent']);
  assert.deepEqual(project(pending), { status: 'pending-root', pendingIds: ['known-vote'], missingIds: ['missing-parent'] });
  const open = project(poll, pending);
  assert.equal(open.status, 'open');
  assert.deepEqual(open.pendingIds, ['known-vote']);
  assert.equal(ballot(open).status, 'none');
  assert.equal(ballot(project(poll, pending, vote('missing-parent', 'y'))).value, 'x');
  assert.deepEqual(project(poll, vote('x-loop', 'x', ['y-loop', 'unknown-event']), vote('y-loop', 'y', ['x-loop'])), {
    status: 'history-conflict', reason: 'cycle', pendingIds: ['x-loop', 'y-loop'], missingIds: ['unknown-event'],
  });
  assert.deepEqual(project(poll, vote('x', 'x'), vote('x', 'y')), { status: 'history-conflict', reason: 'event-id' });
  assert.throws(() => project(poll, vote('unknown-choice', 'other')), TypeError);
  assert.throws(() => project(poll, vote('other-profile', 'x', ['root'], 'c')), TypeError);
});

test('shared checklist marks retain concurrent values and only author edits definitions', () => {
  const checked = mark('checked', 'item', true, ['root'], 'a');
  const unchecked = mark('unchecked', 'item', false);
  const rename1 = edit('a-label', 'rename', 'item', { text: 'Milk' });
  const rename2 = edit('b-label', 'rename', 'item', { text: 'Water' });
  const conflict = converges([checklist, checked, unchecked, rename1, rename2]);
  assert.deepEqual(conflict.items, [{ itemId: 'item', birthEventId: 'root',
    label: { status: 'conflict', values: ['Milk', 'Water'], heads: ['a-label', 'b-label'] },
    mark: { status: 'conflict', values: [false, true], heads: ['checked', 'unchecked'] },
  }]);
  const resolveMark = mark('mark-resolved', 'item', true, ['checked', 'unchecked']);
  const resolveLabel = edit('label-resolved', 'rename', 'item', { text: 'Milk and water' }, ['a-label', 'b-label']);
  const resolved = project(checklist, checked, unchecked, rename1, rename2, resolveMark, resolveLabel);
  assert.equal(resolved.items[0].mark.value, true);
  assert.equal(resolved.items[0].label.value, 'Milk and water');
  assert.throws(() => project(checklist, { ...rename1, actorProfileId: 'b' }), TypeError);
  assert.throws(() => project(checklist, mark('unknown', 'never-born', true)), TypeError);
});

test('a tombstoned item stays absent after late edits and reuse, while a new item has no inherited mark', () => {
  const removed = edit('removed', 'remove', 'item');
  const marked = mark('marked', 'item', true);
  const renamed = edit('late-rename', 'rename', 'item', { text: 'Milk' });
  const reused = edit('reused', 'add', 'item', { text: 'Buy milk' }, ['removed']);
  const added = edit('added', 'add', 'new-item', { text: 'Buy milk' }, ['removed']);
  const result = converges([checklist, removed, marked, renamed, reused, added]);
  assert.deepEqual(result.tombstones, ['item']);
  assert.deepEqual(result.items, [{ itemId: 'new-item', birthEventId: 'added',
    label: { status: 'value', value: 'Buy milk', heads: ['added'] }, mark: { status: 'none', heads: [] },
  }]);
  const waits = project(checklist, mark('pending', 'new-item', true, ['added']));
  assert.deepEqual(waits.pendingIds, ['pending']);
  assert.deepEqual(waits.missingIds, ['added']);
  assert.throws(() => project(checklist, removed, added, mark('unrelated', 'new-item', true)), TypeError);
  const settled = project(checklist, removed, added, mark('known', 'new-item', true, ['added']));
  assert.equal(settled.items[0].mark.value, true);
  assert.equal(project(checklist, edit('fresh-duplicate', 'add', 'item', { text: 'another' })).status, 'history-conflict');
});
