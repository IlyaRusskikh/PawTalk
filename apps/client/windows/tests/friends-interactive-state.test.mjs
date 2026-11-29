import assert from 'node:assert/strict';
import test from 'node:test';
import interactiveState from '../electron/friends-interactive-state.cjs';

const { createFriendsInteractiveMessage, applyFriendsInteractiveAction, projectFriendsInteractiveMessage } = interactiveState;
const authorProfileId = 'a'.repeat(64);
const peerProfileId = 'b'.repeat(64);
const messageId = 'c'.repeat(64);
const red = { id: '1'.repeat(32), text: 'Red' };
const blue = { id: '2'.repeat(32), text: 'Blue' };
const green = { id: '3'.repeat(32), text: 'Green' };
const message = { messageId, authorProfileId, peerProfileId, text: '  Choose  ' };
const definition = { options: [' Red ', 'Blue', 'Green'], duration: 3600, multiple: true, anonymous: false, intermediate: false };

const scope = (state, actorProfileId, id = messageId) =>
  ({ actorProfileId, messageId: id, position: state.position + 1 });
const check = (state, actor, item, checked) =>
  applyFriendsInteractiveAction(state, scope(state, actor), { type: 'check', itemId: item.id, checked });
const vote = (state, actor, choices) => applyFriendsInteractiveAction(state, scope(state, actor), { type: 'vote', choices });
const project = (state, viewer, showPollResults = false) =>
  projectFriendsInteractiveMessage(state, viewer, { showPollResults });

test('Friends poll accepts the Community definition subset and scopes each replacement ballot to its authenticated voter', () => {
  const original = createFriendsInteractiveMessage({ ...message, poll: definition });
  assert.deepEqual(project(original, authorProfileId), { messageId, text: 'Choose',
    poll: { ...definition, options: ['Red', 'Blue', 'Green'] }, own: [] });
  assert.deepEqual(project(original, peerProfileId, true).results, { counts: [0, 0, 0], total: 0 });

  const authorVoted = vote(original, authorProfileId, [2, -0]);
  assert.deepEqual(project(authorVoted, authorProfileId).own, [0, 2]);
  assert.equal(vote(authorVoted, authorProfileId, [0, 2]).ballots, authorVoted.ballots);
  assert.deepEqual(project(original, authorProfileId).own, []);
  const bothVoted = vote(authorVoted, peerProfileId, [2]);
  assert.deepEqual(project(bothVoted, peerProfileId).own, [2]);
  assert.equal(Object.hasOwn(project(bothVoted, peerProfileId), 'results'), false);
  assert.equal(Object.hasOwn(project(bothVoted, peerProfileId), 'ballots'), false);
  assert.deepEqual(project(bothVoted, authorProfileId, true).results, { counts: [1, 0, 2], total: 2 });

  const authorChanged = vote(bothVoted, authorProfileId, [1]);
  assert.deepEqual(project(authorChanged, authorProfileId, true).results, { counts: [0, 1, 1], total: 2 });
  const authorWithdrew = vote(authorChanged, authorProfileId, []);
  assert.equal(vote(authorWithdrew, authorProfileId, []).ballots, authorWithdrew.ballots);
  const staleVote = { type: 'vote', choices: [0, 2] };
  assert.throws(() => applyFriendsInteractiveAction(authorWithdrew, scope(original, authorProfileId), staleVote), /position/);
  assert.throws(() => applyFriendsInteractiveAction(authorWithdrew, { ...scope(authorWithdrew, authorProfileId),
    position: authorWithdrew.position + 2 }, staleVote), /position/);
  assert.deepEqual(project(authorWithdrew, authorProfileId).own, []);
  assert.deepEqual(project(authorWithdrew, peerProfileId, true).results, { counts: [0, 0, 1], total: 1 });
  assert.throws(() => project(bothVoted, 'd'.repeat(64), true), /participant/);
  assert.throws(() => vote(bothVoted, 'd'.repeat(64), [1]), /participant/);
  assert.throws(() => applyFriendsInteractiveAction(bothVoted, scope(bothVoted, peerProfileId, 'd'.repeat(64)),
    { type: 'vote', choices: [1] }), /scope/);
});

test('Friends polls reject malformed or unsupported input without exposing partial projection', () => {
  const initialize = poll => createFriendsInteractiveMessage({ ...message, poll });
  const state = initialize({ ...definition, multiple: false });
  for (const poll of [
    { ...definition, anonymous: true }, { ...definition, closesAt: 200 },
    { ...definition, duration: 1 }, { ...definition, options: ['Red', , 'Blue'] },
    { ...definition, options: Array(11).fill('Red') }, { ...definition, options: ['Red', '🌑'.repeat(101)] },
  ]) assert.throws(() => initialize(poll), /poll/i);
  for (const choices of [[0, 1], [0, 0], [3], ['1'], [-1], [,], null]) {
    assert.throws(() => vote(state, peerProfileId, choices), /ballot/);
  }
  for (const action of [{ type: 'close' }, { type: 'vote', choices: [1], profileId: authorProfileId },
    { type: 'vote', choices: [1], showPollResults: true }]) {
    assert.throws(() => applyFriendsInteractiveAction(state, scope(state, peerProfileId), action), /action|ballot/);
  }
  assert.throws(() => projectFriendsInteractiveMessage(state, peerProfileId, { showPollResults: 'true' }), /visibility/);
  assert.deepEqual(project(state, peerProfileId).own, []);
});

test('Friends checklist keeps authorization and check marks scoped to stable live item IDs', () => {
  const original = createFriendsInteractiveMessage({ ...message, checklist: { everyone: false, items: [red, blue] } });
  assert.deepEqual(project(original, peerProfileId).checked, {});
  assert.equal(project(original, peerProfileId).canCheck, false);
  assert.throws(() => check(original, peerProfileId, red, true), /checklist change/);
  const redChecked = check(original, authorProfileId, red, true);
  assert.equal(check(redChecked, authorProfileId, red, true).checked, redChecked.checked);
  const bothChecked = check(redChecked, authorProfileId, blue, true);
  const edited = { type: 'edit-checklist', text: 'Edited', checklist: { everyone: true, items: [{ ...red, text: 'Red edited' }, green] } };
  assert.throws(() => applyFriendsInteractiveAction(bothChecked, scope(bothChecked, peerProfileId), edited), /action/);
  const replacement = applyFriendsInteractiveAction(bothChecked, scope(bothChecked, authorProfileId), edited);
  assert.equal(project(replacement, peerProfileId).canCheck, true);
  assert.deepEqual(project(replacement, peerProfileId).checked, { [red.id]: true });
  assert.throws(() => check(replacement, peerProfileId, blue, true), /checklist change/);
  const peerChecked = check(replacement, peerProfileId, green, true);
  assert.deepEqual(project(peerChecked, authorProfileId).checked, { [red.id]: true, [green.id]: true });
  assert.deepEqual(project(check(peerChecked, peerProfileId, red, false), authorProfileId).checked, { [green.id]: true });
  assert.deepEqual(project(bothChecked, authorProfileId).checked, { [red.id]: true, [blue.id]: true });
  const reintroduced = applyFriendsInteractiveAction(replacement, scope(replacement, authorProfileId),
    { ...edited, checklist: { everyone: true, items: [red, blue] } });
  assert.deepEqual(project(reintroduced, authorProfileId).checked, { [red.id]: true });
});

test('Friends checklist definitions are bounded and reject missing or duplicate items', () => {
  const initialize = items => createFriendsInteractiveMessage({ ...message, checklist: { everyone: true, items } });
  for (const items of [[], [red, red], [red, , blue], [{ ...red, id: 'bad' }], [{ ...red, text: '   ' }],
    [{ ...red, text: 'x'.repeat(301) }], Array(101).fill(red),
    Array.from({ length: 45 }, (_, index) => ({ id: index.toString(16).padStart(32, '0'), text: 'x'.repeat(300) }))]) {
    assert.throws(() => initialize(items), /checklist/);
  }
  assert.throws(() => createFriendsInteractiveMessage({ ...message, peerProfileId: authorProfileId,
    checklist: { everyone: true, items: [red] } }), /scope/);
  const state = initialize([red]);
  assert.throws(() => check(state, authorProfileId, red, 1), /checklist change/);
  assert.throws(() => vote(state, authorProfileId, [0]), /action/);
});
