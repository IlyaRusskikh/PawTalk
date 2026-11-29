'use strict';

const { validatePoll } = require('../../../../shared/polls.mjs');

const messageID = /^[a-f0-9]{64}$/;
const itemID = /^[a-f0-9]{32}$/;

function exactFields(record, fields) {
  return record !== null && typeof record === 'object' && !Array.isArray(record) &&
    Reflect.ownKeys(record).length === fields.length && fields.every(field => Object.hasOwn(record, field));
}

function validID(value, pattern) {
  return typeof value === 'string' && pattern.test(value);
}

function readTitle(value) {
  if (typeof value !== 'string' || value.length > 600 || !value.trim() || Array.from(value).length > 300) {
    throw new Error('Invalid Friends interactive message title');
  }
  return value.trim();
}

function readPoll(poll) {
  if (!exactFields(poll, ['options', 'duration', 'multiple', 'anonymous', 'intermediate']) ||
      poll.anonymous !== false || !Array.isArray(poll.options) || poll.options.length > 10 ||
      Array.from(poll.options).some(option => typeof option !== 'string' || option.length > 200)) {
    throw new Error('Invalid Friends poll');
  }
  const definition = validatePoll(poll);
  return Object.freeze({ ...definition, options: Object.freeze(definition.options) });
}

function readChecklist(text, checklist) {
  if (!exactFields(checklist, ['everyone', 'items']) || typeof checklist.everyone !== 'boolean' ||
      !Array.isArray(checklist.items) || checklist.items.length < 1 || checklist.items.length > 100) {
    throw new Error('Invalid Friends checklist');
  }
  const ids = new Set();
  const items = Array.from(checklist.items, item => {
    if (!exactFields(item, ['id', 'text']) || !validID(item.id, itemID) || ids.has(item.id) ||
        typeof item.text !== 'string' || item.text.length > 300 || !item.text.trim()) {
      throw new Error('Invalid Friends checklist item');
    }
    ids.add(item.id);
    return Object.freeze({ id: item.id, text: item.text });
  });
  if (Buffer.byteLength(JSON.stringify({ text, labels: items.map(item => item.text) })) > 12_288) {
    throw new Error('Friends checklist is too large');
  }
  return Object.freeze({ everyone: checklist.everyone, items: Object.freeze(items) });
}

// This is the local fold of actions already admitted in canonical order by a
// future caller. Receipt order, conflict resolution and poll closure are outside
// this fold. Actor and message scope must come from the trusted DM boundary.
function createFriendsInteractiveMessage(input) {
  const poll = Object.hasOwn(input ?? {}, 'poll');
  if (!exactFields(input, ['messageId', 'authorProfileId', 'peerProfileId', 'text', poll ? 'poll' : 'checklist'])) {
    throw new Error('Invalid Friends interactive message');
  }
  const { messageId, authorProfileId, peerProfileId } = input;
  if (![messageId, authorProfileId, peerProfileId].every(value => validID(value, messageID)) ||
      authorProfileId === peerProfileId) throw new Error('Invalid Friends interactive message scope');
  const scope = { messageId, authorProfileId, peerProfileId, text: readTitle(input.text), position: 0 };
  return poll ? Object.freeze({ ...scope, poll: readPoll(input.poll), ballots: Object.freeze({}) })
    : Object.freeze({ ...scope, checklist: readChecklist(scope.text, input.checklist), checked: Object.freeze({}) });
}

function checkScope(state, profileId) {
  if (profileId !== state.authorProfileId && profileId !== state.peerProfileId) {
    throw new Error('Invalid Friends interactive message participant');
  }
}

function applyVote(state, actorProfileId, action) {
  if (!exactFields(action, ['type', 'choices']) || !Array.isArray(action.choices) ||
      action.choices.length > (state.poll.multiple ? state.poll.options.length : 1)) {
    throw new Error('Invalid Friends poll ballot');
  }
  const choices = Array.from(action.choices, choice => Object.is(choice, -0) ? 0 : choice);
  if (choices.some(choice => !Number.isSafeInteger(choice) || choice < 0 || choice >= state.poll.options.length) ||
      new Set(choices).size !== choices.length) throw new Error('Invalid Friends poll ballot');
  choices.sort((left, right) => left - right);
  const current = state.ballots[actorProfileId] ?? [];
  if (current.length === choices.length && current.every((choice, index) => choice === choices[index])) return state;
  const ballots = { ...state.ballots };
  if (choices.length) ballots[actorProfileId] = Object.freeze(choices);
  else delete ballots[actorProfileId];
  return { ...state, ballots: Object.freeze(ballots) };
}

function applyCheck(state, isAuthor, action) {
  if (!exactFields(action, ['type', 'itemId', 'checked']) ||
      (!isAuthor && !state.checklist.everyone) || typeof action.checked !== 'boolean' ||
      !state.checklist.items.some(item => item.id === action.itemId)) {
    throw new Error('Invalid Friends checklist change');
  }
  if (Boolean(state.checked[action.itemId]) === action.checked) return state;
  const checked = { ...state.checked };
  if (action.checked) checked[action.itemId] = true;
  else delete checked[action.itemId];
  return { ...state, checked: Object.freeze(checked) };
}

function applyAction(state, actorProfileId, action) {
  if (state.poll && action?.type === 'vote') return applyVote(state, actorProfileId, action);
  if (state.checklist && action?.type === 'check') return applyCheck(state, actorProfileId === state.authorProfileId, action);
  if (state.checklist && actorProfileId === state.authorProfileId && action?.type === 'edit-checklist' &&
      exactFields(action, ['type', 'text', 'checklist'])) {
    const text = readTitle(action.text);
    const checklist = readChecklist(text, action.checklist);
    const checked = Object.fromEntries(checklist.items.filter(item => state.checked[item.id]).map(item => [item.id, true]));
    return { ...state, text, checklist, checked: Object.freeze(checked) };
  }
  throw new Error('Invalid Friends interactive message action');
}

function applyFriendsInteractiveAction(state, scope, action) {
  if (!exactFields(scope, ['messageId', 'actorProfileId', 'position']) || scope.messageId !== state.messageId) {
    throw new Error('Invalid Friends interactive message scope');
  }
  const { actorProfileId, position } = scope;
  checkScope(state, actorProfileId);
  // A reconciled prefix has consecutive positions. Replayed or skipped
  // positions cannot change this projection.
  if (!Number.isSafeInteger(position) || position !== state.position + 1) {
    throw new Error('Invalid Friends interactive action position');
  }
  return Object.freeze({ ...applyAction(state, actorProfileId, action), position });
}

function projectFriendsInteractiveMessage(state, viewerProfileId, { showPollResults = false } = {}) {
  checkScope(state, viewerProfileId);
  if (typeof showPollResults !== 'boolean') throw new Error('Invalid Friends poll result visibility');
  const content = { messageId: state.messageId, text: state.text };
  if (state.checklist) {
    return { ...content, checklist: state.checklist, checked: { ...state.checked },
      canCheck: state.checklist.everyone || viewerProfileId === state.authorProfileId };
  }
  const result = { ...content, poll: state.poll, own: [...(state.ballots[viewerProfileId] ?? [])] };
  if (showPollResults) {
    const ballots = Object.values(state.ballots);
    const counts = state.poll.options.map(() => 0);
    for (const choices of ballots) for (const choice of choices) counts[choice]++;
    result.results = { counts, total: ballots.length };
  }
  return result;
}

module.exports = { createFriendsInteractiveMessage, applyFriendsInteractiveAction, projectFriendsInteractiveMessage };
